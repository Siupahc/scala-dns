package zio.dns

import dns.{DnsError, DomainName, RecordData, RecordType, ResourceRecord}
import java.time.Instant
import java.util.concurrent.TimeUnit
import scala.concurrent.duration.FiniteDuration
import zio.*

/** Concurrent TTL-aware DNS cache with single-flight request deduplication and RFC 2308 negative caching (`NXDOMAIN` / `NODATA`).
  *
  *   - Fetches are forked in the cache's [[Scope]] with interruptibility restored so `timeoutFail` can interrupt slow I/O, interrupting one caller
  *     never cancels joiners, and closing the client layer interrupts all in-flight fetches.
  *   - Positive hits decrement each record's remaining TTL (RFC 1035 §7.1).
  *   - Direct `NXDOMAIN` (without CNAME) is cached at domain scope so `A`/`AAAA`/etc. share it.
  *   - Cached entry count is strictly bounded by `config.maxEntries` on completion.
  */
final private[dns] class DnsCache private (
    config: CacheConfig,
    scope: Scope,
    state: Ref[Map[DnsCache.Key, DnsCache.Entry]]
):
   import DnsCache.*

   def getOrLoad[A <: RecordData](
       domain: DomainName,
       recordType: RecordType[A]
   )(load: IO[DnsError, LoadOutcome[A]]): IO[DnsError, Chunk[ResourceRecord[A]]] =
     if !config.enabled then load.flatMap(outcomeToEffect(domain, _))
     else
        val key         = Key.Typed(domain, recordType)
        val nxDomainKey = Key.DomainNx(domain)
        ZIO.uninterruptibleMask: restore =>
           for
              now    <- Clock.instant
              freshP <- Promise.make[DnsError, CachedHit]
              action <- state.modify: map =>
                 // Check domain-wide NXDOMAIN negative cache first (RFC 2308)
                 map.get(nxDomainKey) match
                    case Some(Entry.Cached(CachedValue.NxDomain, expiresAt)) if now.isBefore(expiresAt) =>
                      (Action.Hit(CachedHit(CachedValue.NxDomain, expiresAt)), map)
                    case _ =>
                      map.get(key) match
                         case Some(Entry.Cached(value, expiresAt)) if now.isBefore(expiresAt) =>
                           (Action.Hit(CachedHit(value, expiresAt)), map)
                         case Some(Entry.InFlight(promise)) =>
                           (Action.Join(promise), map)
                         case _ =>
                           val nextMap = insertInFlight(map, key, freshP, now)
                           (Action.Fetch(freshP), nextMap)
              hit <- action match
                 case Action.Hit(cachedHit) =>
                   ZIO.succeed(cachedHit)
                 case Action.Join(promise) =>
                   restore(promise.await)
                 case Action.Fetch(promise) =>
                   // Fork in cache's Scope with interruptibility restored for `load`
                   runScopedFetch(domain, key, nxDomainKey, promise, restore(load)).forkIn(scope) *>
                     restore(promise.await)
              nowAfter <- Clock.instant
              result   <- hitToEffect[A](domain, hit, nowAfter)
           yield result

   private def runScopedFetch[A <: RecordData](
       domain: DomainName,
       key: Key,
       nxDomainKey: Key,
       promise: Promise[DnsError, CachedHit],
       interruptibleLoad: IO[DnsError, LoadOutcome[A]]
   ): UIO[Unit] = interruptibleLoad.exit.flatMap:
      case Exit.Success(outcome) =>
        val (cachedValue, ttlOpt, storeAsDomainNx) = outcome match
           case LoadOutcome.Found(records) =>
             val widened = records.asInstanceOf[Chunk[ResourceRecord[RecordData]]]
             (CachedValue.Records(widened), computePositiveTtl(records), false)
           case LoadOutcome.NoData(soaTtl) =>
             (CachedValue.NoData, computeNegativeTtl(soaTtl), false)
           case LoadOutcome.NxDomain(soaTtl, followedCname) =>
             (CachedValue.NxDomain, computeNegativeTtl(soaTtl), !followedCname)
        for
           now <- Clock.instant
           expiresAt = ttlOpt.fold(now)(now.plus)
           _ <- state.update: map =>
              map.get(key) match
                 case Some(Entry.InFlight(p)) if p eq promise =>
                   val withoutInFlight = map - key
                   ttlOpt match
                      case Some(_) =>
                        val targetKey = if storeAsDomainNx then nxDomainKey else key
                        insertCachedBounded(withoutInFlight, targetKey, Entry.Cached(cachedValue, expiresAt), now)
                      case None =>
                        withoutInFlight
                 case _ =>
                   map
           _ <- promise.succeed(CachedHit(cachedValue, expiresAt))
        yield ()
      case Exit.Failure(cause) =>
        state.update: map =>
           map.get(key) match
              case Some(Entry.InFlight(p)) if p eq promise => map - key
              case _                                       => map
        *> promise.failCause(cause).unit

   private def insertInFlight(
       map: Map[Key, Entry],
       key: Key,
       promise: Promise[DnsError, CachedHit],
       now: Instant
   ): Map[Key, Entry] =
      val cleaned = if map.size >= config.maxEntries then map.filter { case (_, e) => isAlive(e, now) } else map
      cleaned.updated(key, Entry.InFlight(promise))

   private def insertCachedBounded(
       map: Map[Key, Entry],
       key: Key,
       entry: Entry.Cached,
       now: Instant
   ): Map[Key, Entry] =
     if config.maxEntries <= 0 then map
     else
        val cachedCount = map.count { case (_, e) => e.isInstanceOf[Entry.Cached] }
        val base        =
          if cachedCount >= config.maxEntries then
             val pruned            = map.filter { case (_, e) => isAlive(e, now) }
             val prunedCachedCount = pruned.count { case (_, e) => e.isInstanceOf[Entry.Cached] }
             if prunedCachedCount >= config.maxEntries then pruned.collectFirst { case (k, _: Entry.Cached) => k }.fold(pruned)(pruned - _)
             else pruned
          else map
        base.updated(key, entry)

   private def computePositiveTtl(records: Chunk[ResourceRecord[? <: RecordData]]): Option[Duration] =
     if records.isEmpty then None
     else
        val minRecordTtl = records.map(rr => Duration.fromScala(rr.ttl)).min
        if minRecordTtl.isZero || minRecordTtl.isNegative then None
        else
           val clamped = minRecordTtl.max(config.minTtl).min(config.maxTtl)
           if clamped.isZero || clamped.isNegative then None else Some(clamped)

   private def computeNegativeTtl(soaTtl: Option[Duration]): Option[Duration] = soaTtl.flatMap: raw =>
      if raw.isZero || raw.isNegative || config.negativeTtl.isZero || config.negativeTtl.isNegative then None
      else Some(raw.min(config.negativeTtl))

   private def isAlive(entry: Entry, now: Instant): Boolean = entry match
      case Entry.InFlight(_)        => true
      case Entry.Cached(_, expires) => now.isBefore(expires)

   private def outcomeToEffect[A <: RecordData](
       domain: DomainName,
       outcome: LoadOutcome[A]
   ): IO[DnsError, Chunk[ResourceRecord[A]]] = outcome match
      case LoadOutcome.Found(records) => ZIO.succeed(records)
      case LoadOutcome.NoData(_)      => ZIO.succeed(Chunk.empty)
      case LoadOutcome.NxDomain(_, _) => ZIO.fail(DnsError.NxDomain(domain))

   private def hitToEffect[A <: RecordData](
       domain: DomainName,
       hit: CachedHit,
       now: Instant
   ): IO[DnsError, Chunk[ResourceRecord[A]]] = hit.value match
      case CachedValue.Records(records) =>
        val remainingSecs = math.max(0L, java.time.Duration.between(now, hit.expiresAt).getSeconds)
        val remainingDur  = FiniteDuration(remainingSecs, TimeUnit.SECONDS)
        val adjusted      = records.map: rr =>
           val cappedTtl = if rr.ttl <= remainingDur then rr.ttl else remainingDur
           rr.copy(ttl = cappedTtl).asInstanceOf[ResourceRecord[A]]
        ZIO.succeed(adjusted)
      case CachedValue.NoData =>
        ZIO.succeed(Chunk.empty)
      case CachedValue.NxDomain =>
        ZIO.fail(DnsError.NxDomain(domain))

private[dns] object DnsCache:
   enum Key:
      case Typed(domain: DomainName, recordType: RecordType[? <: RecordData])
      case DomainNx(domain: DomainName)

   enum LoadOutcome[+A <: RecordData]:
      case Found(records: Chunk[ResourceRecord[A]])
      case NoData(soaTtl: Option[Duration])
      case NxDomain(soaTtl: Option[Duration], followedCname: Boolean)

   enum CachedValue:
      case Records(records: Chunk[ResourceRecord[RecordData]])
      case NoData
      case NxDomain

   final case class CachedHit(value: CachedValue, expiresAt: Instant)

   enum Entry:
      case InFlight(promise: Promise[DnsError, CachedHit])
      case Cached(value: CachedValue, expiresAt: Instant)

   enum Action:
      case Hit(hit: CachedHit)
      case Join(promise: Promise[DnsError, CachedHit])
      case Fetch(promise: Promise[DnsError, CachedHit])

   def make(config: CacheConfig): URIO[Scope, DnsCache] =
     for
        scope <- ZIO.scope
        ref   <- Ref.make(Map.empty[Key, Entry])
     yield new DnsCache(config, scope, ref)
