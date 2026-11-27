package zio.dns

import dns.*
import java.security.SecureRandom
import scala.annotation.targetName
import zio.*

/** Idiomatic ZIO 2 DNS client with scoped `ZLayer` lifecycle, EDNS0 + automatic TCP fallback, retries/failover, `/etc/resolv.conf` integration, and a
  * concurrent single-flight TTL cache (including RFC 2308 negative caching).
  */
trait DnsClient:
   /** Resolves records of the given [[RecordType]] for an absolute [[DomainName]] (never applies `searchDomains`).
     */
   def resolve[A <: RecordData](
       domain: DomainName,
       recordType: RecordType[A]
   ): IO[DnsError, Chunk[ResourceRecord[A]]]

   /** Resolves records of the given [[RecordType]] from a raw domain string, applying configured `searchDomains` and `ndots` rules unless the string
     * ends with `.`.
     */
   @targetName("resolveString")
   def resolve[A <: RecordData](
       domain: String,
       recordType: RecordType[A]
   ): IO[DnsError, Chunk[ResourceRecord[A]]] = ZIO.fromEither(DomainName.fromString(domain)).flatMap(resolve(_, recordType))

   /** Sends a [[DnsQuery]] using the client's configured servers, retries, and TCP fallback.
     *
     * Fails over across servers on `SERVFAIL`/`REFUSED`/`NOTIMP`/`FORMERR`, preserving and returning the last raw [[DnsResponse]] received if all
     * servers reply with an error RCODE.
     */
   def send(query: DnsQuery): IO[DnsError, DnsResponse]

   /** Sends a [[DnsQuery]] directly to a specific [[DnsServer]] using the client's default timeout. */
   def send(query: DnsQuery, server: DnsServer): IO[DnsError, DnsResponse]

   /** Sends a [[DnsQuery]] directly to a specific [[DnsServer]] with an explicit timeout. */
   def send(
       query: DnsQuery,
       server: DnsServer,
       timeout: Duration
   ): IO[DnsError, DnsResponse]

object DnsClient:

   // --- ZIO service accessors ---

   def resolve[A <: RecordData](
       domain: DomainName,
       recordType: RecordType[A]
   ): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[A]]] = ZIO.serviceWithZIO[DnsClient](_.resolve(domain, recordType))

   @targetName("resolveString")
   def resolve[A <: RecordData](
       domain: String,
       recordType: RecordType[A]
   ): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[A]]] = ZIO.serviceWithZIO[DnsClient](_.resolve(domain, recordType))

   def send(query: DnsQuery): ZIO[DnsClient, DnsError, DnsResponse] = ZIO.serviceWithZIO[DnsClient](_.send(query))

   def send(query: DnsQuery, server: DnsServer): ZIO[DnsClient, DnsError, DnsResponse] = ZIO.serviceWithZIO[DnsClient](_.send(query, server))

   def send(
       query: DnsQuery,
       server: DnsServer,
       timeout: Duration
   ): ZIO[DnsClient, DnsError, DnsResponse] = ZIO.serviceWithZIO[DnsClient](_.send(query, server, timeout))

   // --- Scoped ZLayers ---

   /** Live layer reading `/etc/resolv.conf` when available (with fallback to Cloudflare + Google). */
   val live: ULayer[DnsClient] =
     ZLayer.scoped:
        for
           config <- DnsClientConfig.fromSystem()
           cache  <- DnsCache.make(config.cache)
        yield new LiveDnsClient(config, cache)

   /** Layer using [[DnsClientConfig.default]] (Cloudflare + Google). */
   val default: ULayer[DnsClient] = configured(DnsClientConfig.default)

   /** Layer configured from an explicit [[DnsClientConfig]]. */
   def configured(config: DnsClientConfig): ULayer[DnsClient] = ZLayer.scoped(DnsCache.make(config.cache).map(new LiveDnsClient(config, _)))

   /** Layer taking [[DnsClientConfig]] from the ZIO environment. */
   val layer: URLayer[DnsClientConfig, DnsClient] =
     ZLayer.scoped:
        for
           config <- ZIO.service[DnsClientConfig]
           cache  <- DnsCache.make(config.cache)
        yield new LiveDnsClient(config, cache)

   /** Deterministic in-memory layer for ZIO Test without any network I/O. */
   def inMemory(records: Map[DomainName, Chunk[ResourceRecord[RecordData]]]): ULayer[DnsClient] = ZLayer.succeed(new InMemoryDnsClient(records))

   final private class LiveDnsClient(
       config: DnsClientConfig,
       cache: DnsCache
   ) extends DnsClient:
      private val rng         = new SecureRandom()
      private val ednsPayload = Option.when(config.maxUdpPayloadSize > 512)(config.maxUdpPayloadSize)
      private val resolvConf  = ResolvConf(
        searchDomains = config.searchDomains.toVector,
        ndots = config.ndots
      )

      def resolve[A <: RecordData](
          domain: DomainName,
          recordType: RecordType[A]
      ): IO[DnsError, Chunk[ResourceRecord[A]]] = resolveSingleCached(domain, recordType)

      @targetName("resolveString")
      override def resolve[A <: RecordData](
          domain: String,
          recordType: RecordType[A]
      ): IO[DnsError, Chunk[ResourceRecord[A]]] =
        for
           base       <- ZIO.fromEither(DomainName.fromString(domain))
           candidates <- ZIO.fromEither(resolvConf.candidates(domain))
           records    <- resolveCandidates(base, candidates, recordType)
        yield records

      private def resolveCandidates[A <: RecordData](
          original: DomainName,
          candidates: Vector[DomainName],
          recordType: RecordType[A]
      ): IO[DnsError, Chunk[ResourceRecord[A]]] =
         def loop(
             remaining: List[DomainName],
             sawNoData: Boolean,
             lastTransientError: Option[DnsError]
         ): IO[DnsError, Chunk[ResourceRecord[A]]] = remaining match
            case Nil =>
              if sawNoData then ZIO.succeed(Chunk.empty)
              else ZIO.fail(lastTransientError.getOrElse(DnsError.NxDomain(original)))
            case candidate :: rest =>
              resolveSingleCached(candidate, recordType).foldZIO(
                failure = {
                  case _: DnsError.NxDomain   => loop(rest, sawNoData, lastTransientError)
                  case err: DnsError.ServFail => loop(rest, sawNoData, Some(err))
                  case err                    => ZIO.fail(err)
                },
                success = records =>
                  if records.nonEmpty then ZIO.succeed(records)
                  else loop(rest, sawNoData = true, lastTransientError)
              )

         loop(candidates.toList, sawNoData = false, lastTransientError = None)

      private def resolveSingleCached[A <: RecordData](
          domain: DomainName,
          recordType: RecordType[A]
      ): IO[DnsError, Chunk[ResourceRecord[A]]] = cache.getOrLoad(domain, recordType):
         val query = DnsQuery(domain = domain, recordType = recordType, ednsPayloadSize = ednsPayload)
         send(query).flatMap: response =>
            if response.header.truncated then ZIO.fail(DnsError.TruncatedResponse(domain))
            else
               response.effectiveRCode match
                  case RCode.NoError =>
                    val (_, matched, _) = response.answersFor(domain, recordType, DnsClass.IN)
                    val answers         = Chunk.fromIterable(matched)
                    if answers.nonEmpty then ZIO.succeed(DnsCache.LoadOutcome.Found(answers))
                    else ZIO.succeed(DnsCache.LoadOutcome.NoData(response.negativeTtl(DnsClass.IN).map(Duration.fromScala)))
                  case RCode.NxDomain =>
                    val (_, _, followedCname) = response.answersFor(domain, recordType, DnsClass.IN)
                    ZIO.succeed(
                      DnsCache.LoadOutcome.NxDomain(
                        response.negativeTtl(DnsClass.IN).map(Duration.fromScala),
                        followedCname
                      )
                    )
                  case _ =>
                    ZIO.fail(response.rcodeError(domain).getOrElse(DnsError.UnexpectedRCode(response.effectiveRCode)))

      def send(query: DnsQuery): IO[DnsError, DnsResponse] =
         val maxAttempts = config.retries.max(0) + 1

         def tryServer(
             server: DnsServer,
             attemptsLeft: Int,
             lastError: DnsError
         ): IO[DnsError, DnsResponse] =
           if attemptsLeft <= 0 then ZIO.fail(lastError)
           else
              send(query, server, config.timeout).catchAll:
                 case err @ (_: DnsError.Timeout | _: DnsError.NetworkFailure) =>
                   tryServer(server, attemptsLeft - 1, err)
                 case err =>
                   ZIO.fail(err)

         def tryServers(
             remaining: List[DnsServer],
             lastResult: Either[DnsError, DnsResponse]
         ): IO[DnsError, DnsResponse] = remaining match
            case Nil            => ZIO.fromEither(lastResult)
            case server :: rest =>
              tryServer(server, maxAttempts, DnsError.NoServersConfigured).foldZIO(
                failure = err =>
                   val nextFallback = if lastResult.isRight then lastResult else Left(err)
                   tryServers(rest, nextFallback)
                ,
                success = resp =>
                  if isFailoverRCode(resp.effectiveRCode) then tryServers(rest, Right(resp))
                  else ZIO.succeed(resp)
              )

         tryServers(config.servers.toList, Left(DnsError.NoServersConfigured))

      private def isFailoverRCode(rcode: RCode): Boolean = rcode match
         case RCode.ServFail | RCode.Refused | RCode.NotImp | RCode.FormErr => true
         case _                                                             => false

      def send(query: DnsQuery, server: DnsServer): IO[DnsError, DnsResponse] = send(query, server, config.timeout)

      def send(
          query: DnsQuery,
          server: DnsServer,
          timeout: Duration
      ): IO[DnsError, DnsResponse] =
        for
           resolvedQuery <-
             if query.id.isDefined then ZIO.succeed(query)
             else ZIO.succeed(query.copy(id = Some(rng.nextInt(0x10000))))
           response  <- ZioTransport.send(resolvedQuery, server, timeout, config.maxUdpPayloadSize)
           finalResp <-
             if config.fallbackToTcp && server.transport == DnsTransport.Udp && response.header.truncated then
                ZioTransport.send(
                  resolvedQuery,
                  server.copy(transport = DnsTransport.Tcp),
                  timeout,
                  config.maxUdpPayloadSize
                )
             else ZIO.succeed(response)
        yield finalResp

   final private class InMemoryDnsClient(
       records: Map[DomainName, Chunk[ResourceRecord[RecordData]]]
   ) extends DnsClient:
      def resolve[A <: RecordData](
          domain: DomainName,
          recordType: RecordType[A]
      ): IO[DnsError, Chunk[ResourceRecord[A]]] = records.get(domain) match
         case None      => ZIO.fail(DnsError.NxDomain(domain))
         case Some(rrs) =>
           val resp = DnsResponse(
             header = responseHeader(0, RCode.NoError, rrs.size),
             questions = Vector(DnsQuestion(domain, recordType)),
             answers = rrs.toVector,
             authorities = Vector.empty,
             additionals = Vector.empty
           )
           val (_, matched, _) = resp.answersFor(domain, recordType, DnsClass.IN)
           ZIO.succeed(Chunk.fromIterable(matched))

      def send(query: DnsQuery): IO[DnsError, DnsResponse] =
         val domain = query.question.name
         val id     = query.id.getOrElse(0)
         records.get(domain) match
            case None =>
              ZIO.succeed(
                DnsResponse(
                  header = responseHeader(id, RCode.NxDomain, 0),
                  questions = Vector(query.question),
                  answers = Vector.empty,
                  authorities = Vector.empty,
                  additionals = Vector.empty
                )
              )
            case Some(rrs) =>
              ZIO.succeed(
                DnsResponse(
                  header = responseHeader(id, RCode.NoError, rrs.size),
                  questions = Vector(query.question),
                  answers = rrs.toVector,
                  authorities = Vector.empty,
                  additionals = Vector.empty
                )
              )

      def send(query: DnsQuery, server: DnsServer): IO[DnsError, DnsResponse] = send(query)

      def send(query: DnsQuery, server: DnsServer, timeout: Duration): IO[DnsError, DnsResponse] = send(query)

      private def responseHeader(id: Int, rcode: RCode, anCount: Int): DnsHeader = DnsHeader(
        id = id & 0xffff,
        isResponse = true,
        opcode = Opcode.Query,
        authoritativeAnswer = true,
        truncated = false,
        recursionDesired = true,
        recursionAvailable = true,
        z = 0,
        rcode = rcode,
        qdCount = 1,
        anCount = anCount,
        nsCount = 0,
        arCount = 0
      )
