package ch.siupahc.dns.ziodns

import ch.siupahc.dns.*
import java.net.{Inet4Address, Inet6Address, InetAddress}
import java.security.SecureRandom
import scala.annotation.targetName
import zio.*

/** Idiomatic ZIO 2 DNS client with non-blocking NIO transport (`Selector` UDP + NIO.2 async TCP),
  * scoped `ZLayer` lifecycle, EDNS0 + automatic TCP fallback, retries/failover, `/etc/resolv.conf`
  * & `/etc/hosts` integration, and a concurrent single-flight TTL cache (including RFC 2308
  * negative caching).
  */
trait DnsClient:
  /** Resolves records of the given `RecordType` for an absolute `DomainName` (checks configured
    * `HostsFile` first for `A`/`AAAA`, never applies `searchDomains`).
    */
  def resolve[A <: RecordData](
      domain: DomainName,
      recordType: RecordType[A]
  ): IO[DnsError, Chunk[ResourceRecord[A]]]

  /** Resolves records of the given `RecordType` from a raw domain string. Checks configured
    * `HostsFile` on the raw name first, then applies `searchDomains` and `ndots` rules unless the
    * string ends with `.`.
    */
  @targetName("resolveString")
  def resolve[A <: RecordData](
      domain: String,
      recordType: RecordType[A]
  ): IO[DnsError, Chunk[ResourceRecord[A]]] =
    ZIO.fromEither(DomainName.fromString(domain)).flatMap(resolve(_, recordType))

  // --- Convenience helpers ---

  def resolveA(domain: DomainName): IO[DnsError, Chunk[ResourceRecord[RecordData.A]]] =
    resolve(domain, RecordType.A)

  @targetName("resolveAString")
  def resolveA(domain: String): IO[DnsError, Chunk[ResourceRecord[RecordData.A]]] =
    resolve(domain, RecordType.A)

  def resolveAAAA(domain: DomainName): IO[DnsError, Chunk[ResourceRecord[RecordData.AAAA]]] =
    resolve(domain, RecordType.AAAA)

  @targetName("resolveAAAAString")
  def resolveAAAA(domain: String): IO[DnsError, Chunk[ResourceRecord[RecordData.AAAA]]] =
    resolve(domain, RecordType.AAAA)

  def resolveTxt(domain: DomainName): IO[DnsError, Chunk[ResourceRecord[RecordData.TXT]]] =
    resolve(domain, RecordType.TXT)

  @targetName("resolveTxtString")
  def resolveTxt(domain: String): IO[DnsError, Chunk[ResourceRecord[RecordData.TXT]]] =
    resolve(domain, RecordType.TXT)

  def resolveMx(domain: DomainName): IO[DnsError, Chunk[ResourceRecord[RecordData.MX]]] =
    resolve(domain, RecordType.MX)

  @targetName("resolveMxString")
  def resolveMx(domain: String): IO[DnsError, Chunk[ResourceRecord[RecordData.MX]]] =
    resolve(domain, RecordType.MX)

  def resolveSrv(domain: DomainName): IO[DnsError, Chunk[ResourceRecord[RecordData.SRV]]] =
    resolve(domain, RecordType.SRV)

  @targetName("resolveSrvString")
  def resolveSrv(domain: String): IO[DnsError, Chunk[ResourceRecord[RecordData.SRV]]] =
    resolve(domain, RecordType.SRV)

  def resolveCname(domain: DomainName): IO[DnsError, Chunk[ResourceRecord[RecordData.CNAME]]] =
    resolve(domain, RecordType.CNAME)

  @targetName("resolveCnameString")
  def resolveCname(domain: String): IO[DnsError, Chunk[ResourceRecord[RecordData.CNAME]]] =
    resolve(domain, RecordType.CNAME)

  def lookupIpv4(domain: DomainName): IO[DnsError, Chunk[Inet4Address]] =
    resolveA(domain).map(_.map(_.data.address))

  @targetName("lookupIpv4String")
  def lookupIpv4(domain: String): IO[DnsError, Chunk[Inet4Address]] =
    resolveA(domain).map(_.map(_.data.address))

  def lookupIpv6(domain: DomainName): IO[DnsError, Chunk[Inet6Address]] =
    resolveAAAA(domain).map(_.map(_.data.address))

  @targetName("lookupIpv6String")
  def lookupIpv6(domain: String): IO[DnsError, Chunk[Inet6Address]] =
    resolveAAAA(domain).map(_.map(_.data.address))

  /** Resolves both IPv4 (`A`) and IPv6 (`AAAA`) addresses concurrently (`zipPar`) for an absolute
    * `DomainName`, merging whichever record families exist.
    */
  def lookupAddresses(domain: DomainName): IO[DnsError, Chunk[InetAddress]] =
    DnsClient.mergeAddressLookups(lookupIpv4(domain), lookupIpv6(domain))

  /** Resolves both IPv4 (`A`) and IPv6 (`AAAA`) addresses concurrently (`zipPar`) from a raw domain
    * string, stopping at the first hosts or search-list candidate that yields at least one address.
    */
  @targetName("lookupAddressesString")
  def lookupAddresses(domain: String): IO[DnsError, Chunk[InetAddress]] =
    ZIO.fromEither(DomainName.fromString(domain)).flatMap(lookupAddresses)

  /** Sends a `DnsQuery` using the client's configured servers, retries, and TCP fallback.
    *
    * Fails over across servers on `SERVFAIL`/`REFUSED`/`NOTIMP`/`FORMERR`, preserving and returning
    * the last raw `DnsResponse` received if all servers reply with an error RCODE.
    */
  def send(query: DnsQuery): IO[DnsError, DnsResponse]

  /** Sends a `DnsQuery` directly to a specific `DnsServer` using the client's default timeout. */
  def send(query: DnsQuery, server: DnsServer): IO[DnsError, DnsResponse]

  /** Sends a `DnsQuery` directly to a specific `DnsServer` with an explicit timeout. */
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
  ): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[A]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolve(domain, recordType))

  @targetName("resolveString")
  def resolve[A <: RecordData](
      domain: String,
      recordType: RecordType[A]
  ): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[A]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolve(domain, recordType))

  def resolveA(domain: DomainName): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[RecordData.A]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolveA(domain))

  @targetName("resolveAString")
  def resolveA(domain: String): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[RecordData.A]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolveA(domain))

  def resolveAAAA(
      domain: DomainName
  ): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[RecordData.AAAA]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolveAAAA(domain))

  @targetName("resolveAAAAString")
  def resolveAAAA(
      domain: String
  ): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[RecordData.AAAA]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolveAAAA(domain))

  def resolveTxt(
      domain: DomainName
  ): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[RecordData.TXT]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolveTxt(domain))

  @targetName("resolveTxtString")
  def resolveTxt(domain: String): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[RecordData.TXT]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolveTxt(domain))

  def resolveMx(
      domain: DomainName
  ): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[RecordData.MX]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolveMx(domain))

  @targetName("resolveMxString")
  def resolveMx(domain: String): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[RecordData.MX]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolveMx(domain))

  def resolveSrv(
      domain: DomainName
  ): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[RecordData.SRV]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolveSrv(domain))

  @targetName("resolveSrvString")
  def resolveSrv(domain: String): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[RecordData.SRV]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolveSrv(domain))

  def resolveCname(
      domain: DomainName
  ): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[RecordData.CNAME]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolveCname(domain))

  @targetName("resolveCnameString")
  def resolveCname(
      domain: String
  ): ZIO[DnsClient, DnsError, Chunk[ResourceRecord[RecordData.CNAME]]] =
    ZIO.serviceWithZIO[DnsClient](_.resolveCname(domain))

  def lookupIpv4(domain: DomainName): ZIO[DnsClient, DnsError, Chunk[Inet4Address]] =
    ZIO.serviceWithZIO[DnsClient](_.lookupIpv4(domain))

  @targetName("lookupIpv4String")
  def lookupIpv4(domain: String): ZIO[DnsClient, DnsError, Chunk[Inet4Address]] =
    ZIO.serviceWithZIO[DnsClient](_.lookupIpv4(domain))

  def lookupIpv6(domain: DomainName): ZIO[DnsClient, DnsError, Chunk[Inet6Address]] =
    ZIO.serviceWithZIO[DnsClient](_.lookupIpv6(domain))

  @targetName("lookupIpv6String")
  def lookupIpv6(domain: String): ZIO[DnsClient, DnsError, Chunk[Inet6Address]] =
    ZIO.serviceWithZIO[DnsClient](_.lookupIpv6(domain))

  def lookupAddresses(domain: DomainName): ZIO[DnsClient, DnsError, Chunk[InetAddress]] =
    ZIO.serviceWithZIO[DnsClient](_.lookupAddresses(domain))

  @targetName("lookupAddressesString")
  def lookupAddresses(domain: String): ZIO[DnsClient, DnsError, Chunk[InetAddress]] =
    ZIO.serviceWithZIO[DnsClient](_.lookupAddresses(domain))

  def send(query: DnsQuery): ZIO[DnsClient, DnsError, DnsResponse] =
    ZIO.serviceWithZIO[DnsClient](_.send(query))

  def send(query: DnsQuery, server: DnsServer): ZIO[DnsClient, DnsError, DnsResponse] =
    ZIO.serviceWithZIO[DnsClient](_.send(query, server))

  def send(
      query: DnsQuery,
      server: DnsServer,
      timeout: Duration
  ): ZIO[DnsClient, DnsError, DnsResponse] =
    ZIO.serviceWithZIO[DnsClient](_.send(query, server, timeout))

  // --- Scoped ZLayers ---

  /** Live layer reading `/etc/resolv.conf` and `/etc/hosts` when available. */
  val live: ULayer[DnsClient] =
    ZLayer.scoped:
      for
        config    <- DnsClientConfig.fromSystem()
        transport <- ZioTransport.make
        cache     <- DnsCache.make(config.cache, config.observer)
      yield new LiveDnsClient(config, transport, cache)

  /** Fails layer acquisition when no usable system resolver configuration is available. */
  lazy val liveSystemStrict: Layer[SystemDnsConfigError, DnsClient] =
    ZLayer.fromZIO(DnsClientConfig.fromSystemStrict()) >>> layer

  /** Layer using [[DnsClientConfig.default]] (Cloudflare + Google). */
  val default: ULayer[DnsClient] = configured(DnsClientConfig.default)

  /** Layer configured from an explicit [[DnsClientConfig]]. */
  def configured(config: DnsClientConfig): ULayer[DnsClient] =
    ZLayer.scoped:
      for
        transport <- ZioTransport.make
        cache     <- DnsCache.make(config.cache, config.observer)
      yield new LiveDnsClient(config, transport, cache)

  /** Layer taking [[DnsClientConfig]] from the ZIO environment. */
  val layer: URLayer[DnsClientConfig, DnsClient] =
    ZLayer.scoped:
      for
        config    <- ZIO.service[DnsClientConfig]
        transport <- ZioTransport.make
        cache     <- DnsCache.make(config.cache, config.observer)
      yield new LiveDnsClient(config, transport, cache)

  /** Deterministic in-memory layer for ZIO Test without any network I/O. */
  def inMemory(records: Map[DomainName, Chunk[ResourceRecord[RecordData]]]): ULayer[DnsClient] =
    ZLayer.succeed(new InMemoryDnsClient(records))

  private[ziodns] def mergeAddressLookups(
      v4: IO[DnsError, Chunk[Inet4Address]],
      v6: IO[DnsError, Chunk[Inet6Address]]
  ): IO[DnsError, Chunk[InetAddress]] =
    v4.either
      .zipPar(v6.either)
      .flatMap:
        case (Right(a), Right(aaaa))                => ZIO.succeed(a ++ aaaa)
        case (Right(a), Left(_)) if a.nonEmpty      => ZIO.succeed(a)
        case (Left(_), Right(b)) if b.nonEmpty      => ZIO.succeed(b)
        case (Right(_), Left(_: DnsError.NxDomain)) => ZIO.succeed(Chunk.empty)
        case (Left(_: DnsError.NxDomain), Right(_)) => ZIO.succeed(Chunk.empty)
        case (Left(err), _)                         => ZIO.fail(err)
        case (_, Left(err))                         => ZIO.fail(err)

  final private class LiveDnsClient(
      config: DnsClientConfig,
      transport: ZioTransport,
      cache: DnsCache
  ) extends DnsClient:
    private val rng         = new SecureRandom()
    private val ednsPayload = Option.when(config.maxUdpPayloadSize > 512)(config.maxUdpPayloadSize)
    private val resolvConf  = ResolvConf(
      searchDomains = config.searchDomains.toVector,
      ndots = config.ndots
    )

    private def withinBudget[A](effect: IO[DnsError, A]): IO[DnsError, A] =
      config.lookupTimeout.fold(effect)(limit => effect.timeoutFail(DnsError.Timeout(limit))(limit))

    private def lookup[A](effect: IO[DnsError, A]): IO[DnsError, A] =
      val bounded = withinBudget(effect)
      if config.observer eq DnsObserver.noop then bounded
      else
        bounded.either.timed.flatMap { case (elapsed, result) =>
          ZIO.succeed(config.observer.emit(DnsEvent.Lookup(elapsed, result.map(_ => ())))) *> ZIO
            .fromEither(result)
        }

    def resolve[A <: RecordData](
        domain: DomainName,
        recordType: RecordType[A]
    ): IO[DnsError, Chunk[ResourceRecord[A]]] =
      lookup {
        resolveSingleCached(domain, recordType)
      }

    @targetName("resolveString")
    override def resolve[A <: RecordData](
        domain: String,
        recordType: RecordType[A]
    ): IO[DnsError, Chunk[ResourceRecord[A]]] =
      lookup {
        ZIO
          .fromEither(DomainName.fromString(domain))
          .flatMap: base =>
            // Match glibc `files dns`: consult /etc/hosts on the raw name BEFORE expanding searchDomains
            config.hosts.lookupRecords(base, recordType) match
              case Some(staticRecords) => ZIO.succeed(Chunk.fromIterable(staticRecords))
              case None                =>
                ZIO
                  .fromEither(resolvConf.candidates(domain))
                  .flatMap(resolveCandidates(base, _, recordType))
      }

    override def lookupAddresses(domain: DomainName): IO[DnsError, Chunk[InetAddress]] =
      lookup {
        val staticAddrs = config.hosts.lookupAddresses(domain)
        if staticAddrs.nonEmpty then ZIO.succeed(Chunk.fromIterable(staticAddrs))
        else lookupAddressesDnsSingle(domain)
      }

    @targetName("lookupAddressesString")
    override def lookupAddresses(domain: String): IO[DnsError, Chunk[InetAddress]] =
      lookup {
        ZIO
          .fromEither(DomainName.fromString(domain))
          .flatMap: base =>
            val staticAddrs = config.hosts.lookupAddresses(base)
            if staticAddrs.nonEmpty then ZIO.succeed(Chunk.fromIterable(staticAddrs))
            else
              ZIO
                .fromEither(resolvConf.candidates(domain))
                .flatMap(lookupAddressesCandidates(base, _))
      }
    private def lookupAddressesDnsSingle(domain: DomainName): IO[DnsError, Chunk[InetAddress]] =
      mergeAddressLookups(
        resolveSingleDnsCached(domain, RecordType.A).map(_.map(_.data.address)),
        resolveSingleDnsCached(domain, RecordType.AAAA).map(_.map(_.data.address))
      )

    private def lookupAddressesCandidates(
        original: DomainName,
        candidates: Vector[DomainName]
    ): IO[DnsError, Chunk[InetAddress]] =
      def loop(
          remaining: List[DomainName],
          sawNoData: Boolean,
          lastTransientError: Option[DnsError]
      ): IO[DnsError, Chunk[InetAddress]] =
        remaining match
          case Nil =>
            if sawNoData then ZIO.succeed(Chunk.empty)
            else ZIO.fail(lastTransientError.getOrElse(DnsError.NxDomain(original)))
          case candidate :: rest =>
            val staticAddrs = config.hosts.lookupAddresses(candidate)
            if staticAddrs.nonEmpty then ZIO.succeed(Chunk.fromIterable(staticAddrs))
            else
              lookupAddressesDnsSingle(candidate).foldZIO(
                failure = {
                  case _: DnsError.NxDomain   => loop(rest, sawNoData, lastTransientError)
                  case err: DnsError.ServFail => loop(rest, sawNoData, Some(err))
                  case err                    => ZIO.fail(err)
                },
                success = addrs =>
                  if addrs.nonEmpty then ZIO.succeed(addrs)
                  else loop(rest, sawNoData = true, lastTransientError)
              )

      loop(candidates.toList, sawNoData = false, lastTransientError = None)

    private def resolveCandidates[A <: RecordData](
        original: DomainName,
        candidates: Vector[DomainName],
        recordType: RecordType[A]
    ): IO[DnsError, Chunk[ResourceRecord[A]]] =
      def loop(
          remaining: List[DomainName],
          sawNoData: Boolean,
          lastTransientError: Option[DnsError]
      ): IO[DnsError, Chunk[ResourceRecord[A]]] =
        remaining match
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
    ): IO[DnsError, Chunk[ResourceRecord[A]]] =
      config.hosts.lookupRecords(domain, recordType) match
        case Some(staticRecords) => ZIO.succeed(Chunk.fromIterable(staticRecords))
        case None                => resolveSingleDnsCached(domain, recordType)

    private def resolveSingleDnsCached[A <: RecordData](
        domain: DomainName,
        recordType: RecordType[A]
    ): IO[DnsError, Chunk[ResourceRecord[A]]] =
      cache.getOrLoad(domain, recordType):
        val query =
          DnsQuery(domain = domain, recordType = recordType, ednsPayloadSize = ednsPayload)
        withinBudget(send(query)).flatMap: response =>
          if response.header.truncated then ZIO.fail(DnsError.TruncatedResponse(domain))
          else
            response.effectiveRCode match
              case RCode.NoError =>
                val (_, matched, aliasTtl) =
                  response.answersWithAliasTtl(domain, recordType, DnsClass.IN)
                val answers = Chunk.fromIterable(matched)
                if answers.nonEmpty then ZIO.succeed(DnsCache.LoadOutcome.Found(answers, aliasTtl))
                else
                  ZIO.succeed(
                    DnsCache.LoadOutcome.NoData(
                      response.negativeTtl(DnsClass.IN).map(t => aliasTtl.fold(t)(_.min(t)))
                    )
                  )
              case RCode.NxDomain =>
                val (_, _, aliasTtl) = response.answersWithAliasTtl(domain, recordType, DnsClass.IN)
                ZIO.succeed(
                  DnsCache.LoadOutcome.NxDomain(
                    response.negativeTtl(DnsClass.IN).map(t => aliasTtl.fold(t)(_.min(t))),
                    aliasTtl.isDefined
                  )
                )
              case _ =>
                ZIO.fail(
                  response
                    .rcodeError(domain)
                    .getOrElse(DnsError.UnexpectedRCode(response.effectiveRCode))
                )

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
      ): IO[DnsError, DnsResponse] =
        remaining match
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

    def send(query: DnsQuery, server: DnsServer): IO[DnsError, DnsResponse] =
      send(query, server, config.timeout)

    def send(
        query: DnsQuery,
        server: DnsServer,
        timeout: Duration
    ): IO[DnsError, DnsResponse] =
      for
        resolvedQuery <-
          if query.id.isDefined then ZIO.succeed(query)
          else ZIO.succeed(query.copy(id = Some(rng.nextInt(0x10000))))
        response  <- attempt(resolvedQuery, server, timeout)
        finalResp <-
          if config.fallbackToTcp && server.transport == DnsTransport.Udp && response.header.truncated
          then attempt(resolvedQuery, server.copy(transport = DnsTransport.Tcp), timeout)
          else ZIO.succeed(response)
      yield finalResp

    private def attempt(
        query: DnsQuery,
        server: DnsServer,
        timeout: Duration
    ): IO[DnsError, DnsResponse] =
      val io = transport.send(query, server, timeout, config.maxUdpPayloadSize)
      if config.observer eq DnsObserver.noop then io
      else
        io.either.timed.flatMap { case (elapsed, result) =>
          ZIO.succeed(
            config.observer.emit(
              DnsEvent.Attempt(
                server,
                query.question.recordType,
                elapsed,
                result.map(_.effectiveRCode)
              )
            )
          ) *> ZIO.fromEither(result)
        }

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

    def send(query: DnsQuery, server: DnsServer, timeout: Duration): IO[DnsError, DnsResponse] =
      send(query)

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
