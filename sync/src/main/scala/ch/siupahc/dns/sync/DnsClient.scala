package ch.siupahc.dns.sync

import ch.siupahc.dns.*
import java.net.{Inet4Address, Inet6Address, InetAddress}
import java.security.SecureRandom
import java.time.Duration
import scala.math.Ordering.Implicits.infixOrderingOps
import scala.annotation.{tailrec, targetName}

/** Synchronous DNS client built purely on the JVM standard library (0 external dependencies).
  *
  * Offers two API levels:
  *   - High-level typed resolution via `resolve` and convenience helpers (`resolveA`, `resolveSrv`,
  *     `lookupAddresses`, etc.)
  *   - Low-level dig-style full message inspection via `send`
  */
trait DnsClient:
  /** Resolves records of the given `RecordType` for an absolute `DomainName` (checks configured
    * `HostsFile` first for `A`/`AAAA`, never applies `searchDomains`).
    */
  def resolve[A <: RecordData](
      domain: DomainName,
      recordType: RecordType[A]
  ): Either[DnsError, Vector[ResourceRecord[A]]]

  /** Resolves records of the given `RecordType` from a raw domain string. Checks configured
    * `HostsFile` on the raw name first, then applies `searchDomains` and `ndots` rules unless the
    * string ends with `.`.
    */
  @targetName("resolveString")
  def resolve[A <: RecordData](
      domain: String,
      recordType: RecordType[A]
  ): Either[DnsError, Vector[ResourceRecord[A]]] =
    DomainName.fromString(domain).flatMap(resolve(_, recordType))

  // --- Convenience helpers ---

  def resolveA(domain: DomainName): Either[DnsError, Vector[ResourceRecord[RecordData.A]]] =
    resolve(domain, RecordType.A)

  @targetName("resolveAString")
  def resolveA(domain: String): Either[DnsError, Vector[ResourceRecord[RecordData.A]]] =
    resolve(domain, RecordType.A)

  def resolveAAAA(domain: DomainName): Either[DnsError, Vector[ResourceRecord[RecordData.AAAA]]] =
    resolve(domain, RecordType.AAAA)

  @targetName("resolveAAAAString")
  def resolveAAAA(domain: String): Either[DnsError, Vector[ResourceRecord[RecordData.AAAA]]] =
    resolve(domain, RecordType.AAAA)

  def resolveTxt(domain: DomainName): Either[DnsError, Vector[ResourceRecord[RecordData.TXT]]] =
    resolve(domain, RecordType.TXT)

  @targetName("resolveTxtString")
  def resolveTxt(domain: String): Either[DnsError, Vector[ResourceRecord[RecordData.TXT]]] =
    resolve(domain, RecordType.TXT)

  def resolveMx(domain: DomainName): Either[DnsError, Vector[ResourceRecord[RecordData.MX]]] =
    resolve(domain, RecordType.MX)

  @targetName("resolveMxString")
  def resolveMx(domain: String): Either[DnsError, Vector[ResourceRecord[RecordData.MX]]] =
    resolve(domain, RecordType.MX)

  def resolveSrv(domain: DomainName): Either[DnsError, Vector[ResourceRecord[RecordData.SRV]]] =
    resolve(domain, RecordType.SRV)

  @targetName("resolveSrvString")
  def resolveSrv(domain: String): Either[DnsError, Vector[ResourceRecord[RecordData.SRV]]] =
    resolve(domain, RecordType.SRV)

  def resolveCname(domain: DomainName): Either[DnsError, Vector[ResourceRecord[RecordData.CNAME]]] =
    resolve(domain, RecordType.CNAME)

  @targetName("resolveCnameString")
  def resolveCname(domain: String): Either[DnsError, Vector[ResourceRecord[RecordData.CNAME]]] =
    resolve(domain, RecordType.CNAME)

  def lookupIpv4(domain: DomainName): Either[DnsError, Vector[Inet4Address]] =
    resolveA(domain).map(_.map(_.data.address))

  @targetName("lookupIpv4String")
  def lookupIpv4(domain: String): Either[DnsError, Vector[Inet4Address]] =
    resolveA(domain).map(_.map(_.data.address))

  def lookupIpv6(domain: DomainName): Either[DnsError, Vector[Inet6Address]] =
    resolveAAAA(domain).map(_.map(_.data.address))

  @targetName("lookupIpv6String")
  def lookupIpv6(domain: String): Either[DnsError, Vector[Inet6Address]] =
    resolveAAAA(domain).map(_.map(_.data.address))

  /** Resolves both IPv4 (`A`) and IPv6 (`AAAA`) addresses for an absolute `DomainName`, merging
    * whichever record families exist.
    */
  def lookupAddresses(domain: DomainName): Either[DnsError, Vector[InetAddress]] =
    DnsClient.mergeAddressLookups(lookupIpv4(domain), lookupIpv6(domain))

  /** Resolves both IPv4 (`A`) and IPv6 (`AAAA`) addresses from a raw domain string, stopping at the
    * first hosts or search-list candidate that yields at least one address.
    */
  @targetName("lookupAddressesString")
  def lookupAddresses(domain: String): Either[DnsError, Vector[InetAddress]] =
    DomainName.fromString(domain).flatMap(lookupAddresses)

  /** Sends a `DnsQuery` using the client's configured servers, retries, and TCP fallback.
    *
    * Fails over across servers on `SERVFAIL`/`REFUSED`/`NOTIMP`/`FORMERR`, preserving and returning
    * the last raw `DnsResponse` received if all servers reply with an error RCODE.
    */
  def send(query: DnsQuery): Either[DnsError, DnsResponse]

  /** Sends a `DnsQuery` directly to a specific `DnsServer` using the client's default timeout. */
  def send(query: DnsQuery, server: DnsServer): Either[DnsError, DnsResponse]

  /** Sends a `DnsQuery` directly to a specific `DnsServer` with an explicit timeout. */
  def send(
      query: DnsQuery,
      server: DnsServer,
      timeout: Duration
  ): Either[DnsError, DnsResponse]

object DnsClient:
  /** Creates a client with default settings (Cloudflare + Google, 3s timeout, EDNS0 + TCP
    * fallback).
    */
  def default(): DnsClient = apply(DnsClientConfig.default)

  /** Creates a client configured from the system `/etc/resolv.conf` and `/etc/hosts`. */
  def fromSystem(): DnsClient = apply(DnsClientConfig.fromSystem())

  /** Builds a client from system nameservers or returns a startup error. */
  def fromSystemStrict(): Either[SystemDnsConfigError, DnsClient] =
    DnsClientConfig.fromSystemStrict().map(apply)

  /** Creates a client configured with the given [[DnsClientConfig]]. */
  def apply(config: DnsClientConfig): DnsClient = new LiveDnsClient(config)

  /** Creates a client targeting a single `DnsServer`. */
  def forServer(server: DnsServer, timeout: Duration = Duration.ofSeconds(3)): DnsClient =
    apply(DnsClientConfig(servers = Vector(server), timeout = timeout))

  /** Creates a deterministic in-memory client for unit tests without any network I/O. */
  def inMemory(records: Map[DomainName, Vector[ResourceRecord[RecordData]]]): DnsClient =
    new InMemoryDnsClient(records)

  private[sync] def mergeAddressLookups(
      v4: Either[DnsError, Vector[Inet4Address]],
      v6: Either[DnsError, Vector[Inet6Address]]
  ): Either[DnsError, Vector[InetAddress]] = (v4, v6) match
    case (Right(a), Right(aaaa))                => Right(a ++ aaaa)
    case (Right(a), Left(_)) if a.nonEmpty      => Right(a)
    case (Left(_), Right(b)) if b.nonEmpty      => Right(b)
    case (Right(_), Left(_: DnsError.NxDomain)) => Right(Vector.empty)
    case (Left(_: DnsError.NxDomain), Right(_)) => Right(Vector.empty)
    case (Left(err), _)                         => Left(err)
    case (_, Left(err))                         => Left(err)

  final private class LiveDnsClient(
      config: DnsClientConfig,
      deadline: Option[Long] = None,
      rng: SecureRandom = new SecureRandom()
  ) extends DnsClient:
    private def withinBudget[A](run: LiveDnsClient => Either[DnsError, A]): Either[DnsError, A] =
      val start  = System.nanoTime()
      val result = (config.lookupTimeout, deadline) match
        case (Some(limit), None) =>
          val end =
            System.nanoTime() + java.util.concurrent.TimeUnit.NANOSECONDS.convert(limit).max(0L)
          val result = run(new LiveDnsClient(config, Some(end), rng))
          if end - System.nanoTime() <= 0 then Left(DnsError.Timeout(limit)) else result
        case _ => run(this)
      config.observer.emit(
        DnsEvent.Lookup(Duration.ofNanos(System.nanoTime() - start), result.map(_ => ()))
      )
      result

    private val resolvConf  = ResolvConf(searchDomains = config.searchDomains, ndots = config.ndots)
    private val ednsPayload = Option.when(config.maxUdpPayloadSize > 512)(config.maxUdpPayloadSize)

    def resolve[A <: RecordData](
        domain: DomainName,
        recordType: RecordType[A]
    ): Either[DnsError, Vector[ResourceRecord[A]]] =
      withinBudget(_.resolveSingle(domain, recordType))

    @targetName("resolveString")
    override def resolve[A <: RecordData](
        domain: String,
        recordType: RecordType[A]
    ): Either[DnsError, Vector[ResourceRecord[A]]] =
      withinBudget(_.resolveWithinBudget(domain, recordType))

    @targetName("resolveWithinBudgetString")
    private def resolveWithinBudget[A <: RecordData](
        domain: String,
        recordType: RecordType[A]
    ): Either[DnsError, Vector[ResourceRecord[A]]] =
      DomainName
        .fromString(domain)
        .flatMap: base =>
          // Match glibc `files dns`: consult /etc/hosts on the raw name BEFORE expanding searchDomains
          config.hosts.lookupRecords(base, recordType) match
            case Some(staticRecords) => Right(staticRecords)
            case None                =>
              resolvConf.candidates(domain).flatMap(resolveCandidates(base, _, recordType))

    override def lookupAddresses(domain: DomainName): Either[DnsError, Vector[InetAddress]] =
      withinBudget(_.lookupAddressesWithinBudget(domain))

    private def lookupAddressesWithinBudget(
        domain: DomainName
    ): Either[DnsError, Vector[InetAddress]] =
      val staticAddrs = config.hosts.lookupAddresses(domain)
      if staticAddrs.nonEmpty then Right(staticAddrs)
      else lookupAddressesDnsSingle(domain)

    @targetName("lookupAddressesString")
    override def lookupAddresses(domain: String): Either[DnsError, Vector[InetAddress]] =
      withinBudget(_.lookupAddressesWithinBudget(domain))

    @targetName("lookupAddressesWithinBudgetString")
    private def lookupAddressesWithinBudget(domain: String): Either[DnsError, Vector[InetAddress]] =
      DomainName
        .fromString(domain)
        .flatMap: base =>
          val staticAddrs = config.hosts.lookupAddresses(base)
          if staticAddrs.nonEmpty then Right(staticAddrs)
          else resolvConf.candidates(domain).flatMap(lookupAddressesCandidates(base, _))

    private def lookupAddressesDnsSingle(
        domain: DomainName
    ): Either[DnsError, Vector[InetAddress]] =
      mergeAddressLookups(
        resolveSingleDns(domain, RecordType.A).map(_.map(_.data.address)),
        resolveSingleDns(domain, RecordType.AAAA).map(_.map(_.data.address))
      )

    private def lookupAddressesCandidates(
        original: DomainName,
        candidates: Vector[DomainName]
    ): Either[DnsError, Vector[InetAddress]] =
      @tailrec
      def loop(
          remaining: List[DomainName],
          sawNoData: Boolean,
          lastTransientError: Option[DnsError]
      ): Either[DnsError, Vector[InetAddress]] =
        remaining match
          case Nil =>
            if sawNoData then Right(Vector.empty)
            else Left(lastTransientError.getOrElse(DnsError.NxDomain(original)))
          case candidate :: rest =>
            val staticAddrs = config.hosts.lookupAddresses(candidate)
            if staticAddrs.nonEmpty then Right(staticAddrs)
            else
              lookupAddressesDnsSingle(candidate) match
                case Right(addrs) if addrs.nonEmpty => Right(addrs)
                case Right(_)                   => loop(rest, sawNoData = true, lastTransientError)
                case Left(_: DnsError.NxDomain) => loop(rest, sawNoData, lastTransientError)
                case Left(err: DnsError.ServFail) => loop(rest, sawNoData, Some(err))
                case Left(err)                    => Left(err)

      loop(candidates.toList, sawNoData = false, lastTransientError = None)

    private def resolveCandidates[A <: RecordData](
        original: DomainName,
        candidates: Vector[DomainName],
        recordType: RecordType[A]
    ): Either[DnsError, Vector[ResourceRecord[A]]] =
      @tailrec
      def loop(
          remaining: List[DomainName],
          sawNoData: Boolean,
          lastTransientError: Option[DnsError]
      ): Either[DnsError, Vector[ResourceRecord[A]]] =
        remaining match
          case Nil =>
            if sawNoData then Right(Vector.empty)
            else Left(lastTransientError.getOrElse(DnsError.NxDomain(original)))
          case candidate :: rest =>
            resolveSingle(candidate, recordType) match
              case Right(records) if records.nonEmpty => Right(records)
              case Right(_)                     => loop(rest, sawNoData = true, lastTransientError)
              case Left(_: DnsError.NxDomain)   => loop(rest, sawNoData, lastTransientError)
              case Left(err: DnsError.ServFail) => loop(rest, sawNoData, Some(err))
              case Left(err)                    => Left(err)

      loop(candidates.toList, sawNoData = false, lastTransientError = None)

    private def resolveSingle[A <: RecordData](
        domain: DomainName,
        recordType: RecordType[A]
    ): Either[DnsError, Vector[ResourceRecord[A]]] =
      config.hosts.lookupRecords(domain, recordType) match
        case Some(staticRecords) => Right(staticRecords)
        case None                => resolveSingleDns(domain, recordType)

    private def resolveSingleDns[A <: RecordData](
        domain: DomainName,
        recordType: RecordType[A]
    ): Either[DnsError, Vector[ResourceRecord[A]]] =
      val query = DnsQuery(domain = domain, recordType = recordType, ednsPayloadSize = ednsPayload)
      send(query).flatMap: response =>
        if response.header.truncated then Left(DnsError.TruncatedResponse(domain))
        else
          response.rcodeError(domain) match
            case None =>
              val (_, matched, _) = response.answersFor(domain, recordType, DnsClass.IN)
              Right(matched)
            case Some(err) =>
              Left(err)

    def send(query: DnsQuery): Either[DnsError, DnsResponse] =
      if config.servers.isEmpty then Left(DnsError.NoServersConfigured)
      else
        val maxAttempts = config.retries.max(0) + 1

        @tailrec
        def tryServer(
            server: DnsServer,
            attemptsLeft: Int,
            lastError: DnsError
        ): Either[DnsError, DnsResponse] =
          if deadline.exists(_ - System.nanoTime() <= 0) then
            Left(DnsError.Timeout(config.lookupTimeout.getOrElse(config.timeout)))
          else if attemptsLeft <= 0 then Left(lastError)
          else
            send(query, server, config.timeout) match
              case Right(resp) =>
                Right(resp)
              case Left(err @ (_: DnsError.Timeout | _: DnsError.NetworkFailure)) =>
                tryServer(server, attemptsLeft - 1, err)
              case Left(err) =>
                Left(err)

        @tailrec
        def tryServers(
            remaining: List[DnsServer],
            lastResult: Either[DnsError, DnsResponse]
        ): Either[DnsError, DnsResponse] =
          remaining match
            case _ if deadline.exists(_ - System.nanoTime() <= 0) =>
              Left(DnsError.Timeout(config.lookupTimeout.getOrElse(config.timeout)))
            case Nil            => lastResult
            case server :: rest =>
              tryServer(server, maxAttempts, DnsError.NoServersConfigured) match
                case Right(resp) if isFailoverRCode(resp.effectiveRCode) =>
                  tryServers(rest, Right(resp))
                case Right(resp) =>
                  Right(resp)
                case Left(err) =>
                  val nextFallback = if lastResult.isRight then lastResult else Left(err)
                  tryServers(rest, nextFallback)

        tryServers(config.servers.toList, Left(DnsError.NoServersConfigured))

    private def isFailoverRCode(rcode: RCode): Boolean = rcode match
      case RCode.ServFail | RCode.Refused | RCode.NotImp | RCode.FormErr => true
      case _                                                             => false

    def send(query: DnsQuery, server: DnsServer): Either[DnsError, DnsResponse] =
      send(query, server, config.timeout)

    def send(
        query: DnsQuery,
        server: DnsServer,
        timeout: Duration
    ): Either[DnsError, DnsResponse] =
      val resolvedQuery =
        if query.id.isDefined then query
        else query.copy(id = Some(rng.nextInt(0x10000)))
      attempt(resolvedQuery, server, timeout)
        .flatMap: response =>
          if config.fallbackToTcp && server.transport == DnsTransport.Udp && response.header.truncated
          then
            val tcpServer = server.copy(transport = DnsTransport.Tcp)
            attempt(resolvedQuery, tcpServer, timeout)
          else Right(response)

    private def attempt(
        query: DnsQuery,
        server: DnsServer,
        timeout: Duration
    ): Either[DnsError, DnsResponse] =
      val start     = System.nanoTime()
      val remaining = deadline.fold(timeout)(end => timeout.min(Duration.ofNanos(end - start)))
      if remaining.isNegative || remaining.isZero then
        Left(DnsError.Timeout(remaining.max(Duration.ZERO)))
      else
        val result = SyncTransport.send(query, server, remaining, config.maxUdpPayloadSize)
        config.observer.emit(
          DnsEvent.Attempt(
            server,
            query.question.recordType,
            Duration.ofNanos(System.nanoTime() - start),
            result.map(_.effectiveRCode)
          )
        )
        result

  final private class InMemoryDnsClient(
      records: Map[DomainName, Vector[ResourceRecord[RecordData]]]
  ) extends DnsClient:
    def resolve[A <: RecordData](
        domain: DomainName,
        recordType: RecordType[A]
    ): Either[DnsError, Vector[ResourceRecord[A]]] = records.get(domain) match
      case None      => Left(DnsError.NxDomain(domain))
      case Some(rrs) =>
        val resp = DnsResponse(
          header = responseHeader(0, RCode.NoError, rrs.size),
          questions = Vector(DnsQuestion(domain, recordType)),
          answers = rrs,
          authorities = Vector.empty,
          additionals = Vector.empty
        )
        val (_, matched, _) = resp.answersFor(domain, recordType, DnsClass.IN)
        Right(matched)

    def send(query: DnsQuery): Either[DnsError, DnsResponse] =
      val domain = query.question.name
      val id     = query.id.getOrElse(0)
      records.get(domain) match
        case None =>
          Right(
            DnsResponse(
              header = responseHeader(id, RCode.NxDomain, 0),
              questions = Vector(query.question),
              answers = Vector.empty,
              authorities = Vector.empty,
              additionals = Vector.empty
            )
          )
        case Some(rrs) =>
          Right(
            DnsResponse(
              header = responseHeader(id, RCode.NoError, rrs.size),
              questions = Vector(query.question),
              answers = rrs,
              authorities = Vector.empty,
              additionals = Vector.empty
            )
          )

    def send(query: DnsQuery, server: DnsServer): Either[DnsError, DnsResponse] = send(query)

    def send(
        query: DnsQuery,
        server: DnsServer,
        timeout: Duration
    ): Either[DnsError, DnsResponse] = send(query)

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
