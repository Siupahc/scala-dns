package dns.sync

import dns.*
import java.security.SecureRandom
import scala.annotation.{tailrec, targetName}
import scala.concurrent.duration.*

/** Synchronous DNS client built purely on the JVM standard library (0 external dependencies).
  *
  * Offers two API levels:
  *   - High-level typed resolution via [[resolve]]
  *   - Low-level dig-style full message inspection via [[send]]
  */
trait DnsClient:
   /** Resolves records of the given [[RecordType]] for a validated [[DomainName]]. */
   def resolve[A <: RecordData](
       domain: DomainName,
       recordType: RecordType[A]
   ): Either[DnsError, Vector[ResourceRecord[A]]]

   /** Resolves records of the given [[RecordType]] from a raw domain string. */
   @targetName("resolveString")
   def resolve[A <: RecordData](
       domain: String,
       recordType: RecordType[A]
   ): Either[DnsError, Vector[ResourceRecord[A]]] = DomainName.fromString(domain).flatMap(resolve(_, recordType))

   /** Sends a [[DnsQuery]] using the client's configured servers, retries, and TCP fallback. */
   def send(query: DnsQuery): Either[DnsError, DnsResponse]

   /** Sends a [[DnsQuery]] directly to a specific [[DnsServer]] using the client's default timeout. */
   def send(query: DnsQuery, server: DnsServer): Either[DnsError, DnsResponse]

   /** Sends a [[DnsQuery]] directly to a specific [[DnsServer]] with an explicit timeout. */
   def send(
       query: DnsQuery,
       server: DnsServer,
       timeout: FiniteDuration
   ): Either[DnsError, DnsResponse]

object DnsClient:
   /** Creates a client with default settings (Cloudflare + Google, 3s timeout, automatic TCP fallback). */
   def default(): DnsClient = apply(DnsClientConfig.default)

   /** Creates a client configured from the system `/etc/resolv.conf` (with fallback to [[default]]). */
   def fromSystem(): DnsClient = apply(DnsClientConfig.fromSystem())

   /** Creates a client configured with the given [[DnsClientConfig]]. */
   def apply(config: DnsClientConfig): DnsClient = new LiveDnsClient(config)

   /** Creates a client targeting a single [[DnsServer]]. */
   def forServer(server: DnsServer, timeout: FiniteDuration = 3.seconds): DnsClient =
     apply(DnsClientConfig(servers = Vector(server), timeout = timeout))

   /** Creates a deterministic in-memory client for unit tests without any network I/O. */
   def inMemory(records: Map[DomainName, Vector[ResourceRecord[RecordData]]]): DnsClient = new InMemoryDnsClient(records)

   final private class LiveDnsClient(config: DnsClientConfig) extends DnsClient:
      private val rng        = new SecureRandom()
      private val resolvConf = ResolvConf(searchDomains = config.searchDomains, ndots = config.ndots)

      def resolve[A <: RecordData](
          domain: DomainName,
          recordType: RecordType[A]
      ): Either[DnsError, Vector[ResourceRecord[A]]] = resolveCandidates(domain, resolvConf.candidates(domain), recordType)

      @targetName("resolveString")
      override def resolve[A <: RecordData](
          domain: String,
          recordType: RecordType[A]
      ): Either[DnsError, Vector[ResourceRecord[A]]] =
        for
           base       <- DomainName.fromString(domain)
           candidates <- resolvConf.candidates(domain)
           records    <- resolveCandidates(base, candidates, recordType)
        yield records

      private def resolveCandidates[A <: RecordData](
          original: DomainName,
          candidates: Vector[DomainName],
          recordType: RecordType[A]
      ): Either[DnsError, Vector[ResourceRecord[A]]] =
         @tailrec
         def loop(
             remaining: List[DomainName],
             sawNoData: Boolean
         ): Either[DnsError, Vector[ResourceRecord[A]]] = remaining match
            case Nil =>
              if sawNoData then Right(Vector.empty)
              else Left(DnsError.NxDomain(original))
            case candidate :: rest =>
              resolveSingle(candidate, recordType) match
                 case Right(records) if records.nonEmpty => Right(records)
                 case Right(_)                           => loop(rest, sawNoData = true)
                 case Left(_: DnsError.NxDomain)         => loop(rest, sawNoData)
                 case Left(err)                          => Left(err)

         loop(candidates.toList, sawNoData = false)

      private def resolveSingle[A <: RecordData](
          domain: DomainName,
          recordType: RecordType[A]
      ): Either[DnsError, Vector[ResourceRecord[A]]] =
         val query = DnsQuery(domain = domain, recordType = recordType)
         send(query).flatMap: response =>
            response.header.rcode match
               case RCode.NoError  => Right(response.answersOf(recordType))
               case RCode.NxDomain => Left(DnsError.NxDomain(domain))
               case RCode.ServFail => Left(DnsError.ServFail(s"Resolver returned SERVFAIL for ${domain.value}"))
               case RCode.Refused  => Left(DnsError.Refused(s"Resolver refused query for ${domain.value}"))
               case RCode.FormErr  => Left(DnsError.FormatError(s"Resolver returned FORMERR for ${domain.value}"))
               case other          => Left(DnsError.MalformedPacket(s"Unexpected DNS RCODE: $other"))

      def send(query: DnsQuery): Either[DnsError, DnsResponse] =
        if config.servers.isEmpty then Left(DnsError.MalformedPacket("No DNS servers configured"))
        else
           val maxAttempts = config.retries.max(0) + 1

           @tailrec
           def tryServer(
               server: DnsServer,
               attemptsLeft: Int,
               lastError: DnsError
           ): Either[(DnsError, Boolean), DnsResponse] =
             if attemptsLeft <= 0 then Left((lastError, true)) // exhausted retries -> fail over
             else
                send(query, server, config.timeout) match
                   case Right(resp) if resp.header.rcode == RCode.ServFail =>
                     Left((DnsError.ServFail(s"Server ${server.host}:${server.port} returned SERVFAIL"), true))
                   case Right(resp) =>
                     Right(resp)
                   case Left(err @ (_: DnsError.Timeout | _: DnsError.NetworkFailure)) =>
                     tryServer(server, attemptsLeft - 1, err)
                   case Left(err) =>
                     Left((err, false)) // non-retryable error -> abort immediately

           @tailrec
           def tryServers(remaining: List[DnsServer], lastError: DnsError): Either[DnsError, DnsResponse] = remaining match
              case Nil            => Left(lastError)
              case server :: rest =>
                tryServer(server, maxAttempts, lastError) match
                   case Right(resp)        => Right(resp)
                   case Left((err, true))  => tryServers(rest, err)
                   case Left((err, false)) => Left(err)

           tryServers(config.servers.toList, DnsError.MalformedPacket("No DNS servers attempted"))

      def send(query: DnsQuery, server: DnsServer): Either[DnsError, DnsResponse] = send(query, server, config.timeout)

      def send(
          query: DnsQuery,
          server: DnsServer,
          timeout: FiniteDuration
      ): Either[DnsError, DnsResponse] =
         val resolvedQuery = if query.id.isDefined then query else query.copy(id = Some(rng.nextInt(0x10000)))
         SyncTransport
           .send(resolvedQuery, server, timeout, config.maxUdpPayloadSize)
           .flatMap: response =>
              if config.fallbackToTcp && server.transport == DnsTransport.Udp && response.header.truncated then
                 val tcpServer = server.copy(transport = DnsTransport.Tcp)
                 SyncTransport.send(resolvedQuery, tcpServer, timeout, config.maxUdpPayloadSize)
              else Right(response)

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
           Right(resp.answersOf(recordType))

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
          timeout: FiniteDuration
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
