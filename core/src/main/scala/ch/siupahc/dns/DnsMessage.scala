package ch.siupahc.dns

import java.time.Duration
import scala.math.Ordering.Implicits.infixOrderingOps
import scala.annotation.tailrec

/** A DNS question entry (RFC 1035 §4.1.2). */
final case class DnsQuestion(
    name: DomainName,
    recordType: RecordType[? <: RecordData],
    dnsClass: DnsClass = DnsClass.IN
)

/** A DNS Resource Record (RFC 1035 §4.1.3). */
final case class ResourceRecord[+A <: RecordData](
    name: DomainName,
    dnsClass: DnsClass,
    ttl: Duration,
    data: A
)

/** A DNS query ready to be encoded and sent to a resolver.
  *
  *   - When `id` is `None`, the client automatically assigns a cryptographically random 16-bit
  *     transaction ID before sending.
  *   - When `ednsPayloadSize` is `Some(size)` with `size > 512`, an EDNS0 `OPT` pseudo-record (RFC
  *     6891) is included in the additional section.
  */
final case class DnsQuery(
    question: DnsQuestion,
    id: Option[Int],
    recursionDesired: Boolean,
    ednsPayloadSize: Option[Int]
)

object DnsQuery:
  def apply(
      domain: DomainName,
      recordType: RecordType[? <: RecordData],
      id: Option[Int] = None,
      recursionDesired: Boolean = true,
      dnsClass: DnsClass = DnsClass.IN,
      ednsPayloadSize: Option[Int] = None
  ): DnsQuery = DnsQuery(
    question = DnsQuestion(domain, recordType, dnsClass),
    id = id.map(_ & 0xffff),
    recursionDesired = recursionDesired,
    ednsPayloadSize = ednsPayloadSize.filter(_ > 512).map(_.min(0xffff))
  )

/** A decoded DNS response message (RFC 1035 §4.1). */
final case class DnsResponse(
    header: DnsHeader,
    questions: Vector[DnsQuestion],
    answers: Vector[ResourceRecord[RecordData]],
    authorities: Vector[ResourceRecord[RecordData]],
    additionals: Vector[ResourceRecord[RecordData]]
):
  /** Effective 12-bit RCODE combining the 4-bit header RCODE with the upper 8-bit extended RCODE
    * from an EDNS0 `OPT` record in `additionals`, if present (RFC 6891 §6.1.3).
    */
  def effectiveRCode: RCode = additionals.collectFirst {
    case ResourceRecord(name, _, _, opt: RecordData.OPT) if name.isRoot => opt
  } match
    case Some(opt) if opt.extendedRCode != 0 =>
      RCode.fromCode(((opt.extendedRCode & 0xff) << 4) | (header.rcode.code & 0x0f))
    case _ =>
      header.rcode

  /** Validates this response against the sent [[DnsQuery]] (RFC 1035 §7.3 & RFC 5452). */
  def validateAgainst(query: DnsQuery): Either[DnsError, DnsResponse] =
    DnsResponse.validateHeaderAndQuestions(header, questions, query).map(_ => this)

  /** Maps a non-`NoError` [[effectiveRCode]] to its corresponding [[DnsError]]. */
  def rcodeError(domain: DomainName): Option[DnsError] = effectiveRCode match
    case RCode.NoError  => None
    case RCode.NxDomain => Some(DnsError.NxDomain(domain))
    case RCode.ServFail =>
      Some(DnsError.ServFail(s"Resolver returned SERVFAIL for ${domain.value}"))
    case RCode.Refused => Some(DnsError.Refused(s"Resolver refused query for ${domain.value}"))
    case RCode.FormErr =>
      Some(DnsError.FormatError(s"Resolver returned FORMERR for ${domain.value}"))
    case RCode.NotImp =>
      Some(DnsError.NotImplemented(s"Resolver returned NOTIMP for ${domain.value}"))
    case other => Some(DnsError.UnexpectedRCode(other))

  /** Computes the negative caching TTL from an authoritative `SOA` record matching `dnsClass` per
    * RFC 2308 §3 (`min(SOA.ttl, SOA.minimum)`), if present in the authority section.
    */
  def negativeTtl(dnsClass: DnsClass = DnsClass.IN): Option[Duration] = authorities.collectFirst:
    case ResourceRecord(_, rrClass, rrTtl, soa: RecordData.SOA) if rrClass == dnsClass =>
      if rrTtl.compareTo(soa.minimum) <= 0 then rrTtl else soa.minimum

  /** Low-level extractor returning all answer records matching the requested [[RecordType]],
    * regardless of owner name or class (useful for `dig`-style inspection).
    */
  def answersOf[A <: RecordData](recordType: RecordType[A]): Vector[ResourceRecord[A]] =
    answers.collect:
      case rr if matchesType(rr.data, recordType) =>
        rr.asInstanceOf[ResourceRecord[A]]

  /** High-level RFC 1034 §4.3.2 answer extractor: follows any `CNAME` chain starting from `domain`
    * (with cycle protection) and returns only answer records whose owner matches the terminal name
    * and whose class matches `dnsClass`.
    *
    * Returned TTLs are capped by the traversed aliases. Raw records are available in `answers`.
    * Returns `(terminalDomain, matchingRecords, followedCname)`.
    */
  def answersFor[A <: RecordData](
      domain: DomainName,
      recordType: RecordType[A],
      dnsClass: DnsClass = DnsClass.IN
  ): (DomainName, Vector[ResourceRecord[A]], Boolean) =
    val (terminal, records, aliasTtl) = answersWithAliasTtl(domain, recordType, dnsClass)
    (terminal, records, aliasTtl.isDefined)

  private[dns] def answersWithAliasTtl[A <: RecordData](
      domain: DomainName,
      recordType: RecordType[A],
      dnsClass: DnsClass
  ): (DomainName, Vector[ResourceRecord[A]], Option[Duration]) =
    @tailrec
    def followCnames(
        current: DomainName,
        visited: Set[DomainName],
        aliasTtl: Option[Duration]
    ): (DomainName, Option[Duration]) =
      if recordType == RecordType.CNAME then (current, aliasTtl)
      else
        answers.collectFirst {
          case ResourceRecord(rrName, rrClass, ttl, RecordData.CNAME(target))
              if rrName == current && rrClass == dnsClass =>
            (target, ttl)
        } match
          case Some((next, ttl)) if !visited.contains(next) =>
            followCnames(next, visited + next, Some(aliasTtl.fold(ttl)(_.min(ttl))))
          case _ =>
            (current, aliasTtl)

    val (terminal, aliasTtl) = followCnames(domain, Set(domain), None)
    val matched              = answers.collect:
      case rr
          if rr.name == terminal && rr.dnsClass == dnsClass && matchesType(rr.data, recordType) =>
        rr.asInstanceOf[ResourceRecord[A]]
    val effective =
      aliasTtl.fold(matched)(limit => matched.map(rr => rr.copy(ttl = rr.ttl.min(limit))))
    (terminal, effective, aliasTtl)

  private def matchesType[A <: RecordData](
      data: RecordData,
      recordType: RecordType[A]
  ): Boolean = (recordType, data) match
    case (RecordType.A, _: RecordData.A)                => true
    case (RecordType.NS, _: RecordData.NS)              => true
    case (RecordType.CNAME, _: RecordData.CNAME)        => true
    case (RecordType.SOA, _: RecordData.SOA)            => true
    case (RecordType.PTR, _: RecordData.PTR)            => true
    case (RecordType.MX, _: RecordData.MX)              => true
    case (RecordType.TXT, _: RecordData.TXT)            => true
    case (RecordType.AAAA, _: RecordData.AAAA)          => true
    case (RecordType.SRV, _: RecordData.SRV)            => true
    case (RecordType.OPT, _: RecordData.OPT)            => true
    case (RecordType.Unknown(c), u: RecordData.Unknown) => u.typeCode == c
    case _                                              => false

object DnsResponse:
  /** Validates a decoded header and question section against the sent [[DnsQuery]] before decoding
    * answer/authority/additional sections (RFC 1035 §7.3 & RFC 5452).
    */
  def validateHeaderAndQuestions(
      header: DnsHeader,
      questions: Vector[DnsQuestion],
      query: DnsQuery
  ): Either[DnsError, Unit] =
    val expectedId = query.id.getOrElse(0) & 0xffff
    if !header.isResponse then
      Left(DnsError.ResponseMismatch("Received DNS packet with QR=0 (query) instead of response"))
    else if header.opcode != Opcode.Query then
      Left(DnsError.ResponseMismatch(s"Unexpected response opcode: ${header.opcode}"))
    else if header.id != expectedId then
      Left(
        DnsError.ResponseMismatch(
          s"Transaction ID mismatch: expected $expectedId, got ${header.id}"
        )
      )
    else if questions.size != 1 || questions.head != query.question then
      Left(
        DnsError.ResponseMismatch(
          s"Response question mismatch: expected ${query.question}, got $questions"
        )
      )
    else Right(())
