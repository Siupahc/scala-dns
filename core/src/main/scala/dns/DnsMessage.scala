package dns

import scala.concurrent.duration.FiniteDuration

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
    ttl: FiniteDuration,
    data: A
)

/** A DNS query ready to be encoded and sent to a resolver.
  *
  * When `id` is `None`, the client automatically assigns a cryptographically random 16-bit transaction ID before sending.
  */
final case class DnsQuery(
    question: DnsQuestion,
    id: Option[Int],
    recursionDesired: Boolean
)

object DnsQuery:
   def apply(
       domain: DomainName,
       recordType: RecordType[? <: RecordData],
       id: Option[Int] = None,
       recursionDesired: Boolean = true,
       dnsClass: DnsClass = DnsClass.IN
   ): DnsQuery = DnsQuery(
     question = DnsQuestion(domain, recordType, dnsClass),
     id = id.map(_ & 0xffff),
     recursionDesired = recursionDesired
   )

/** A decoded DNS response message (RFC 1035 §4.1). */
final case class DnsResponse(
    header: DnsHeader,
    questions: Vector[DnsQuestion],
    answers: Vector[ResourceRecord[RecordData]],
    authorities: Vector[ResourceRecord[RecordData]],
    additionals: Vector[ResourceRecord[RecordData]]
):
   /** Extracts answer records matching the requested [[RecordType]] with full type safety. */
   def answersOf[A <: RecordData](recordType: RecordType[A]): Vector[ResourceRecord[A]] = answers.collect:
      case rr if matchesType(rr.data, recordType) =>
        rr.asInstanceOf[ResourceRecord[A]]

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
      case (RecordType.Unknown(c), u: RecordData.Unknown) => u.typeCode == c
      case _                                              => false
