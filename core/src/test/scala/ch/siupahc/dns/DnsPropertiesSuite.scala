package ch.siupahc.dns

import munit.ScalaCheckSuite
import org.scalacheck.Gen
import org.scalacheck.Prop.*

class DnsPropertiesSuite extends ScalaCheckSuite:

  private val genLabel: Gen[String] =
    for
      len   <- Gen.choose(1, 20)
      chars <- Gen.listOfN(len, Gen.oneOf(Gen.alphaNumChar, Gen.const('-'), Gen.const('_')))
    yield chars.mkString

  private val genDomainName: Gen[DomainName] =
    Gen.frequency(
      1 -> Gen.const(DomainName.Root),
      9 -> (for
        count  <- Gen.choose(1, 5)
        labels <- Gen.listOfN(count, genLabel)
      yield DomainName.fromLabels(labels.toVector).toOption.get)
    )

  private val genRecordType: Gen[RecordType[? <: RecordData]] =
    Gen.oneOf(
      RecordType.A,
      RecordType.NS,
      RecordType.CNAME,
      RecordType.SOA,
      RecordType.PTR,
      RecordType.MX,
      RecordType.TXT,
      RecordType.AAAA,
      RecordType.SRV
    )

  // Mix purely random bytes with pointer-heavy bytes (0xC0..0xFF) to stress compression decoding
  private val genWireBytes: Gen[Array[Byte]] =
    for
      len   <- Gen.choose(0, 512)
      bytes <- Gen.listOfN(
        len,
        Gen.frequency(
          3 -> Gen.choose(Byte.MinValue, Byte.MaxValue),
          1 -> Gen.choose(0xc0, 0xff).map(_.toByte),
          1 -> Gen.const(0.toByte)
        )
      )
    yield bytes.toArray

  property("DnsCodec.decode never throws on arbitrary or pointer-heavy wire bytes"):
    forAll(genWireBytes): bytes =>
      val res = DnsCodec.decode(bytes)
      res.isLeft || res.isRight

  property("DnsCodec.decodeHeaderAndQuestions and unframeTcp never throw on arbitrary bytes"):
    forAll(genWireBytes): bytes =>
      val r1 = DnsCodec.decodeHeaderAndQuestions(bytes)
      val r2 = DnsCodec.unframeTcp(bytes)
      (r1.isLeft || r1.isRight) && (r2.isLeft || r2.isRight)

  property("DnsQuery encode -> decode round-trips header, question, and optional EDNS0 OPT"):
    forAll(
      genDomainName,
      genRecordType,
      Gen.choose(0, 0xffff),
      Gen.oneOf(true, false),
      Gen.oneOf(None, Some(1232))
    ): (domain, recordType, id, rd, edns) =>
      val query =
        DnsQuery(domain, recordType, id = Some(id), recursionDesired = rd, ednsPayloadSize = edns)
      val encoded = DnsCodec.encode(query)
      val decoded = DnsCodec.decode(encoded)
      decoded match
        case Right(msg) =>
          val optOk = edns match
            case Some(size) =>
              msg.additionals.collectFirst {
                case ResourceRecord(n, _, _, opt: RecordData.OPT) if n.isRoot => opt.udpPayloadSize
              } == Some(size)
            case None =>
              msg.additionals.isEmpty
          msg.header.id == id &&
          !msg.header.isResponse &&
          msg.header.recursionDesired == rd &&
          msg.questions == Vector(query.question) &&
          optOk
        case Left(_) =>
          false

  property("DomainName.fromString never throws and enforces RFC 1035 invariants"):
    forAll: (raw: String) =>
      DomainName.fromString(raw) match
        case Left(_)     => true
        case Right(name) =>
          name.wireLength <= DomainName.MaxWireLength &&
          name.labels.forall(l => l.nonEmpty && l.length <= DomainName.MaxLabelLength) &&
          DomainName.fromString(name.fqdn) == Right(name)

  property("ResolvConf.parse and HostsFile.parse never throw on arbitrary input"):
    forAll: (raw: String) =>
      val rc    = ResolvConf.parse(raw)
      val hosts = HostsFile.parse(raw)
      rc.ndots >= 0 && rc.ndots <= ResolvConf.MaxNdots &&
      hosts.ipv4 != null && hosts.ipv6 != null
