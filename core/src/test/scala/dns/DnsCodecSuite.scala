package dns

import java.net.{Inet4Address, Inet6Address, InetAddress}
import munit.FunSuite
import scala.concurrent.duration.*

class DnsCodecSuite extends FunSuite:
   private def hex(s: String): Array[Byte] =
      val clean = s.replaceAll("\\s+", "")
      clean.grouped(2).map(Integer.parseInt(_, 16).toByte).toArray

   test("encodes a standard A query according to RFC 1035"):
      val query   = DnsQuery(domain"example.com", RecordType.A, id = Some(0x1234))
      val encoded = DnsCodec.encode(query)

      val expected = hex(
        """12 34 01 00 00 01 00 00 00 00 00 00
        |07 65 78 61 6d 70 6c 65 03 63 6f 6d 00
        |00 01 00 01""".stripMargin
      )
      assertEquals(encoded.toVector, expected.toVector)

   test("decodes an A response with RFC 1035 pointer compression"):
      val packet = hex(
        """12 34 81 80 00 01 00 01 00 00 00 00
        |07 65 78 61 6d 70 6c 65 03 63 6f 6d 00
        |00 01 00 01
        |c0 0c 00 01 00 01 00 00 0e 10 00 04
        |5d b8 d8 22""".stripMargin
      )

      val res = DnsCodec.decode(packet).fold(err => fail(s"Decode failed: $err"), identity)
      assertEquals(res.header.id, 0x1234)
      assertEquals(res.header.isResponse, true)
      assertEquals(res.header.opcode, Opcode.Query)
      assertEquals(res.header.recursionDesired, true)
      assertEquals(res.header.recursionAvailable, true)
      assertEquals(res.header.rcode, RCode.NoError)
      assertEquals(res.questions, Vector(DnsQuestion(DomainName.unsafe("example.com"), RecordType.A, DnsClass.IN)))

      val aRecords = res.answersOf(RecordType.A)
      assertEquals(aRecords.length, 1)
      assertEquals(aRecords.head.name, DomainName.unsafe("example.com"))
      assertEquals(aRecords.head.ttl, 3600.seconds)
      assertEquals(aRecords.head.data.address, InetAddress.getByName("93.184.216.34").asInstanceOf[Inet4Address])

   test("decodes AAAA, CNAME, MX, TXT, and SRV records"):
      // Query: example.com (offset 12)
      // Answers:
      //  1) CNAME -> www.example.com (using pointer 0xc00c for example.com)
      //  2) AAAA  -> 2001:db8::1
      //  3) MX    -> 10 mail.example.com (using pointer 0xc00c)
      //  4) TXT   -> ["v=spf1", " -all"]
      //  5) SRV   -> prio=10 weight=20 port=443 target=api.example.com (using pointer 0xc00c)
      val packet = hex(
        """ab cd 81 80 00 01 00 05 00 00 00 00
        |07 65 78 61 6d 70 6c 65 03 63 6f 6d 00
        |00 01 00 01
        |c0 0c 00 05 00 01 00 00 00 3c 00 06  03 77 77 77 c0 0c
        |c0 0c 00 1c 00 01 00 00 00 78 00 10  20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01
        |c0 0c 00 0f 00 01 00 00 01 2c 00 09  00 0a 04 6d 61 69 6c c0 0c
        |c0 0c 00 10 00 01 00 00 00 1e 00 0d  06 76 3d 73 70 66 31 05 20 2d 61 6c 6c
        |c0 0c 00 21 00 01 00 00 00 0a 00 0c  00 0a 00 14 01 bb 03 61 70 69 c0 0c""".stripMargin
      )

      val res = DnsCodec.decode(packet).fold(err => fail(s"Decode failed: $err"), identity)
      assertEquals(res.answersOf(RecordType.CNAME).map(_.data), Vector(RecordData.CNAME(DomainName.unsafe("www.example.com"))))
      assertEquals(
        res.answersOf(RecordType.AAAA).map(_.data),
        Vector(RecordData.AAAA(InetAddress.getByName("2001:db8::1").asInstanceOf[Inet6Address]))
      )
      assertEquals(
        res.answersOf(RecordType.MX).map(_.data),
        Vector(RecordData.MX(10, DomainName.unsafe("mail.example.com")))
      )
      assertEquals(
        res.answersOf(RecordType.TXT).map(_.data),
        Vector(RecordData.TXT(Vector("v=spf1", " -all")))
      )
      assertEquals(
        res.answersOf(RecordType.SRV).map(_.data),
        Vector(RecordData.SRV(10, 20, 443, DomainName.unsafe("api.example.com")))
      )

   test("preserves unknown record types as RecordData.Unknown"):
      val packet = hex(
        """00 01 81 80 00 01 00 01 00 00 00 00
        |07 65 78 61 6d 70 6c 65 03 63 6f 6d 00
        |00 ff 00 01
        |c0 0c 01 01 00 01 00 00 00 3c 00 03  de ad be""".stripMargin
      )
      val res = DnsCodec.decode(packet).fold(err => fail(s"Decode failed: $err"), identity)
      assertEquals(
        res.answers.head.data,
        RecordData.Unknown(257, Vector(0xde.toByte, 0xad.toByte, 0xbe.toByte))
      )

   test("rejects compression pointer self-loop"):
      val loopPacket = hex(
        """00 01 81 80 00 01 00 00 00 00 00 00
        |c0 0c 00 01 00 01""".stripMargin
      )
      assertEquals(DnsCodec.decode(loopPacket), Left(DnsError.CompressionLoop(12)))

   test("rejects two-node forward compression pointer cycle"):
      val cyclePacket = hex(
        """00 01 81 80 00 01 00 00 00 00 00 00
        |c0 0e c0 0c 00 01 00 01""".stripMargin
      )
      assertEquals(DnsCodec.decode(cyclePacket), Left(DnsError.InvalidPointer(12, 14)))

   test("decodes IPv4-mapped AAAA address without ClassCastException"):
      // ::ffff:192.0.2.1
      val packet = hex(
        """00 01 81 80 00 01 00 01 00 00 00 00
        |07 65 78 61 6d 70 6c 65 03 63 6f 6d 00
        |00 1c 00 01
        |c0 0c 00 1c 00 01 00 00 00 3c 00 10
        |00 00 00 00 00 00 00 00 00 00 ff ff c0 00 02 01""".stripMargin
      )
      val res  = DnsCodec.decode(packet).fold(err => fail(s"Decode failed: $err"), identity)
      val aaaa = res.answersOf(RecordType.AAAA)
      assertEquals(aaaa.length, 1)
      assertEquals(aaaa.head.data.address.getAddress.toVector, hex("00 00 00 00 00 00 00 00 00 00 ff ff c0 00 02 01").toVector)

   test("encodes EDNS0 OPT pseudo-record when ednsPayloadSize > 512"):
      val query    = DnsQuery(domain"example.com", RecordType.A, id = Some(0x1234), ednsPayloadSize = Some(1232))
      val encoded  = DnsCodec.encode(query)
      val expected = hex(
        """12 34 01 00 00 01 00 00 00 00 00 01
        |07 65 78 61 6d 70 6c 65 03 63 6f 6d 00
        |00 01 00 01
        |00 00 29 04 d0 00 00 00 00 00 00""".stripMargin
      )
      assertEquals(encoded.toVector, expected.toVector)

   test("decodes wire labels containing spaces (DNS-SD) and treats MSB-set TTL as 0 (RFC 2181)"):
      // "My Printer.local" with TTL = 0x8000003c (MSB set -> 0s)
      val packet = hex(
        """00 02 81 80 00 01 00 01 00 00 00 00
        |0a 4d 79 20 50 72 69 6e 74 65 72 05 6c 6f 63 61 6c 00
        |00 01 00 01
        |c0 0c 00 01 00 01 80 00 00 3c 00 04 0a 00 00 01""".stripMargin
      )
      val res = DnsCodec.decode(packet).fold(err => fail(s"Decode failed: $err"), identity)
      assertEquals(res.answers.head.name.value, "my printer.local")
      assertEquals(res.answers.head.ttl, 0.seconds)

   test("validateAgainst checks QR, opcode, ID, and question match (RFC 5452)"):
      val query       = DnsQuery(domain"example.com", RecordType.A, id = Some(0x1234))
      val validPacket = hex(
        """12 34 81 80 00 01 00 01 00 00 00 00
        |07 65 78 61 6d 70 6c 65 03 63 6f 6d 00
        |00 01 00 01
        |c0 0c 00 01 00 01 00 00 00 3c 00 04 5d b8 d8 22""".stripMargin
      )
      val res = DnsCodec.decode(validPacket).toOption.get
      assert(res.validateAgainst(query).isRight)
      assert(res.validateAgainst(DnsQuery(domain"other.com", RecordType.A, id = Some(0x1234))).isLeft)
      assert(res.validateAgainst(DnsQuery(domain"example.com", RecordType.AAAA, id = Some(0x1234))).isLeft)
      assert(res.validateAgainst(DnsQuery(domain"example.com", RecordType.A, id = Some(0x9999))).isLeft)

   test("preserves exact label boundaries when a wire label contains a literal dot"):
      // Label 1 = "a.b" (03 61 2e 62), Label 2 = "com" (03 63 6f 6d)
      val dottedPacket = hex(
        """00 03 81 80 00 01 00 00 00 00 00 00
        |03 61 2e 62 03 63 6f 6d 00
        |00 01 00 01""".stripMargin
      )
      val res = DnsCodec.decode(dottedPacket).toOption.get
      assertNotEquals(res.questions.head.name, domain"a.b.com")
      assertEquals(res.questions.head.name.labels, Vector("a.b", "com"))

   test("answersFor follows CNAME chain and filters out unrelated owner names"):
      val ip1  = InetAddress.getByName("1.1.1.1").asInstanceOf[Inet4Address]
      val ip2  = InetAddress.getByName("9.9.9.9").asInstanceOf[Inet4Address]
      val resp = DnsResponse(
        header = DnsHeader.query(1).copy(isResponse = true, anCount = 3),
        questions = Vector(DnsQuestion(domain"app.example.com", RecordType.A)),
        answers = Vector(
          ResourceRecord(domain"app.example.com", DnsClass.IN, 60.seconds, RecordData.CNAME(domain"lb.example.com")),
          ResourceRecord(domain"lb.example.com", DnsClass.IN, 60.seconds, RecordData.A(ip1)),
          ResourceRecord(domain"evil.example.com", DnsClass.IN, 60.seconds, RecordData.A(ip2))
        ),
        authorities = Vector.empty,
        additionals = Vector.empty
      )
      val (terminal, matched, followedCname) = resp.answersFor(domain"app.example.com", RecordType.A)
      assertEquals(terminal, domain"lb.example.com")
      assertEquals(followedCname, true)
      assertEquals(matched.map(_.data.address), Vector(ip1))

   test("decodes EDNS0 OPT extended RCODE (BADVERS = 16)"):
      val badversPacket = hex(
        """00 04 81 80 00 01 00 00 00 00 00 01
        |07 65 78 61 6d 70 6c 65 03 63 6f 6d 00
        |00 01 00 01
        |00 00 29 04 d0 01 00 00 00 00 00""".stripMargin
      )
      val res = DnsCodec.decode(badversPacket).fold(err => fail(s"Decode failed: $err"), identity)
      assertEquals(res.effectiveRCode, RCode.BadVers)
      assertEquals(res.rcodeError(domain"example.com"), Some(DnsError.UnexpectedRCode(RCode.BadVers)))

   test("rejects out-of-bounds pointer and truncated header"):
      assert(DnsCodec.decode(hex("00 01 02")).isLeft)
      val badPtr = hex(
        """00 01 81 80 00 01 00 00 00 00 00 00
        |c0 ff 00 01 00 01""".stripMargin
      )
      assertEquals(DnsCodec.decode(badPtr), Left(DnsError.InvalidPointer(12, 255)))

   test("TCP framing round-trips cleanly"):
      val payload      = DnsCodec.encode(DnsQuery(domain"example.com", RecordType.A, id = Some(42)))
      val roundTripped = for
         framed   <- DnsCodec.frameTcp(payload)
         unframed <- DnsCodec.unframeTcp(framed)
      yield unframed

      assertEquals(roundTripped.map(_.toVector), Right(payload.toVector))
