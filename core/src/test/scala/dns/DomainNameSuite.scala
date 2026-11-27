package dns

import munit.FunSuite

class DomainNameSuite extends FunSuite:
   test("parses standard domain name and normalizes case and trailing dot"):
      val parsed = DomainName.fromString("Example.COM.")
      assertEquals(parsed.map(_.value), Right("example.com"))
      assertEquals(parsed.map(_.fqdn), Right("example.com."))
      assertEquals(parsed.map(_.labels), Right(Vector("example", "com")))
      assertEquals(parsed.map(_.wireLength), Right(13)) // 1+7 + 1+3 + 1

   test("parses root domain"):
      val parsed = DomainName.fromString(".")
      assertEquals(parsed, Right(DomainName.Root))
      assertEquals(parsed.map(_.isRoot), Right(true))
      assertEquals(parsed.map(_.labels), Right(Vector.empty))
      assertEquals(parsed.map(_.wireLength), Right(1))

   test("accepts SRV underscore service labels"):
      val parsed = DomainName.fromString("_grpc._tcp.orders.svc.cluster.local")
      assert(parsed.isRight)
      assertEquals(
        parsed.map(_.labels),
        Right(Vector("_grpc", "_tcp", "orders", "svc", "cluster", "local"))
      )

   test("rejects empty string and empty labels"):
      assert(DomainName.fromString("").isLeft)
      assert(DomainName.fromString("..").isLeft)
      assert(DomainName.fromString(".example.com").isLeft)
      assert(DomainName.fromString("foo..bar.com").isLeft)

   test("enforces RFC 1035 label max length (63 octets)"):
      val okLabel  = "a" * 63
      val badLabel = "a" * 64
      assert(DomainName.fromString(s"$okLabel.com").isRight)
      assert(DomainName.fromString(s"$badLabel.com").isLeft)

   test("enforces RFC 1035 total wire length (255 octets)"):
      // 4 labels of 60 chars = 4 * 61 = 244 + 1 (root) = 245 <= 255 -> valid
      val ok = Vector.fill(4)("a" * 60).mkString(".")
      assert(DomainName.fromString(ok).isRight)
      // 5 labels of 60 chars = 5 * 61 + 1 = 306 > 255 -> invalid
      val tooLong = Vector.fill(5)("a" * 60).mkString(".")
      assert(DomainName.fromString(tooLong).isLeft)

   test("rejects whitespace and non-ASCII characters"):
      assert(DomainName.fromString("ex ample.com").isLeft)
      assert(DomainName.fromString("éxample.com").isLeft)

   test("domain interpolator validates literals at compile time"):
      val d = domain"GitHub.COM."
      assertEquals(d.value, "github.com")
      assertEquals(domain".", DomainName.Root)
      assert(compileErrors("""domain"foo..bar"""").nonEmpty)
      assert(compileErrors("""val x = "a"; domain"${x}.com"""").nonEmpty)
