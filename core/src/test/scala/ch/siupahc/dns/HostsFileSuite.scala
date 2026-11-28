package ch.siupahc.dns

import java.net.{Inet4Address, Inet6Address, InetAddress}
import munit.FunSuite

class HostsFileSuite extends FunSuite:

  test("parses IPv4 and IPv6 entries with aliases and comments"):
    val content =
      """# Loopback
        |127.0.0.1   localhost localhost.localdomain # inline comment
        |::1         localhost ip6-localhost
        |10.0.0.5    db.internal db
        |10.0.0.6    db.internal
        |fe80::1%eth0 linklocal.internal
        |not-an-ip   ignored.example.com
        |""".stripMargin

    val hosts = HostsFile.parse(content)
    assertEquals(
      hosts.lookupA(domain"localhost"),
      Vector(InetAddress.getByName("127.0.0.1").asInstanceOf[Inet4Address])
    )
    assertEquals(
      hosts.lookupAAAA(domain"localhost"),
      Vector(InetAddress.getByName("::1").asInstanceOf[Inet6Address])
    )
    assertEquals(hosts.lookupAddresses(domain"localhost").size, 2)
    assertEquals(
      hosts.lookupA(domain"db.internal").map(_.getHostAddress),
      Vector("10.0.0.5", "10.0.0.6")
    )
    assertEquals(hosts.lookupA(domain"db").map(_.getHostAddress), Vector("10.0.0.5"))
    assertEquals(hosts.lookupAAAA(domain"linklocal.internal").size, 1)
    assertEquals(hosts.lookupAddresses(domain"ignored.example.com"), Vector.empty)

  test("lookupRecords returns zero-TTL records for A/AAAA and None when absent"):
    val hosts = HostsFile.parse("127.0.0.1 app.local\n")
    val aRes  = hosts.lookupRecords(domain"app.local", RecordType.A)
    assert(aRes.exists(rrs => rrs.size == 1 && rrs.head.ttl.isZero))
    assertEquals(hosts.lookupRecords(domain"app.local", RecordType.AAAA), None)
    assertEquals(hosts.lookupRecords(domain"app.local", RecordType.TXT), None)

  test("strips leading BOM and rejects ambiguous octal-style IPv4 literals"):
    val hosts = HostsFile.parse("\uFEFF127.0.0.1 bom.local\n010.0.0.1 octal.local\n")
    assertEquals(hosts.lookupA(domain"bom.local").map(_.getHostAddress), Vector("127.0.0.1"))
    assertEquals(hosts.lookupA(domain"octal.local"), Vector.empty)
