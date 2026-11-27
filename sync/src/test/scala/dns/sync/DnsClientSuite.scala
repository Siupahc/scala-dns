package dns.sync

import dns.*
import java.io.DataInputStream
import java.net.{BindException, DatagramPacket, DatagramSocket, Inet4Address, InetAddress, ServerSocket}
import munit.FunSuite
import scala.annotation.tailrec
import scala.concurrent.duration.*

class DnsClientSuite extends FunSuite:

   private def buildAResponse(id: Int, ip: Array[Byte], truncated: Boolean = false): Array[Byte] =
      val flagsHi = if truncated then 0x83 else 0x81 // QR=1, RD=1, TC=truncated
      Array[Byte](
        ((id >>> 8) & 0xff).toByte,
        (id & 0xff).toByte,
        flagsHi.toByte,
        0x80.toByte, // RA=1, RCODE=0
        0x00,
        0x01, // QDCOUNT=1
        0x00,
        0x01, // ANCOUNT=1
        0x00,
        0x00,
        0x00,
        0x00,
        // Question: example.com A IN
        0x07,
        'e',
        'x',
        'a',
        'm',
        'p',
        'l',
        'e',
        0x03,
        'c',
        'o',
        'm',
        0x00,
        0x00,
        0x01,
        0x00,
        0x01,
        // Answer: pointer to 0x0c, A IN, TTL 60, RDLENGTH 4, IP
        0xc0.toByte,
        0x0c,
        0x00,
        0x01,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x3c,
        0x00,
        0x04,
        ip(0),
        ip(1),
        ip(2),
        ip(3)
      )

   test("inMemory client resolves typed records, handles NODATA and NXDOMAIN"):
      val domain = DomainName.unsafe("api.example.com")
      val ip     = InetAddress.getByName("10.0.0.1").asInstanceOf[Inet4Address]
      val client = DnsClient.inMemory(
        Map(
          domain -> Vector(
            ResourceRecord(domain, DnsClass.IN, 60.seconds, RecordData.A(ip)),
            ResourceRecord(domain, DnsClass.IN, 60.seconds, RecordData.TXT(Vector("v=1")))
          )
        )
      )

      assertEquals(client.resolve("api.example.com", RecordType.A).map(_.map(_.data.address)), Right(Vector(ip)))
      assertEquals(client.resolve(domain, RecordType.TXT).map(_.flatMap(_.data.strings)), Right(Vector("v=1")))
      // NODATA: domain exists, but no AAAA record
      assertEquals(client.resolve(domain, RecordType.AAAA), Right(Vector.empty))
      // NXDOMAIN: unknown domain
      assertEquals(
        client.resolve("missing.example.com", RecordType.A),
        Left(DnsError.NxDomain(DomainName.unsafe("missing.example.com")))
      )
      // Invalid domain string
      assert(client.resolve("bad..domain", RecordType.A).isLeft)

   test("resolves A record over real loopback UDP socket"):
      val serverSocket = new DatagramSocket(0, InetAddress.getLoopbackAddress)
      val serverThread = new Thread(() =>
        try
           val buf = new Array[Byte](512)
           val pkt = new DatagramPacket(buf, buf.length)
           serverSocket.receive(pkt)
           val reqId    = ((buf(0) & 0xff) << 8) | (buf(1) & 0xff)
           val respData = buildAResponse(reqId, Array[Byte](93, 184.toByte, 216.toByte, 34))
           serverSocket.send(new DatagramPacket(respData, respData.length, pkt.getAddress, pkt.getPort))
        catch case _: Exception => ())
      serverThread.start()

      try
         val client = DnsClient.forServer(DnsServer.udp("127.0.0.1", serverSocket.getLocalPort), timeout = 2.seconds)
         val res    = client.resolve("example.com", RecordType.A)
         assertEquals(res.map(_.map(_.data.address.getHostAddress)), Right(Vector("93.184.216.34")))
         assertEquals(res.map(_.map(_.ttl)), Right(Vector(60.seconds)))
      finally
         serverSocket.close()
         serverThread.join(2000)

   @tailrec
   private def bindTcpAndUdp(attemptsLeft: Int = 20): (ServerSocket, DatagramSocket, Int) =
      val tcp  = new ServerSocket(0, 1, InetAddress.getLoopbackAddress)
      val port = tcp.getLocalPort
      try (tcp, new DatagramSocket(port, InetAddress.getLoopbackAddress), port)
      catch
         case e: BindException =>
           tcp.close()
           if attemptsLeft <= 1 then throw e
           else bindTcpAndUdp(attemptsLeft - 1)

   test("automatically falls back to TCP when UDP response has TC=1 (truncated)"):
      val (tcpServer, udpServer, port) = bindTcpAndUdp()

      val udpThread = new Thread(() =>
        try
           val buf = new Array[Byte](512)
           val pkt = new DatagramPacket(buf, buf.length)
           udpServer.receive(pkt)
           val reqId    = ((buf(0) & 0xff) << 8) | (buf(1) & 0xff)
           val respData = buildAResponse(reqId, Array[Byte](1, 1, 1, 1), truncated = true)
           udpServer.send(new DatagramPacket(respData, respData.length, pkt.getAddress, pkt.getPort))
        catch case _: Exception => ())

      val tcpThread = new Thread(() =>
        try
           val conn = tcpServer.accept()
           try
              val in  = new DataInputStream(conn.getInputStream)
              val len = in.readUnsignedShort()
              val req = new Array[Byte](len)
              in.readFully(req)
              val reqId  = ((req(0) & 0xff) << 8) | (req(1) & 0xff)
              val full   = buildAResponse(reqId, Array[Byte](8, 8, 8, 8), truncated = false)
              val framed = DnsCodec.frameTcp(full).toOption.get
              conn.getOutputStream.write(framed)
              conn.getOutputStream.flush()
           finally conn.close()
        catch case _: Exception => ())

      udpThread.start()
      tcpThread.start()

      try
         val client = DnsClient.forServer(DnsServer.udp("127.0.0.1", port), timeout = 2.seconds)
         val res    = client.resolve("example.com", RecordType.A)
         // Must return the IP from the TCP fallback (8.8.8.8), not the truncated UDP one (1.1.1.1)
         assertEquals(res.map(_.map(_.data.address.getHostAddress)), Right(Vector("8.8.8.8")))
      finally
         udpServer.close()
         tcpServer.close()
         udpThread.join(2000)
         tcpThread.join(2000)

   test("rejects response with mismatched transaction ID"):
      val serverSocket = new DatagramSocket(0, InetAddress.getLoopbackAddress)
      val serverThread = new Thread(() =>
        try
           val buf = new Array[Byte](512)
           val pkt = new DatagramPacket(buf, buf.length)
           serverSocket.receive(pkt)
           val reqId    = ((buf(0) & 0xff) << 8) | (buf(1) & 0xff)
           val wrongId  = (reqId + 1) & 0xffff
           val respData = buildAResponse(wrongId, Array[Byte](1, 2, 3, 4))
           serverSocket.send(new DatagramPacket(respData, respData.length, pkt.getAddress, pkt.getPort))
        catch case _: Exception => ())
      serverThread.start()

      try
         val client = DnsClient.forServer(DnsServer.udp("127.0.0.1", serverSocket.getLocalPort), timeout = 2.seconds)
         val res    = client.resolve("example.com", RecordType.A)
         assert(res.left.exists(_.isInstanceOf[DnsError.ResponseMismatch]))
      finally
         serverSocket.close()
         serverThread.join(2000)

   test("DnsClientConfig.fromSystem loads a resolv.conf file and falls back when missing"):
      val tmp = java.nio.file.Files.createTempFile("resolv", ".conf")
      try
         java.nio.file.Files.writeString(
           tmp,
           """nameserver 10.96.0.10
             |search default.svc.cluster.local
             |options ndots:5 timeout:2 attempts:3
             |""".stripMargin
         )
         val loaded = DnsClientConfig.fromSystem(tmp)
         assertEquals(loaded.servers, Vector(DnsServer.udp("10.96.0.10")))
         assertEquals(loaded.searchDomains, Vector(domain"default.svc.cluster.local"))
         assertEquals(loaded.ndots, 5)
         assertEquals(loaded.timeout, 2.seconds)
         assertEquals(loaded.retries, 2)
      finally java.nio.file.Files.deleteIfExists(tmp)

      val missing = DnsClientConfig.fromSystem(java.nio.file.Path.of("non-existent-resolv-conf-file"))
      assertEquals(missing, DnsClientConfig.default)

   test("resolves short name using searchDomains and ndots over UDP"):
      val serverSocket = new DatagramSocket(0, InetAddress.getLoopbackAddress)
      val serverThread = new Thread(() =>
        try
           val buf = new Array[Byte](512)
           val pkt = new DatagramPacket(buf, buf.length)
           serverSocket.receive(pkt)
           val req = DnsCodec.decode(java.util.Arrays.copyOf(buf, pkt.getLength)).toOption.get
           if req.questions.head.name == domain"orders.default.svc.cluster.local" then
              val respData = buildAResponse(req.header.id, Array[Byte](10, 42, 0, 7))
              serverSocket.send(new DatagramPacket(respData, respData.length, pkt.getAddress, pkt.getPort))
        catch case _: Exception => ())
      serverThread.start()

      try
         val config = DnsClientConfig(
           servers = Vector(DnsServer.udp("127.0.0.1", serverSocket.getLocalPort)),
           searchDomains = Vector(domain"default.svc.cluster.local"),
           ndots = 5,
           timeout = 2.seconds
         )
         val client = DnsClient(config)
         val res    = client.resolve("orders", RecordType.A)
         assertEquals(res.map(_.map(_.data.address.getHostAddress)), Right(Vector("10.42.0.7")))
      finally
         serverSocket.close()
         serverThread.join(2000)
