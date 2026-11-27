package dns.sync

import dns.*
import java.io.DataInputStream
import java.net.{BindException, DatagramPacket, DatagramSocket, Inet4Address, InetAddress, ServerSocket}
import munit.FunSuite
import scala.annotation.tailrec
import scala.concurrent.duration.*

class DnsClientSuite extends FunSuite:

   private def buildAResponse(
       id: Int,
       domain: DomainName,
       ip: Array[Byte],
       truncated: Boolean = false,
       rcode: RCode = RCode.NoError
   ): Array[Byte] =
      val out               = new java.io.ByteArrayOutputStream(64)
      val flagsHi           = if truncated then 0x83 else 0x81 // QR=1, RD=1, TC=truncated
      val flagsLo           = 0x80 | (rcode.code & 0x0f)       // RA=1, RCODE
      val anCount           = if rcode == RCode.NoError then 1 else 0
      def u16(v: Int): Unit = { out.write((v >>> 8) & 0xff); out.write(v & 0xff) }
      u16(id)
      out.write(flagsHi); out.write(flagsLo)
      u16(1); u16(anCount); u16(0); u16(0)
      for label <- domain.labels do
         val b = label.getBytes(java.nio.charset.StandardCharsets.US_ASCII)
         out.write(b.length); out.write(b)
      out.write(0)
      u16(RecordType.A.code); u16(DnsClass.IN.code)
      if anCount == 1 then
         out.write(0xc0); out.write(0x0c)
         u16(RecordType.A.code); u16(DnsClass.IN.code)
         out.write(0); out.write(0); out.write(0); out.write(60)
         u16(4)
         out.write(ip)
      out.toByteArray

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

   test("inMemory client resolves typed records, handles NODATA and NXDOMAIN"):
      val domain = domain"api.example.com"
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
      assertEquals(client.resolve(domain, RecordType.AAAA), Right(Vector.empty))
      assertEquals(
        client.resolve("missing.example.com", RecordType.A),
        Left(DnsError.NxDomain(domain"missing.example.com"))
      )
      assert(client.resolve("bad..domain", RecordType.A).isLeft)

   test("resolves A record over real loopback UDP socket"):
      val serverSocket = new DatagramSocket(0, InetAddress.getLoopbackAddress)
      val serverThread = new Thread(() =>
        try
           val buf = new Array[Byte](1500)
           val pkt = new DatagramPacket(buf, buf.length)
           serverSocket.receive(pkt)
           val req      = DnsCodec.decode(java.util.Arrays.copyOf(buf, pkt.getLength)).toOption.get
           val respData = buildAResponse(req.header.id, req.questions.head.name, Array[Byte](93, 184.toByte, 216.toByte, 34))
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

   test("automatically falls back to TCP when UDP response has TC=1 (truncated)"):
      val (tcpServer, udpServer, port) = bindTcpAndUdp()

      val udpThread = new Thread(() =>
        try
           val buf = new Array[Byte](1500)
           val pkt = new DatagramPacket(buf, buf.length)
           udpServer.receive(pkt)
           val req      = DnsCodec.decode(java.util.Arrays.copyOf(buf, pkt.getLength)).toOption.get
           val respData = buildAResponse(req.header.id, req.questions.head.name, Array[Byte](1, 1, 1, 1), truncated = true)
           udpServer.send(new DatagramPacket(respData, respData.length, pkt.getAddress, pkt.getPort))
        catch case _: Exception => ())

      val tcpThread = new Thread(() =>
        try
           val conn = tcpServer.accept()
           try
              val in     = new DataInputStream(conn.getInputStream)
              val len    = in.readUnsignedShort()
              val reqBuf = new Array[Byte](len)
              in.readFully(reqBuf)
              val req    = DnsCodec.decode(reqBuf).toOption.get
              val full   = buildAResponse(req.header.id, req.questions.head.name, Array[Byte](8, 8, 8, 8), truncated = false)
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
         assertEquals(res.map(_.map(_.data.address.getHostAddress)), Right(Vector("8.8.8.8")))
      finally
         udpServer.close()
         tcpServer.close()
         udpThread.join(2000)
         tcpThread.join(2000)

   test("ignores stray mismatched UDP packet and accepts valid response before deadline"):
      val serverSocket = new DatagramSocket(0, InetAddress.getLoopbackAddress)
      val serverThread = new Thread(() =>
        try
           val buf = new Array[Byte](1500)
           val pkt = new DatagramPacket(buf, buf.length)
           serverSocket.receive(pkt)
           val req     = DnsCodec.decode(java.util.Arrays.copyOf(buf, pkt.getLength)).toOption.get
           val wrongId = (req.header.id + 1) & 0xffff
           val stray   = buildAResponse(wrongId, req.questions.head.name, Array[Byte](9, 9, 9, 9))
           val valid   = buildAResponse(req.header.id, req.questions.head.name, Array[Byte](1, 2, 3, 4))
           serverSocket.send(new DatagramPacket(stray, stray.length, pkt.getAddress, pkt.getPort))
           serverSocket.send(new DatagramPacket(valid, valid.length, pkt.getAddress, pkt.getPort))
        catch case _: Exception => ())
      serverThread.start()

      try
         val client = DnsClient.forServer(DnsServer.udp("127.0.0.1", serverSocket.getLocalPort), timeout = 2.seconds)
         val res    = client.resolve(domain"example.com", RecordType.A)
         assertEquals(res.map(_.map(_.data.address.getHostAddress)), Right(Vector("1.2.3.4")))
      finally
         serverSocket.close()
         serverThread.join(2000)

   test("fails over to secondary server when primary returns REFUSED"):
      val primary   = new DatagramSocket(0, InetAddress.getLoopbackAddress)
      val secondary = new DatagramSocket(0, InetAddress.getLoopbackAddress)

      val t1 = new Thread(() =>
        try
           val buf = new Array[Byte](1500)
           val pkt = new DatagramPacket(buf, buf.length)
           primary.receive(pkt)
           val req = DnsCodec.decode(java.util.Arrays.copyOf(buf, pkt.getLength)).toOption.get
           val ref = buildAResponse(req.header.id, req.questions.head.name, Array[Byte](0, 0, 0, 0), rcode = RCode.Refused)
           primary.send(new DatagramPacket(ref, ref.length, pkt.getAddress, pkt.getPort))
        catch case _: Exception => ())

      val t2 = new Thread(() =>
        try
           val buf = new Array[Byte](1500)
           val pkt = new DatagramPacket(buf, buf.length)
           secondary.receive(pkt)
           val req = DnsCodec.decode(java.util.Arrays.copyOf(buf, pkt.getLength)).toOption.get
           val ok  = buildAResponse(req.header.id, req.questions.head.name, Array[Byte](4, 3, 2, 1))
           secondary.send(new DatagramPacket(ok, ok.length, pkt.getAddress, pkt.getPort))
        catch case _: Exception => ())

      t1.start(); t2.start()

      try
         val config = DnsClientConfig(
           servers = Vector(
             DnsServer.udp("127.0.0.1", primary.getLocalPort),
             DnsServer.udp("127.0.0.1", secondary.getLocalPort)
           ),
           timeout = 2.seconds
         )
         val res = DnsClient(config).resolve(domain"example.com", RecordType.A)
         assertEquals(res.map(_.map(_.data.address.getHostAddress)), Right(Vector("4.3.2.1")))
      finally
         primary.close(); secondary.close()
         t1.join(2000); t2.join(2000)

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

   test("resolves short String name using searchDomains/ndots while DomainName stays absolute"):
      val serverSocket = new DatagramSocket(0, InetAddress.getLoopbackAddress)
      val serverThread = new Thread(() =>
        try
           val buf = new Array[Byte](1500)
           val pkt = new DatagramPacket(buf, buf.length)
           serverSocket.receive(pkt)
           val req = DnsCodec.decode(java.util.Arrays.copyOf(buf, pkt.getLength)).toOption.get
           if req.questions.head.name == domain"orders.default.svc.cluster.local" then
              val respData = buildAResponse(req.header.id, req.questions.head.name, Array[Byte](10, 42, 0, 7))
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
