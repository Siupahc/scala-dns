package ch.siupahc.dns.ziodns

import ch.siupahc.dns.*
import java.io.{ByteArrayOutputStream, DataInputStream}
import java.net.{
  BindException,
  DatagramPacket,
  DatagramSocket,
  Inet4Address,
  Inet6Address,
  InetAddress,
  ServerSocket
}
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicInteger
import scala.annotation.tailrec
import zio.*
import zio.test.*

object DnsClientSpec extends ZIOSpecDefault:

  private def buildAResponse(
      id: Int,
      domain: DomainName,
      ip: Array[Byte],
      ttlSeconds: Int = 60,
      truncated: Boolean = false
  ): Array[Byte] =
    val out               = new ByteArrayOutputStream(64)
    val flagsHi           = if truncated then 0x83 else 0x81
    def u16(v: Int): Unit =
      out.write((v >>> 8) & 0xff); out.write(v & 0xff)
    def u32(v: Int): Unit =
      u16(v >>> 16); u16(v & 0xffff)
    u16(id); out.write(flagsHi); out.write(0x80)
    u16(1); u16(1); u16(0); u16(0)
    writeDomain(out, domain)
    u16(RecordType.A.code); u16(DnsClass.IN.code)
    out.write(0xc0); out.write(0x0c)
    u16(RecordType.A.code); u16(DnsClass.IN.code)
    u32(ttlSeconds); u16(4); out.write(ip)
    out.toByteArray

  private def buildNxDomainWithSoa(
      id: Int,
      domain: DomainName,
      soaMinimumSeconds: Int
  ): Array[Byte] =
    val out               = new ByteArrayOutputStream(96)
    def u16(v: Int): Unit =
      out.write((v >>> 8) & 0xff); out.write(v & 0xff)
    def u32(v: Int): Unit =
      u16(v >>> 16); u16(v & 0xffff)
    u16(id); out.write(0x81); out.write(0x83)
    u16(1); u16(0); u16(1); u16(0)
    writeDomain(out, domain)
    u16(RecordType.A.code); u16(DnsClass.IN.code)
    out.write(0xc0); out.write(0x0c)
    u16(RecordType.SOA.code); u16(DnsClass.IN.code)
    u32(300)
    val rdata = new ByteArrayOutputStream(48)
    writeDomain(rdata, domain"ns1.example.com")
    writeDomain(rdata, domain"admin.example.com")
    def ru32(v: Int): Unit =
      rdata.write((v >>> 24) & 0xff); rdata.write((v >>> 16) & 0xff); rdata.write((v >>> 8) & 0xff);
      rdata.write(v & 0xff)
    ru32(1); ru32(3600); ru32(600); ru32(86400); ru32(soaMinimumSeconds)
    val rdataBytes = rdata.toByteArray
    u16(rdataBytes.length)
    out.write(rdataBytes)
    out.toByteArray

  private def writeDomain(out: ByteArrayOutputStream, domain: DomainName): Unit =
    for label <- domain.labels do
      val b = label.getBytes(StandardCharsets.US_ASCII)
      out.write(b.length); out.write(b)
    out.write(0)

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

  private def withMockUdpServer[R, E, A](
      handler: (DatagramSocket, DatagramPacket, Array[Byte]) => Unit
  )(use: Int => ZIO[R, E, A]): ZIO[R, E, A] = ZIO.acquireReleaseWith(
    ZIO.succeed {
      val socket = new DatagramSocket(0, InetAddress.getLoopbackAddress)
      val thread = new Thread(() =>
        while !socket.isClosed do
          try
            val buf = new Array[Byte](1500)
            val pkt = new DatagramPacket(buf, buf.length)
            socket.receive(pkt)
            handler(socket, pkt, buf)
          catch case _: Exception => ()
      )
      thread.setDaemon(true)
      thread.start()
      (socket, thread)
    }
  ) { case (socket, thread) =>
    ZIO.succeed {
      socket.close()
      thread.join(1000)
    }
  } { case (socket, _) => use(socket.getLocalPort) }

  def spec: Spec[TestEnvironment, Any] = suite("ZIO DnsClientSpec")(
    test("inMemory layer resolves typed records, lookupAddresses, NODATA, and NXDOMAIN") {
      val ip4   = InetAddress.getByName("10.0.0.1").asInstanceOf[Inet4Address]
      val ip6   = InetAddress.getByName("2001:db8::1").asInstanceOf[Inet6Address]
      val layer = DnsClient.inMemory(
        Map(
          domain"api.example.com" -> Chunk(
            ResourceRecord(domain"api.example.com", DnsClass.IN, 60.seconds, RecordData.A(ip4)),
            ResourceRecord(domain"api.example.com", DnsClass.IN, 60.seconds, RecordData.AAAA(ip6)),
            ResourceRecord(
              domain"api.example.com",
              DnsClass.IN,
              60.seconds,
              RecordData.TXT(Vector("token=abc"))
            )
          )
        )
      )

      (for
        a      <- DnsClient.lookupIpv4("api.example.com")
        addrs  <- DnsClient.lookupAddresses(domain"api.example.com")
        txt    <- DnsClient.resolveTxt(domain"api.example.com")
        nodata <- DnsClient.resolveMx(domain"api.example.com")
        nx     <- DnsClient.resolveA("missing.example.com").exit
      yield assertTrue(
        a == Chunk(ip4),
        addrs == Chunk(ip4, ip6),
        txt.flatMap(_.data.strings) == Chunk("token=abc"),
        nodata.isEmpty,
        nx == Exit.fail(DnsError.NxDomain(domain"missing.example.com"))
      )).provide(layer)
    },
    test("resolves static /etc/hosts entries BEFORE searchDomains without hitting the network") {
      val hitCount = new AtomicInteger(0)
      withMockUdpServer { (socket, pkt, buf) =>
        hitCount.incrementAndGet()
        val req      = DnsCodec.decode(java.util.Arrays.copyOf(buf, pkt.getLength)).toOption.get
        val respData =
          buildAResponse(req.header.id, req.questions.head.name, Array[Byte](9, 9, 9, 9))
        socket.send(new DatagramPacket(respData, respData.length, pkt.getAddress, pkt.getPort))
      } { port =>
        val hosts  = HostsFile.parse("127.0.0.1 localhost\n10.0.0.5 db\n")
        val config = DnsClientConfig(
          servers = NonEmptyChunk(DnsServer.udp("127.0.0.1", port)),
          searchDomains = Chunk(domain"default.svc.cluster.local"),
          ndots = 5,
          hosts = hosts,
          timeout = 2.seconds
        )

        (for
          v4    <- DnsClient.lookupIpv4("localhost")
          addrs <- DnsClient.lookupAddresses("db")
        yield assertTrue(
          v4.map(_.getHostAddress) == Chunk("127.0.0.1"),
          addrs.map(_.getHostAddress) == Chunk("10.0.0.5"),
          hitCount.get() == 0
        )).provide(DnsClient.configured(config))
      }
    },
    test("caches responses according to TTL and decrements remaining TTL under TestClock") {
      val hitCount = new AtomicInteger(0)
      withMockUdpServer { (socket, pkt, buf) =>
        hitCount.incrementAndGet()
        val req      = DnsCodec.decode(java.util.Arrays.copyOf(buf, pkt.getLength)).toOption.get
        val respData = buildAResponse(
          req.header.id,
          req.questions.head.name,
          Array[Byte](93, 184.toByte, 216.toByte, 34),
          ttlSeconds = 60
        )
        socket.send(new DatagramPacket(respData, respData.length, pkt.getAddress, pkt.getPort))
      } { port =>
        val config = DnsClientConfig(
          servers = NonEmptyChunk(DnsServer.udp("127.0.0.1", port)),
          timeout = 2.seconds
        )

        (for
          first  <- DnsClient.resolveA(domain"example.com")
          _      <- TestClock.adjust(20.seconds)
          second <- DnsClient.resolveA(domain"example.com")
          hitsAfterCache = hitCount.get()
          _     <- TestClock.adjust(41.seconds)
          third <- DnsClient.resolveA(domain"example.com")
          hitsAfterExpiry = hitCount.get()
        yield assertTrue(
          first.map(_.data.address.getHostAddress) == Chunk("93.184.216.34"),
          first.head.ttl == 60.seconds,
          second.head.ttl == 40.seconds,
          third.head.ttl == 60.seconds,
          hitsAfterCache == 1,
          hitsAfterExpiry == 2
        )).provide(DnsClient.configured(config))
      }
    },
    test("caches negative NXDOMAIN responses using SOA minimum TTL (RFC 2308)") {
      val hitCount = new AtomicInteger(0)
      withMockUdpServer { (socket, pkt, buf) =>
        hitCount.incrementAndGet()
        val req      = DnsCodec.decode(java.util.Arrays.copyOf(buf, pkt.getLength)).toOption.get
        val respData =
          buildNxDomainWithSoa(req.header.id, req.questions.head.name, soaMinimumSeconds = 30)
        socket.send(new DatagramPacket(respData, respData.length, pkt.getAddress, pkt.getPort))
      } { port =>
        val config = DnsClientConfig(
          servers = NonEmptyChunk(DnsServer.udp("127.0.0.1", port)),
          timeout = 2.seconds
        )

        (for
          first  <- DnsClient.resolveA(domain"nope.example.com").exit
          second <- DnsClient
            .resolveAAAA(domain"nope.example.com")
            .exit // domain-wide NXDOMAIN hit!
          hitsWhileCached = hitCount.get()
          _     <- TestClock.adjust(31.seconds)
          third <- DnsClient.resolveA(domain"nope.example.com").exit
          hitsAfterExpiry = hitCount.get()
        yield assertTrue(
          first == Exit.fail(DnsError.NxDomain(domain"nope.example.com")),
          second == first,
          third == first,
          hitsWhileCached == 1,
          hitsAfterExpiry == 2
        )).provide(DnsClient.configured(config))
      }
    },
    test("single-flight deduplicates 50 concurrent fibers and survives leader interruption") {
      val hitCount        = new AtomicInteger(0)
      val requestReceived = new java.util.concurrent.CountDownLatch(1)
      withMockUdpServer { (socket, pkt, buf) =>
        hitCount.incrementAndGet()
        requestReceived.countDown()
        Thread.sleep(80)
        val req      = DnsCodec.decode(java.util.Arrays.copyOf(buf, pkt.getLength)).toOption.get
        val respData = buildAResponse(
          req.header.id,
          req.questions.head.name,
          Array[Byte](1, 2, 3, 4),
          ttlSeconds = 60
        )
        socket.send(new DatagramPacket(respData, respData.length, pkt.getAddress, pkt.getPort))
      } { port =>
        val config = DnsClientConfig(
          servers = NonEmptyChunk(DnsServer.udp("127.0.0.1", port)),
          timeout = 2.seconds
        )

        (for
          leader <- DnsClient.resolveA(domain"example.com").fork
          _ <- ZIO.attemptBlocking(requestReceived.await(2, java.util.concurrent.TimeUnit.SECONDS))
          joiners <- ZIO.foreachPar(1 to 49)(_ => DnsClient.resolveA(domain"example.com")).fork
          _       <- leader.interrupt
          results <- joiners.join
        yield assertTrue(
          hitCount.get() == 1,
          results.forall(_.map(_.data.address.getHostAddress) == Chunk("1.2.3.4"))
        )).provide(DnsClient.configured(config))
      }
    },
    test("automatically falls back to TCP when UDP response has TC=1") {
      ZIO.acquireReleaseWith(
        ZIO.attemptBlocking(bindTcpAndUdp())
      ) { case (tcp, udp, _) => ZIO.succeed { udp.close(); tcp.close() } } {
        case (tcpServer, udpServer, port) =>
          val udpFiberEff = ZIO.attemptBlockingCancelable {
            val buf = new Array[Byte](1500)
            val pkt = new DatagramPacket(buf, buf.length)
            udpServer.receive(pkt)
            val req      = DnsCodec.decode(java.util.Arrays.copyOf(buf, pkt.getLength)).toOption.get
            val respData = buildAResponse(
              req.header.id,
              req.questions.head.name,
              Array[Byte](1, 1, 1, 1),
              truncated = true
            )
            udpServer.send(
              new DatagramPacket(respData, respData.length, pkt.getAddress, pkt.getPort)
            )
          }(ZIO.succeed(udpServer.close())).ignore

          val tcpFiberEff = ZIO.attemptBlockingCancelable {
            val conn = tcpServer.accept()
            try
              val in     = new DataInputStream(conn.getInputStream)
              val len    = in.readUnsignedShort()
              val reqBuf = new Array[Byte](len)
              in.readFully(reqBuf)
              val req  = DnsCodec.decode(reqBuf).toOption.get
              val full = buildAResponse(
                req.header.id,
                req.questions.head.name,
                Array[Byte](8, 8, 8, 8),
                truncated = false
              )
              val framed = DnsCodec.frameTcp(full).toOption.get
              conn.getOutputStream.write(framed)
              conn.getOutputStream.flush()
            finally conn.close()
          }(ZIO.succeed(tcpServer.close())).ignore

          val config = DnsClientConfig(
            servers = NonEmptyChunk(DnsServer.udp("127.0.0.1", port)),
            timeout = 2.seconds,
            cache = CacheConfig.disabled
          )

          for
            udpF <- udpFiberEff.fork
            tcpF <- tcpFiberEff.fork
            res  <- DnsClient.resolveA(domain"example.com").provide(DnsClient.configured(config))
            _    <- udpF.interrupt *> tcpF.interrupt
          yield assertTrue(res.map(_.data.address.getHostAddress) == Chunk("8.8.8.8"))
      }
    }
  )
