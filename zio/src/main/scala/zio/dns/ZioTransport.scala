package zio.dns

import dns.*
import java.io.{DataInputStream, EOFException, IOException}
import java.net.{DatagramPacket, DatagramSocket, InetAddress, InetSocketAddress, Socket, SocketTimeoutException}
import java.util.Arrays
import scala.annotation.tailrec
import scala.concurrent.duration.FiniteDuration
import zio.*

private[dns] object ZioTransport:

   def send(
       query: DnsQuery,
       server: DnsServer,
       timeout: Duration,
       maxUdpPayloadSize: Int
   ): IO[DnsError, DnsResponse] = ZIO
     .suspendSucceed:
        val deadlineNanos = java.lang.System.nanoTime() + timeout.toNanos
        server.transport match
           case DnsTransport.Udp => sendUdp(query, server, timeout, deadlineNanos, maxUdpPayloadSize)
           case DnsTransport.Tcp => sendTcp(query, server, timeout, deadlineNanos)
     .timeoutFail(DnsError.Timeout(toScalaFinite(timeout)))(timeout)

   private def sendUdp(
       query: DnsQuery,
       server: DnsServer,
       timeout: Duration,
       deadlineNanos: Long,
       maxUdpPayloadSize: Int
   ): IO[DnsError, DnsResponse] = ZIO.acquireReleaseWith(
     ZIO.attemptBlocking(new DatagramSocket()).refineOrDie(mapIoError(timeout))
   )(socket => ZIO.succeed(socket.close())): socket =>
      ZIO
        .attemptBlockingCancelable {
          val remoteAddr = InetAddress.getByName(server.host)
          socket.connect(remoteAddr, server.port)

          val reqBytes = DnsCodec.encode(query)
          socket.send(new DatagramPacket(reqBytes, reqBytes.length))

          val buf = new Array[Byte](maxUdpPayloadSize.max(512))

          @tailrec
          def receiveValid(): Either[DnsError, DnsResponse] =
             val remMs = remainingMillis(deadlineNanos)
             if remMs <= 0 then Left(DnsError.Timeout(toScalaFinite(timeout)))
             else
                socket.setSoTimeout(remMs)
                val resPkt = new DatagramPacket(buf, buf.length)
                socket.receive(resPkt)
                val raw = Arrays.copyOf(buf, resPkt.getLength)
                DnsCodec.decodeHeaderAndQuestions(raw) match
                   case Right((header, questions)) =>
                     DnsResponse.validateHeaderAndQuestions(header, questions, query) match
                        case Left(_) =>
                          receiveValid()
                        case Right(_) if header.truncated =>
                          DnsCodec.decode(raw) match
                             case Right(resp) => Right(resp)
                             case Left(_)     =>
                               Right(DnsResponse(header, questions, Vector.empty, Vector.empty, Vector.empty))
                        case Right(_) =>
                          DnsCodec.decode(raw)
                   case Left(_) =>
                     receiveValid()

          receiveValid()
        }(ZIO.succeed(socket.close()))
        .refineOrDie(mapIoError(timeout))
        .flatMap(ZIO.fromEither)

   private def sendTcp(
       query: DnsQuery,
       server: DnsServer,
       timeout: Duration,
       deadlineNanos: Long
   ): IO[DnsError, DnsResponse] = ZIO
     .fromEither(DnsCodec.frameTcp(DnsCodec.encode(query)))
     .flatMap: framed =>
        ZIO.acquireReleaseWith(
          ZIO.attemptBlocking(new Socket()).refineOrDie(mapIoError(timeout))
        )(socket => ZIO.succeed(socket.close())): socket =>
           ZIO
             .attemptBlockingCancelable {
               val connectMs = remainingMillis(deadlineNanos)
               if connectMs <= 0 then Left(DnsError.Timeout(toScalaFinite(timeout)))
               else
                  socket.connect(new InetSocketAddress(server.host, server.port), connectMs)

                  val writeMs = remainingMillis(deadlineNanos)
                  if writeMs <= 0 then Left(DnsError.Timeout(toScalaFinite(timeout)))
                  else
                     socket.setSoTimeout(writeMs)
                     val out = socket.getOutputStream
                     out.write(framed)
                     out.flush()

                     val in = new DataInputStream(socket.getInputStream)
                     for
                        lenBytes <- readExactWithDeadline(socket, in, 2, deadlineNanos, timeout)
                        len = ((lenBytes(0) & 0xff) << 8) | (lenBytes(1) & 0xff)
                        body  <- readExactWithDeadline(socket, in, len, deadlineNanos, timeout)
                        resp  <- DnsCodec.decode(body)
                        valid <- resp.validateAgainst(query)
                     yield valid
             }(ZIO.succeed(socket.close()))
             .refineOrDie(mapIoError(timeout))
             .flatMap(ZIO.fromEither)

   private def readExactWithDeadline(
       socket: Socket,
       in: DataInputStream,
       length: Int,
       deadlineNanos: Long,
       timeout: Duration
   ): Either[DnsError, Array[Byte]] =
      val buf = new Array[Byte](length)

      @tailrec
      def loop(offset: Int): Either[DnsError, Array[Byte]] =
        if offset >= length then Right(buf)
        else
           val remMs = remainingMillis(deadlineNanos)
           if remMs <= 0 then Left(DnsError.Timeout(toScalaFinite(timeout)))
           else
              socket.setSoTimeout(remMs)
              val n = in.read(buf, offset, length - offset)
              if n < 0 then Left(DnsError.UnexpectedEof(offset, length - offset, 0))
              else loop(offset + n)

      loop(0)

   private def remainingMillis(deadlineNanos: Long): Int =
      val remNanos = deadlineNanos - java.lang.System.nanoTime()
      if remNanos <= 0L then 0
      else ((remNanos + 999_999L) / 1_000_000L).min(Int.MaxValue.toLong).toInt

   private def toScalaFinite(d: Duration): FiniteDuration = FiniteDuration(d.toNanos, java.util.concurrent.TimeUnit.NANOSECONDS)

   private def mapIoError(timeout: Duration): PartialFunction[Throwable, DnsError] =
      case _: SocketTimeoutException   => DnsError.Timeout(toScalaFinite(timeout))
      case e: EOFException             => DnsError.MalformedPacket(s"Unexpected EOF on TCP stream: ${e.getMessage}")
      case e: IOException              => DnsError.NetworkFailure(e)
      case e: IllegalArgumentException => DnsError.NetworkFailure(e)
