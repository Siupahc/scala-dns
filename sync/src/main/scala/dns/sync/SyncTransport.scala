package dns.sync

import dns.*
import java.io.{DataInputStream, EOFException, IOException}
import java.net.{DatagramPacket, DatagramSocket, InetAddress, InetSocketAddress, Socket, SocketTimeoutException}
import java.util.Arrays
import scala.annotation.tailrec
import scala.concurrent.duration.FiniteDuration

private[sync] object SyncTransport:

   def send(
       query: DnsQuery,
       server: DnsServer,
       timeout: FiniteDuration,
       maxUdpPayloadSize: Int
   ): Either[DnsError, DnsResponse] = server.transport match
      case DnsTransport.Udp => sendUdp(query, server, timeout, maxUdpPayloadSize)
      case DnsTransport.Tcp => sendTcp(query, server, timeout)

   private def sendUdp(
       query: DnsQuery,
       server: DnsServer,
       timeout: FiniteDuration,
       maxUdpPayloadSize: Int
   ): Either[DnsError, DnsResponse] =
      val deadlineNanos                 = System.nanoTime() + timeout.toNanos
      var socket: DatagramSocket | Null = null
      try
         socket = new DatagramSocket()
         val remoteAddr = InetAddress.getByName(server.host)
         socket.connect(remoteAddr, server.port)

         val reqBytes = DnsCodec.encode(query)
         socket.send(new DatagramPacket(reqBytes, reqBytes.length))

         val bufSize = maxUdpPayloadSize.max(512)
         val buf     = new Array[Byte](bufSize)

         // Validate header + question first so stray/malformed packets from other transactions are
         // ignored until the deadline, and truncated responses (TC=1) trigger TCP fallback even if
         // an RR was cut mid-wire.
         @tailrec
         def receiveValid(): Either[DnsError, DnsResponse] =
            val remainingMs = remainingMillis(deadlineNanos)
            if remainingMs <= 0 then Left(DnsError.Timeout(timeout))
            else
               socket.setSoTimeout(remainingMs)
               val resPkt = new DatagramPacket(buf, buf.length)
               socket.receive(resPkt)
               val raw = Arrays.copyOf(buf, resPkt.getLength)
               DnsCodec.decodeHeaderAndQuestions(raw) match
                  case Right((header, questions)) =>
                    DnsResponse.validateHeaderAndQuestions(header, questions, query) match
                       case Left(_) =>
                         receiveValid() // stray packet from another transaction -> keep waiting
                       case Right(_) if header.truncated =>
                         // Attempt full decode; if cut mid-RR, still surface TC=1 so client falls back to TCP
                         DnsCodec.decode(raw) match
                            case Right(resp) => Right(resp)
                            case Left(_)     =>
                              Right(DnsResponse(header, questions, Vector.empty, Vector.empty, Vector.empty))
                       case Right(_) =>
                         DnsCodec.decode(raw)
                  case Left(_) =>
                    receiveValid() // unparseable stray datagram -> keep waiting until deadline

         receiveValid()
      catch
         case _: SocketTimeoutException   => Left(DnsError.Timeout(timeout))
         case e: IOException              => Left(DnsError.NetworkFailure(e))
         case e: IllegalArgumentException => Left(DnsError.NetworkFailure(e))
      finally if socket != null then socket.close()

   private def sendTcp(
       query: DnsQuery,
       server: DnsServer,
       timeout: FiniteDuration
   ): Either[DnsError, DnsResponse] =
      val deadlineNanos = System.nanoTime() + timeout.toNanos
      DnsCodec
        .frameTcp(DnsCodec.encode(query))
        .flatMap: framed =>
           var socket: Socket | Null = null
           try
              val connectMs = remainingMillis(deadlineNanos)
              if connectMs <= 0 then Left(DnsError.Timeout(timeout))
              else
                 socket = new Socket()
                 socket.connect(new InetSocketAddress(server.host, server.port), connectMs)

                 val writeMs = remainingMillis(deadlineNanos)
                 if writeMs <= 0 then Left(DnsError.Timeout(timeout))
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
           catch
              case _: SocketTimeoutException   => Left(DnsError.Timeout(timeout))
              case e: EOFException             => Left(DnsError.MalformedPacket(s"Unexpected EOF on TCP stream: ${e.getMessage}"))
              case e: IOException              => Left(DnsError.NetworkFailure(e))
              case e: IllegalArgumentException => Left(DnsError.NetworkFailure(e))
           finally if socket != null then socket.close()

   private def readExactWithDeadline(
       socket: Socket,
       in: DataInputStream,
       length: Int,
       deadlineNanos: Long,
       timeout: FiniteDuration
   ): Either[DnsError, Array[Byte]] =
      val buf = new Array[Byte](length)

      @tailrec
      def loop(offset: Int): Either[DnsError, Array[Byte]] =
        if offset >= length then Right(buf)
        else
           val remMs = remainingMillis(deadlineNanos)
           if remMs <= 0 then Left(DnsError.Timeout(timeout))
           else
              socket.setSoTimeout(remMs)
              val n = in.read(buf, offset, length - offset)
              if n < 0 then Left(DnsError.UnexpectedEof(offset, length - offset, 0))
              else loop(offset + n)

      loop(0)

   private def remainingMillis(deadlineNanos: Long): Int =
      val remNanos = deadlineNanos - System.nanoTime()
      if remNanos <= 0L then 0
      else ((remNanos + 999_999L) / 1_000_000L).min(Int.MaxValue.toLong).toInt
