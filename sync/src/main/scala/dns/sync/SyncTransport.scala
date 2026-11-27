package dns.sync

import dns.*
import java.io.{DataInputStream, EOFException, IOException}
import java.net.{DatagramPacket, DatagramSocket, InetAddress, InetSocketAddress, Socket, SocketTimeoutException}
import java.util.Arrays
import scala.concurrent.duration.FiniteDuration

private[sync] object SyncTransport:

   def send(
       query: DnsQuery,
       server: DnsServer,
       timeout: FiniteDuration,
       maxUdpPayloadSize: Int
   ): Either[DnsError, DnsResponse] =
      val result = server.transport match
         case DnsTransport.Udp => sendUdp(query, server, timeout, maxUdpPayloadSize)
         case DnsTransport.Tcp => sendTcp(query, server, timeout)
      result.flatMap(validateResponse(query, _))

   private def sendUdp(
       query: DnsQuery,
       server: DnsServer,
       timeout: FiniteDuration,
       maxUdpPayloadSize: Int
   ): Either[DnsError, DnsResponse] =
      val timeoutMs = timeout.toMillis.min(Int.MaxValue.toLong).toInt.max(1)
      val socket    = new DatagramSocket()
      try
         socket.setSoTimeout(timeoutMs)
         val remoteAddr = InetAddress.getByName(server.host)
         // Connect filters out UDP packets from unexpected IP/port sources at the OS level
         socket.connect(remoteAddr, server.port)

         val reqBytes = DnsCodec.encode(query)
         socket.send(new DatagramPacket(reqBytes, reqBytes.length))

         val buf    = new Array[Byte](maxUdpPayloadSize.max(512))
         val resPkt = new DatagramPacket(buf, buf.length)
         socket.receive(resPkt)

         DnsCodec.decode(Arrays.copyOf(buf, resPkt.getLength))
      catch
         case _: SocketTimeoutException => Left(DnsError.Timeout(timeout))
         case e: IOException            => Left(DnsError.NetworkFailure(e))
      finally socket.close()

   private def sendTcp(
       query: DnsQuery,
       server: DnsServer,
       timeout: FiniteDuration
   ): Either[DnsError, DnsResponse] =
      val timeoutMs = timeout.toMillis.min(Int.MaxValue.toLong).toInt.max(1)
      DnsCodec
        .frameTcp(DnsCodec.encode(query))
        .flatMap: framed =>
           val socket = new Socket()
           try
              socket.connect(new InetSocketAddress(server.host, server.port), timeoutMs)
              socket.setSoTimeout(timeoutMs)

              val out = socket.getOutputStream
              out.write(framed)
              out.flush()

              val in  = new DataInputStream(socket.getInputStream)
              val len = in.readUnsignedShort()
              val buf = new Array[Byte](len)
              in.readFully(buf)

              DnsCodec.decode(buf)
           catch
              case _: SocketTimeoutException => Left(DnsError.Timeout(timeout))
              case e: EOFException           => Left(DnsError.MalformedPacket(s"Unexpected EOF on TCP stream: ${e.getMessage}"))
              case e: IOException            => Left(DnsError.NetworkFailure(e))
           finally socket.close()

   private def validateResponse(query: DnsQuery, response: DnsResponse): Either[DnsError, DnsResponse] =
      val expectedId = query.id.getOrElse(0) & 0xffff
      if !response.header.isResponse then Left(DnsError.ResponseMismatch("Received DNS packet with QR=0 (query) instead of response"))
      else if response.header.id != expectedId then
         Left(
           DnsError.ResponseMismatch(
             s"Transaction ID mismatch: expected $expectedId, got ${response.header.id}"
           )
         )
      else Right(response)
