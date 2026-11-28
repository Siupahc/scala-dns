package ch.siupahc.dns.ziodns

import ch.siupahc.dns.*
import java.io.{EOFException, IOException}
import java.net.{InetAddress, InetSocketAddress}
import java.nio.ByteBuffer
import java.nio.channels.{
  AsynchronousSocketChannel,
  CompletionHandler,
  DatagramChannel,
  SelectionKey,
  Selector
}
import java.util.Arrays
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import zio.*

/** Non-blocking NIO transport for ZIO 2:
  *   - **UDP**: single shared non-blocking `Selector` event loop driving `DatagramChannel`s.
  *   - **TCP**: NIO.2 `AsynchronousSocketChannel` with `CompletionHandler` bridged into
  *     `ZIO.asyncInterrupt`.
  */
final private[ziodns] class ZioTransport private (
    selector: Selector,
    pendingOps: ConcurrentLinkedQueue[ZioTransport.Op],
    running: AtomicBoolean,
    selectorThread: Thread
):
  import ZioTransport.*

  def send(
      query: DnsQuery,
      server: DnsServer,
      timeout: Duration,
      maxUdpPayloadSize: Int
  ): IO[DnsError, DnsResponse] =
    val effect = for
      remoteAddr <- resolveServerHost(server.host)
      response   <- server.transport match
        case DnsTransport.Udp => sendUdp(query, remoteAddr, server.port, maxUdpPayloadSize)
        case DnsTransport.Tcp => sendTcp(query, remoteAddr, server.port)
    yield response
    effect.timeoutFail(DnsError.Timeout(timeout))(timeout)

  private def sendUdp(
      query: DnsQuery,
      remoteAddr: InetAddress,
      port: Int,
      maxUdpPayloadSize: Int
  ): IO[DnsError, DnsResponse] =
    ZIO.uninterruptibleMask: restore =>
      ZIO.suspendSucceed:
        if !running.get() || !selector.isOpen then
          ZIO.fail(DnsError.NetworkFailure(new IOException("DNS UDP transport is closed")))
        else
          var channel: DatagramChannel | Null = null
          try
            channel = DatagramChannel.open()
            channel.configureBlocking(false)
            channel.connect(new InetSocketAddress(remoteAddr, port))
            val reqBytes = DnsCodec.encode(query)
            val written  = channel.write(ByteBuffer.wrap(reqBytes))
            if written < reqBytes.length then
              safeClose(channel)
              ZIO.fail(
                DnsError.NetworkFailure(
                  new IOException(
                    s"UDP datagram send buffer full ($written/${reqBytes.length} bytes written)"
                  )
                )
              )
            else
              val ch        = channel
              val completed = new AtomicBoolean(false)
              restore(
                ZIO.asyncInterrupt[Any, DnsError, DnsResponse]: cb =>
                  val safeCb: IO[DnsError, DnsResponse] => Unit =
                    result => if completed.compareAndSet(false, true) then cb(result)
                  if !running.get() || !selector.isOpen then
                    safeClose(ch)
                    Right(
                      ZIO.fail(
                        DnsError.NetworkFailure(new IOException("DNS UDP transport is closed"))
                      )
                    )
                  else
                    pendingOps.add(Op.Register(ch, query, maxUdpPayloadSize.max(512), safeCb))
                    selector.wakeup()
                    // Re-check after enqueue to close the shutdown race window
                    if !running.get() then drainShutdown(pendingOps)
                    Left(ZIO.succeed {
                      completed.set(true)
                      pendingOps.add(Op.Cancel(ch))
                      selector.wakeup()
                      if !running.get() then safeClose(ch)
                    })
              )
          catch
            case e: IOException =>
              if channel != null then safeClose(channel)
              ZIO.fail(DnsError.NetworkFailure(e))
            case e: IllegalArgumentException =>
              if channel != null then safeClose(channel)
              ZIO.fail(DnsError.NetworkFailure(e))

  private def sendTcp(
      query: DnsQuery,
      remoteAddr: InetAddress,
      port: Int
  ): IO[DnsError, DnsResponse] =
    ZIO
      .fromEither(DnsCodec.frameTcp(DnsCodec.encode(query)))
      .flatMap: framed =>
        ZIO.acquireReleaseWith(
          ZIO.attempt(AsynchronousSocketChannel.open()).refineOrDie(mapIoError)
        )(ch => ZIO.succeed(safeClose(ch))): ch =>
          for
            _        <- asyncConnect(ch, new InetSocketAddress(remoteAddr, port))
            _        <- asyncWriteFully(ch, ByteBuffer.wrap(framed))
            lenBytes <- asyncReadFully(ch, 2)
            len = ((lenBytes(0) & 0xff) << 8) | (lenBytes(1) & 0xff)
            body  <- asyncReadFully(ch, len)
            resp  <- ZIO.fromEither(DnsCodec.decode(body))
            valid <- ZIO.fromEither(resp.validateAgainst(query))
          yield valid

  private def asyncConnect(
      ch: AsynchronousSocketChannel,
      addr: InetSocketAddress
  ): IO[DnsError, Unit] =
    ZIO.asyncInterrupt[Any, DnsError, Unit]: cb =>
      ch.connect(
        addr,
        (),
        new CompletionHandler[Void, Unit]:
          def completed(result: Void, attachment: Unit): Unit = cb(ZIO.unit)
          def failed(exc: Throwable, attachment: Unit): Unit  = cb(ZIO.fail(mapThrowable(exc)))
      )
      Left(ZIO.succeed(safeClose(ch)))

  private def asyncWriteFully(
      ch: AsynchronousSocketChannel,
      buf: ByteBuffer
  ): IO[DnsError, Unit] =
    if !buf.hasRemaining then ZIO.unit
    else
      ZIO
        .asyncInterrupt[Any, DnsError, Unit]: cb =>
          ch.write(
            buf,
            (),
            new CompletionHandler[Integer, Unit]:
              def completed(n: Integer, attachment: Unit): Unit =
                if n < 0 then
                  cb(
                    ZIO.fail(
                      DnsError.NetworkFailure(new EOFException("TCP channel closed on write"))
                    )
                  )
                else cb(ZIO.unit)
              def failed(exc: Throwable, attachment: Unit): Unit =
                cb(ZIO.fail(mapThrowable(exc)))
          )
          Left(ZIO.succeed(safeClose(ch)))
        .flatMap(_ => asyncWriteFully(ch, buf))

  private def asyncReadFully(
      ch: AsynchronousSocketChannel,
      length: Int
  ): IO[DnsError, Array[Byte]] =
    val buf                             = ByteBuffer.allocate(length)
    def loop: IO[DnsError, Array[Byte]] =
      if !buf.hasRemaining then ZIO.succeed(buf.array())
      else
        ZIO
          .asyncInterrupt[Any, DnsError, Int]: cb =>
            ch.read(
              buf,
              (),
              new CompletionHandler[Integer, Unit]:
                def completed(n: Integer, attachment: Unit): Unit  = cb(ZIO.succeed(n.intValue()))
                def failed(exc: Throwable, attachment: Unit): Unit = cb(ZIO.fail(mapThrowable(exc)))
            )
            Left(ZIO.succeed(safeClose(ch)))
          .flatMap: n =>
            if n < 0 then ZIO.fail(DnsError.UnexpectedEof(buf.position(), buf.remaining(), 0))
            else loop
    loop

  private def resolveServerHost(host: String): IO[DnsError, InetAddress] =
    if host.contains('%') then
      ZIO.attemptBlockingInterrupt(InetAddress.getByName(host)).refineOrDie(mapIoError)
    else
      HostsFile.parseIpLiteral(host) match
        case Some(addr) => ZIO.succeed(addr)
        case None       =>
          ZIO.attemptBlockingInterrupt(InetAddress.getByName(host)).refineOrDie(mapIoError)

  private[ziodns] def close(): UIO[Unit] = ZIO.succeedBlocking:
    running.set(false)
    selector.wakeup()
    selectorThread.join(1000)
    drainShutdown(pendingOps)

private[ziodns] object ZioTransport:

  private[ziodns] enum Op:
    case Register(
        channel: DatagramChannel,
        query: DnsQuery,
        maxPayloadSize: Int,
        cb: IO[DnsError, DnsResponse] => Unit
    )
    case Cancel(channel: DatagramChannel)

  final private case class PendingRead(
      channel: DatagramChannel,
      query: DnsQuery,
      maxPayloadSize: Int,
      cb: IO[DnsError, DnsResponse] => Unit
  )

  def make: URIO[Scope, ZioTransport] =
    ZIO.acquireRelease(ZIO.succeedBlocking(start()))(_.close())

  private def start(): ZioTransport =
    val selector   = Selector.open()
    val pendingOps = new ConcurrentLinkedQueue[Op]()
    val running    = new AtomicBoolean(true)

    val thread = new Thread(
      () => runSelectorLoop(selector, pendingOps, running),
      "scala-dns-zio-nio-selector"
    )
    thread.setDaemon(true)
    thread.start()
    new ZioTransport(selector, pendingOps, running, thread)

  private def runSelectorLoop(
      selector: Selector,
      pendingOps: ConcurrentLinkedQueue[Op],
      running: AtomicBoolean
  ): Unit =
    try
      while running.get() && selector.isOpen do
        drainOps(selector, pendingOps)
        selector.select()
        drainOps(selector, pendingOps)
        val keys = selector.selectedKeys().iterator()
        while keys.hasNext do
          val key = keys.next()
          keys.remove()
          try
            if key.isValid && key.isReadable then
              key.attachment() match
                case pending: PendingRead => handleReadable(key, pending)
                case _                    => ()
          catch
            case e: Exception =>
              key.attachment() match
                case pending: PendingRead =>
                  key.cancel()
                  safeClose(pending.channel)
                  pending.cb(ZIO.fail(DnsError.NetworkFailure(e)))
                case _ =>
                  key.cancel()
    catch case _: Exception => ()
    finally
      running.set(false)
      val keys = selector.keys().iterator()
      while keys.hasNext do
        val key = keys.next()
        key.attachment() match
          case pending: PendingRead =>
            safeClose(pending.channel)
            pending.cb(ZIO.fail(DnsError.NetworkFailure(new IOException("DNS transport closed"))))
          case _ => ()
      drainShutdown(pendingOps)
      try selector.close()
      catch case _: Exception => ()

  private def drainOps(selector: Selector, pendingOps: ConcurrentLinkedQueue[Op]): Unit =
    var op = pendingOps.poll()
    while op != null do
      op match
        case Op.Register(ch, query, maxSize, cb) =>
          if ch.isOpen then
            try
              val _ =
                ch.register(selector, SelectionKey.OP_READ, PendingRead(ch, query, maxSize, cb))
            catch
              case e: Exception =>
                safeClose(ch)
                cb(ZIO.fail(DnsError.NetworkFailure(e)))
        case Op.Cancel(ch) =>
          safeClose(ch)
      op = pendingOps.poll()

  private def drainShutdown(pendingOps: ConcurrentLinkedQueue[Op]): Unit =
    var op = pendingOps.poll()
    while op != null do
      op match
        case Op.Register(ch, _, _, cb) =>
          safeClose(ch)
          cb(ZIO.fail(DnsError.NetworkFailure(new IOException("DNS transport closed"))))
        case Op.Cancel(ch) =>
          safeClose(ch)
      op = pendingOps.poll()

  private def handleReadable(key: SelectionKey, pending: PendingRead): Unit =
    val buf = ByteBuffer.allocate(pending.maxPayloadSize)
    try
      val n = pending.channel.read(buf)
      if n > 0 then
        val raw = Arrays.copyOf(buf.array(), n)
        DnsCodec.decodeHeaderAndQuestions(raw) match
          case Right((header, questions)) =>
            DnsResponse.validateHeaderAndQuestions(header, questions, pending.query) match
              case Left(_) =>
                ()
              case Right(_) if header.truncated =>
                key.cancel()
                safeClose(pending.channel)
                val resp = DnsCodec
                  .decode(raw)
                  .getOrElse(
                    DnsResponse(header, questions, Vector.empty, Vector.empty, Vector.empty)
                  )
                pending.cb(ZIO.succeed(resp))
              case Right(_) =>
                key.cancel()
                safeClose(pending.channel)
                pending.cb(ZIO.fromEither(DnsCodec.decode(raw)))
          case Left(_) =>
            ()
    catch
      case e: IOException =>
        key.cancel()
        safeClose(pending.channel)
        pending.cb(ZIO.fail(DnsError.NetworkFailure(e)))

  private def safeClose(closeable: java.io.Closeable): Unit =
    try closeable.close()
    catch case _: Exception => ()

  private def mapThrowable(cause: Throwable): DnsError =
    mapIoError.applyOrElse(cause, DnsError.NetworkFailure(_))

  private val mapIoError: PartialFunction[Throwable, DnsError] =
    case e: EOFException =>
      DnsError.MalformedPacket(s"Unexpected EOF on TCP stream: ${e.getMessage}")
    case e: IOException              => DnsError.NetworkFailure(e)
    case e: IllegalArgumentException => DnsError.NetworkFailure(e)
