package ch.siupahc.dns

import java.time.Duration
import scala.util.control.NonFatal

enum CacheStatus:
  case Hit, Miss, Joined, Disabled

enum DnsEvent:
  case Lookup(elapsed: Duration, result: Either[DnsError, Unit])
  case Attempt(
      server: DnsServer,
      recordType: RecordType[? <: RecordData],
      elapsed: Duration,
      result: Either[DnsError, RCode]
  )
  case Cache(status: CacheStatus)

/** Callbacks may run concurrently and should return promptly. */
trait DnsObserver:
  def onEvent(event: DnsEvent): Unit

  final private[dns] def emit(event: => DnsEvent): Unit =
    if this ne DnsObserver.noop then
      try onEvent(event)
      catch case NonFatal(_) => ()

object DnsObserver:
  val noop: DnsObserver = _ => ()
