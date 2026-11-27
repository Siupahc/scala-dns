package dns.sync

import dns.DnsServer
import scala.concurrent.duration.*

/** Configuration for the synchronous [[DnsClient]]. */
final case class DnsClientConfig(
    servers: Vector[DnsServer] = Vector(DnsServer.Cloudflare, DnsServer.Google),
    timeout: FiniteDuration = 3.seconds,
    retries: Int = 1,
    fallbackToTcp: Boolean = true,
    maxUdpPayloadSize: Int = 512
)

object DnsClientConfig:
   val default: DnsClientConfig = DnsClientConfig()
