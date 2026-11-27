package dns.sync

import dns.{DnsServer, DomainName, ResolvConf}
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import scala.concurrent.duration.*
import scala.util.Try

/** Configuration for the synchronous [[DnsClient]]. */
final case class DnsClientConfig(
    servers: Vector[DnsServer] = Vector(DnsServer.Cloudflare, DnsServer.Google),
    searchDomains: Vector[DomainName] = Vector.empty,
    ndots: Int = ResolvConf.DefaultNdots,
    timeout: FiniteDuration = 3.seconds,
    retries: Int = 1,
    fallbackToTcp: Boolean = true,
    maxUdpPayloadSize: Int = 512
)

object DnsClientConfig:
   val DefaultResolvConfPath: Path = Path.of("/etc/resolv.conf")

   val default: DnsClientConfig = DnsClientConfig()

   /** Builds a [[DnsClientConfig]] from a parsed [[ResolvConf]]. */
   def fromResolvConf(
       conf: ResolvConf,
       fallbackServers: Vector[DnsServer] = default.servers
   ): DnsClientConfig = DnsClientConfig(
     servers = if conf.nameservers.nonEmpty then conf.nameservers else fallbackServers,
     searchDomains = conf.searchDomains,
     ndots = conf.ndots,
     timeout = conf.timeout,
     retries = (conf.attempts - 1).max(0)
   )

   /** Loads DNS settings from the system `/etc/resolv.conf` (Linux, macOS, Docker, Kubernetes), falling back cleanly to `fallback` when the file is
     * absent or unreadable (e.g. Windows).
     */
   def fromSystem(
       resolvConfPath: Path = DefaultResolvConfPath,
       fallback: DnsClientConfig = default
   ): DnsClientConfig = Try:
      if Files.isRegularFile(resolvConfPath) && Files.isReadable(resolvConfPath) then
         val content = Files.readString(resolvConfPath, StandardCharsets.UTF_8)
         fromResolvConf(ResolvConf.parse(content), fallback.servers)
      else fallback
   .getOrElse(fallback)
