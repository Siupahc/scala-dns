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
    maxUdpPayloadSize: Int = 1232
)

object DnsClientConfig:
   val DefaultResolvConfPath: Path = Path.of("/etc/resolv.conf")
   val LocalhostServer: DnsServer  = DnsServer.udp("127.0.0.1")

   val default: DnsClientConfig = DnsClientConfig()

   /** Builds a [[DnsClientConfig]] from a parsed [[ResolvConf]].
     *
     * Per `resolv.conf(5)`, if no `nameserver` directive is present, defaults to `127.0.0.1` so internal search-domain queries are never leaked to
     * public resolvers.
     */
   def fromResolvConf(
       conf: ResolvConf,
       fallbackServers: Vector[DnsServer] = Vector(LocalhostServer)
   ): DnsClientConfig = DnsClientConfig(
     servers = if conf.nameservers.nonEmpty then conf.nameservers else fallbackServers,
     searchDomains = conf.searchDomains,
     ndots = conf.ndots,
     timeout = conf.timeout,
     retries = (conf.attempts - 1).max(0)
   )

   /** Loads DNS settings from the system `/etc/resolv.conf` (Linux, macOS, Docker, Kubernetes), falling back to `fallback` only when the file is
     * absent or unreadable (e.g. Windows).
     */
   def fromSystem(
       resolvConfPath: Path = DefaultResolvConfPath,
       fallback: DnsClientConfig = default
   ): DnsClientConfig = Try:
      if Files.isRegularFile(resolvConfPath) && Files.isReadable(resolvConfPath) then
         val content = Files.readString(resolvConfPath, StandardCharsets.UTF_8)
         fromResolvConf(ResolvConf.parse(content))
      else fallback
   .getOrElse(fallback)
