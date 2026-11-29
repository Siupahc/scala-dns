package ch.siupahc.dns.sync

import ch.siupahc.dns.{
  SystemDnsConfigError,
  DnsObserver,
  DnsServer,
  DomainName,
  HostsFile,
  ResolvConf
}
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.time.Duration
import scala.util.Try

/** Configuration for the synchronous [[DnsClient]]. */
final case class DnsClientConfig(
    servers: Vector[DnsServer] = Vector(DnsServer.Cloudflare, DnsServer.Google),
    searchDomains: Vector[DomainName] = Vector.empty,
    ndots: Int = ResolvConf.DefaultNdots,
    hosts: HostsFile = HostsFile.empty,
    timeout: Duration = Duration.ofSeconds(3),
    retries: Int = 1,
    fallbackToTcp: Boolean = true,
    maxUdpPayloadSize: Int = 1232,
    /** Total time budget for a high-level lookup, including retries and search candidates. */
    lookupTimeout: Option[Duration] = None,
    observer: DnsObserver = DnsObserver.noop
):
  require(lookupTimeout.forall(t => !t.isNegative && !t.isZero), "lookupTimeout must be positive")

object DnsClientConfig:
  val DefaultResolvConfPath: Path = Path.of("/etc/resolv.conf")
  val DefaultUnixHostsPath: Path  = Path.of("/etc/hosts")
  val LocalhostServer: DnsServer  = DnsServer.udp("127.0.0.1")

  val default: DnsClientConfig = DnsClientConfig()

  /** Builds a [[DnsClientConfig]] from a parsed `ResolvConf` and optional `HostsFile`.
    *
    * Per `resolv.conf(5)`, if no `nameserver` directive is present, defaults to `127.0.0.1` so
    * internal search-domain queries are never leaked to public resolvers.
    */
  def fromResolvConf(
      conf: ResolvConf,
      fallbackServers: Vector[DnsServer] = Vector(LocalhostServer),
      hosts: HostsFile = HostsFile.empty
  ): DnsClientConfig = DnsClientConfig(
    servers = if conf.nameservers.nonEmpty then conf.nameservers else fallbackServers,
    searchDomains = conf.searchDomains,
    ndots = conf.ndots,
    hosts = hosts,
    timeout = conf.timeout,
    retries = (conf.attempts - 1).max(0)
  )

  /** Requires at least one configured nameserver IP. The hosts file is optional. */
  def fromSystemStrict(
      resolvConfPath: Path = DefaultResolvConfPath,
      hostsPath: Path = defaultSystemHostsPath()
  ): Either[SystemDnsConfigError, DnsClientConfig] =
    ResolvConf
      .readStrict(resolvConfPath)
      .map(conf => fromResolvConf(conf, hosts = loadHostsFile(hostsPath)))

  /** Loads DNS settings from the system `/etc/resolv.conf` and `/etc/hosts` (or Windows `hosts`),
    * falling back to `fallback` servers when `/etc/resolv.conf` is absent or unreadable.
    */
  def fromSystem(
      resolvConfPath: Path = DefaultResolvConfPath,
      hostsPath: Path = defaultSystemHostsPath(),
      fallback: DnsClientConfig = default
  ): DnsClientConfig =
    val loadedHosts = loadHostsFile(hostsPath)
    Try:
      if Files.isRegularFile(resolvConfPath) && Files.isReadable(resolvConfPath) then
        // Use ISO-8859-1 so non-UTF-8 comments (e.g. Windows ANSI) never abort parsing
        val content = Files.readString(resolvConfPath, StandardCharsets.ISO_8859_1)
        fromResolvConf(ResolvConf.parse(content), hosts = loadedHosts)
      else fallback.copy(hosts = loadedHosts)
    .getOrElse(fallback.copy(hosts = loadedHosts))

  private def defaultSystemHostsPath(): Path =
    val os = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT)
    if os.contains("win") then
      val systemRoot =
        Option(System.getenv("SystemRoot")).filter(_.nonEmpty).getOrElse("C:\\Windows")
      Path.of(systemRoot, "System32", "drivers", "etc", "hosts")
    else DefaultUnixHostsPath

  private def loadHostsFile(path: Path): HostsFile =
    Try:
      if Files.isRegularFile(path) && Files.isReadable(path) then
        HostsFile.parse(Files.readString(path, StandardCharsets.ISO_8859_1))
      else HostsFile.empty
    .getOrElse(HostsFile.empty)
