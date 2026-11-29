package ch.siupahc.dns.ziodns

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
import zio.*

/** Cache configuration for the ZIO [[DnsClient]].
  *
  *   - `minTtl` defaults to `0.seconds` so records with TTL 0 are never cached (RFC 1035 §3.2.1).
  *   - `negativeTtl` caps the RFC 2308 negative caching TTL for `NXDOMAIN` and `NODATA` responses.
  */
final case class CacheConfig(
    enabled: Boolean = true,
    maxEntries: Int = 10_000,
    minTtl: Duration = 0.seconds,
    maxTtl: Duration = 24.hours,
    negativeTtl: Duration = 60.seconds
)

object CacheConfig:
  val disabled: CacheConfig = CacheConfig(enabled = false)

/** Configuration for the ZIO [[DnsClient]]. */
final case class DnsClientConfig(
    servers: NonEmptyChunk[DnsServer] = NonEmptyChunk(DnsServer.Cloudflare, DnsServer.Google),
    searchDomains: Chunk[DomainName] = Chunk.empty,
    ndots: Int = ResolvConf.DefaultNdots,
    hosts: HostsFile = HostsFile.empty,
    timeout: Duration = 3.seconds,
    retries: Int = 1,
    fallbackToTcp: Boolean = true,
    maxUdpPayloadSize: Int = 1232,
    cache: CacheConfig = CacheConfig(),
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
      fallbackServers: NonEmptyChunk[DnsServer] = NonEmptyChunk.single(LocalhostServer),
      hosts: HostsFile = HostsFile.empty,
      cache: CacheConfig = CacheConfig()
  ): DnsClientConfig =
    val servers = NonEmptyChunk.fromIterableOption(conf.nameservers).getOrElse(fallbackServers)
    DnsClientConfig(
      servers = servers,
      searchDomains = Chunk.fromIterable(conf.searchDomains),
      ndots = conf.ndots,
      hosts = hosts,
      timeout = conf.timeout,
      retries = (conf.attempts - 1).max(0),
      cache = cache
    )

  /** Requires at least one configured nameserver IP. The hosts file is optional. */
  def fromSystemStrict(
      resolvConfPath: Path = DefaultResolvConfPath,
      hostsPath: Path = defaultSystemHostsPath()
  ): IO[SystemDnsConfigError, DnsClientConfig] =
    ZIO.succeedBlocking {
      ResolvConf
        .readStrict(resolvConfPath)
        .map(conf => fromResolvConf(conf, hosts = loadHostsFile(hostsPath)))
    }.absolve

  /** Loads DNS settings from the system `/etc/resolv.conf` and `/etc/hosts` (or Windows `hosts`),
    * falling back to `fallback` servers when `/etc/resolv.conf` is absent or unreadable.
    */
  def fromSystem(
      resolvConfPath: Path = DefaultResolvConfPath,
      hostsPath: Path = defaultSystemHostsPath(),
      fallback: DnsClientConfig = default
  ): UIO[DnsClientConfig] =
    ZIO.succeedBlocking:
      val loadedHosts = loadHostsFile(hostsPath)
      try
        if Files.isRegularFile(resolvConfPath) && Files.isReadable(resolvConfPath) then
          val content = Files.readString(resolvConfPath, StandardCharsets.ISO_8859_1)
          fromResolvConf(ResolvConf.parse(content), hosts = loadedHosts, cache = fallback.cache)
        else fallback.copy(hosts = loadedHosts)
      catch case _: Exception => fallback.copy(hosts = loadedHosts)

  private def defaultSystemHostsPath(): Path =
    val os = java.lang.System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT)
    if os.contains("win") then
      val systemRoot =
        Option(java.lang.System.getenv("SystemRoot")).filter(_.nonEmpty).getOrElse("C:\\Windows")
      Path.of(systemRoot, "System32", "drivers", "etc", "hosts")
    else DefaultUnixHostsPath

  private def loadHostsFile(path: Path): HostsFile =
    if Files.isRegularFile(path) && Files.isReadable(path) then
      try HostsFile.parse(Files.readString(path, StandardCharsets.ISO_8859_1))
      catch case _: Exception => HostsFile.empty
    else HostsFile.empty
