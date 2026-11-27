package zio.dns

import dns.{DnsServer, DomainName, ResolvConf}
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
    timeout: Duration = 3.seconds,
    retries: Int = 1,
    fallbackToTcp: Boolean = true,
    maxUdpPayloadSize: Int = 1232,
    cache: CacheConfig = CacheConfig()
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
       fallbackServers: NonEmptyChunk[DnsServer] = NonEmptyChunk.single(LocalhostServer),
       cache: CacheConfig = CacheConfig()
   ): DnsClientConfig =
      val servers = NonEmptyChunk.fromIterableOption(conf.nameservers).getOrElse(fallbackServers)
      DnsClientConfig(
        servers = servers,
        searchDomains = Chunk.fromIterable(conf.searchDomains),
        ndots = conf.ndots,
        timeout = Duration.fromScala(conf.timeout),
        retries = (conf.attempts - 1).max(0),
        cache = cache
      )

   /** Loads DNS settings from the system `/etc/resolv.conf` (Linux, macOS, Docker, Kubernetes), falling back to `fallback` only when the file is
     * absent or unreadable (e.g. Windows).
     */
   def fromSystem(
       resolvConfPath: Path = DefaultResolvConfPath,
       fallback: DnsClientConfig = default
   ): UIO[DnsClientConfig] = ZIO
     .attemptBlocking:
        if Files.isRegularFile(resolvConfPath) && Files.isReadable(resolvConfPath) then
           val content = Files.readString(resolvConfPath, StandardCharsets.UTF_8)
           fromResolvConf(ResolvConf.parse(content), cache = fallback.cache)
        else fallback
     .catchAll(_ => ZIO.succeed(fallback))
