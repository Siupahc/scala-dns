# scala-dns

[![CI](https://github.com/Siupahc/scala-dns/actions/workflows/ci.yml/badge.svg)](https://github.com/Siupahc/scala-dns/actions/workflows/ci.yml)
[![Maven Central](https://img.shields.io/maven-central/v/ch.siupahc/scala-dns-core_3)](https://central.sonatype.com/artifact/ch.siupahc/scala-dns-core_3)

A Scala 3 DNS library built on a zero-dependency core, with separate clients for standard Scala and ZIO.

Requires **Scala 3.3+** and **Java 17+**.

- **Typed API**: `RecordType[A]` GADT for `A`, `AAAA`, `CNAME`, `MX`, `NS`, `PTR`, `SOA`, `SRV`, and `TXT` records, exhaustive `DnsError` ADT, `java.time.Duration` TTLs/timeouts, and compile-time checked `domain"..."` literals.
- **Minimal dependencies**: `core` and `sync` rely only on the JVM standard library (no JNDI, Netty, or `dnsjava`); `zio` only depends on ZIO.
- **Standards-compliant UDP/TCP transport**: RFC 1035 codec with EDNS0, automatic UDP-to-TCP fallback on truncated responses, server failover/retries, `/etc/hosts` (and Windows `hosts`) resolution, and `/etc/resolv.conf` support (`search`, `ndots`, `timeout`, `attempts`).
- **High- and low-level APIs**: typed helpers (`lookupAddresses`, `lookupIpv4`, `lookupIpv6`, `resolveA`, `resolveSrv`, `resolveTxt`, ...) for common lookups, or raw `send` to inspect full DNS responses against any server.
- **Non-blocking ZIO client**: NIO UDP/TCP transport, scoped `ZLayer`s, and a bounded single-flight TTL cache with RFC 2308 negative caching (`NXDOMAIN` / `NODATA`).
- **Testable by default**: deterministic `inMemory` clients in both `sync` and `zio` with no network I/O.

## Modules

| Module | Artifact | Package | Notes |
| --- | --- | --- | --- |
| `core` | `scala-dns-core` | `ch.siupahc.dns` | Protocol models, RFC 1035 / EDNS0 binary codec, `/etc/resolv.conf` & `/etc/hosts` parsers (no runtime dependencies) |
| `sync` | `scala-dns-sync` | `ch.siupahc.dns.sync` | Synchronous UDP/TCP client built on the JVM standard library (no external dependencies) |
| `zio` | `scala-dns-zio` | `ch.siupahc.dns.ziodns` | Non-blocking NIO client for ZIO with scoped `ZLayer`s and a single-flight TTL / negative cache |

## Installation

```scala
// Pick the client you need (both depend on scala-dns-core)
libraryDependencies += "ch.siupahc" %% "scala-dns-sync" % "0.3.0"
libraryDependencies += "ch.siupahc" %% "scala-dns-zio"  % "0.3.0"

// Or only the protocol models & codec
libraryDependencies += "ch.siupahc" %% "scala-dns-core" % "0.3.0"
```

## Usage

### Synchronous client (`scala-dns-sync`)

```scala
import ch.siupahc.dns.*
import ch.siupahc.dns.sync.DnsClient
import java.net.InetAddress

// Loads /etc/resolv.conf and /etc/hosts (falls back to Cloudflare/Google when resolv.conf is absent)
val client = DnsClient.fromSystem()

val addresses: Either[DnsError, Vector[InetAddress]] =
  client.lookupAddresses("github.com")

val txts: Either[DnsError, Vector[ResourceRecord[RecordData.TXT]]] =
  client.resolveTxt(domain"example.com")

// Full response inspection against a specific server
val response: Either[DnsError, DnsResponse] =
  client.send(DnsQuery(domain"example.com", RecordType.MX), DnsServer.Cloudflare)
```

### ZIO client (`scala-dns-zio`)

```scala
import ch.siupahc.dns.*
import ch.siupahc.dns.ziodns.DnsClient
import zio.*

val program: ZIO[DnsClient, DnsError, Unit] =
  for
    addrs <- DnsClient.lookupAddresses("github.com")
    srvs  <- DnsClient.resolveSrv(domain"_grpc._tcp.api.internal")
    _     <- ZIO.foreachDiscard(addrs)(ip => Console.printLine(ip.getHostAddress).orDie)
    _     <- ZIO.foreachDiscard(srvs)(rr => Console.printLine(s"${rr.data.target.value}:${rr.data.port}").orDie)
  yield ()

val app = program.provide(DnsClient.live)
```

### Testing without network I/O

Both `ch.siupahc.dns.sync.DnsClient` (with `Vector`) and `ch.siupahc.dns.ziodns.DnsClient` (with `Chunk`) provide an `inMemory` constructor:

```scala
import ch.siupahc.dns.*
import ch.siupahc.dns.ziodns.DnsClient
import zio.*

val testLayer = DnsClient.inMemory(
  Map(
    domain"_verify.example.com" -> Chunk(
      ResourceRecord(domain"_verify.example.com", DnsClass.IN, 60.seconds, RecordData.TXT(Vector("token=abc")))
    )
  )
)
```

## Production configuration

- Require system nameservers with `DnsClient.fromSystemStrict()` (sync) or `DnsClient.liveSystemStrict` (ZIO).
- Customize `lookupTimeout` (total lookup budget across retries and search domains), `observer` (`DnsObserver` for lookup, transport, and ZIO cache events), or ZIO `cache` (`CacheConfig`) via `DnsClientConfig`:

```scala
import ch.siupahc.dns.ziodns.{DnsClient, DnsClientConfig}
import zio.*

val prodLayer =
  ZLayer.fromZIO(
    DnsClientConfig.fromSystemStrict().map(
      _.copy(lookupTimeout = Some(2.seconds), observer = _ => () /* record metrics */)
    )
  ) >>> DnsClient.layer
```

## License

[Apache 2.0](LICENSE)
