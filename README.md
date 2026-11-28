# scala-dns
[![CI](https://github.com/Siupahc/scala-dns/actions/workflows/ci.yml/badge.svg)](https://github.com/Siupahc/scala-dns/actions/workflows/ci.yml)
[![Maven Central](https://img.shields.io/maven-central/v/ch.siupahc/scala-dns-core_3)](https://central.sonatype.com/artifact/ch.siupahc/scala-dns-core_3)

A Scala 3 DNS library built on a zero-dependency core, with separate clients for standard Scala and ZIO.

Requires **Scala 3.3+** and **Java 17+**.

- **Typed API**: `RecordType[A]` GADT for `A`, `AAAA`, `CNAME`, `MX`, `NS`, `PTR`, `SOA`, `SRV`, and `TXT` records, exhaustive `DnsError` ADT, and compile-time checked `domain"..."` literals.
- **Minimal dependencies**: `core` and `sync` rely only on the JVM standard library (no JNDI, Netty, or `dnsjava`); `zio` only depends on ZIO.
- **Protocol-complete transport**: RFC 1035 codec with EDNS0, automatic UDP-to-TCP fallback on truncated responses, server failover/retries, and `/etc/resolv.conf` support (`search`, `ndots`, `timeout`, `attempts`).
- **High- and low-level APIs**: typed helpers (`resolveA`, `resolveSrv`, `resolveTxt`, ...) for common lookups, or raw `send` to inspect full DNS responses against any server.
- **Non-blocking ZIO client**: NIO UDP/TCP transport, scoped `ZLayer`s, and a bounded single-flight TTL cache with RFC 2308 negative caching (`NXDOMAIN` / `NODATA`).
- **Testable by default**: deterministic `inMemory` clients in both `sync` and `zio` with no network I/O.

## Modules

| Module | Artifact | Package | Notes |
| --- | --- | --- | --- |
| `core` | `scala-dns-core` | `dns` | Protocol models, RFC 1035 / EDNS0 binary codec, `/etc/resolv.conf` parser (no runtime dependencies) |
| `sync` | `scala-dns-sync` | `dns.sync` | Synchronous UDP/TCP client built on the JVM standard library (no external dependencies) |
| `zio` | `scala-dns-zio` | `zio.dns` | Non-blocking NIO client for ZIO with `ZLayer`s and a single-flight TTL / negative cache |

## Installation

```scala
// Pick the client you need (both depend on scala-dns-core)
libraryDependencies += "ch.siupahc" %% "scala-dns-sync" % "0.1.0"
libraryDependencies += "ch.siupahc" %% "scala-dns-zio"  % "0.1.0"

// Or only the protocol models & codec
libraryDependencies += "ch.siupahc" %% "scala-dns-core" % "0.1.0"
```

## Usage

### Synchronous client (`scala-dns-sync`)

```scala
import dns.*
import dns.sync.DnsClient

val client = DnsClient.fromSystem()

val ips: Either[DnsError, Vector[ResourceRecord[RecordData.A]]] =
  client.resolveA("github.com")

val txts: Either[DnsError, Vector[ResourceRecord[RecordData.TXT]]] =
  client.resolveTxt(domain"example.com")

// Full response inspection against a specific server
val response: Either[DnsError, DnsResponse] =
  client.send(DnsQuery(domain"example.com", RecordType.MX), DnsServer.Cloudflare)
```

### ZIO client (`scala-dns-zio`)

```scala
import dns.*
import zio.*
import zio.dns.DnsClient

val program: ZIO[DnsClient, DnsError, Unit] =
  for
    srvs <- DnsClient.resolveSrv(domain"_grpc._tcp.api.internal")
    _    <- ZIO.foreachDiscard(srvs)(rr => Console.printLine(s"${rr.data.target}:${rr.data.port}").orDie)
  yield ()

val app = program.provide(DnsClient.live)
```

### Testing without network I/O

Both `dns.sync.DnsClient` and `zio.dns.DnsClient` provide an `inMemory` constructor:

```scala
import dns.*
import scala.concurrent.duration.FiniteDuration
import zio.*
import zio.dns.DnsClient

val testLayer = DnsClient.inMemory(
  Map(
    domain"_verify.example.com" -> Chunk(
      ResourceRecord(domain"_verify.example.com", DnsClass.IN, FiniteDuration(60, "s"), RecordData.TXT(Vector("token=abc")))
    )
  )
)
```

## License

[Apache 2.0](LICENSE)
