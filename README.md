# scala-dns

A pure, idiomatic **Scala 3** DNS library (Java 17+, Scala 3.3 LTS) built around a zero-dependency core and dedicated clients for both standard Scala and ZIO 2.

## Modules

| Module | Artifact | Package | Description |
| --- | --- | --- | --- |
| `core` | `scala-dns-core` | `dns` | Pure Scala 3 DNS models, RFC 1035/6891 binary codec, `ResolvConf` parser (0 runtime dependencies) |
| `sync` | `scala-dns-sync` | `dns.sync` | Synchronous DNS client using the JVM standard library (0 external dependencies) |
| `zio` | `scala-dns-zio` | `zio.dns` | Idiomatic ZIO 2 DNS client (`ZLayer`, single-flight TTL + RFC 2308 negative cache, ZIO Test support) |

## Installation

Compiled with **Scala 3.3 LTS** targeting **Java 17+** for maximum binary compatibility across Scala 3.3+.

```scala
// Pure protocol models & codecs
libraryDependencies += "io.github.siupahc" %% "scala-dns-core" % "<version>"

// Standard synchronous Scala client
libraryDependencies += "io.github.siupahc" %% "scala-dns-sync" % "<version>"

// ZIO 2 client
libraryDependencies += "io.github.siupahc" %% "scala-dns-zio" % "<version>"
```

## Quick Start

### Standard Scala (`scala-dns-sync`)

```scala
import dns.*
import dns.sync.DnsClient

val client = DnsClient.fromSystem()

// High-level typed resolution (no casts, no nulls)
val ips: Either[DnsError, Vector[ResourceRecord[RecordData.A]]] =
  client.resolve("github.com", RecordType.A)

// Low-level dig-style query with compile-time validated domain literal
val full: Either[DnsError, DnsResponse] =
  client.send(DnsQuery(domain"example.com", RecordType.TXT), DnsServer.Cloudflare)
```

### ZIO 2 (`scala-dns-zio`)

```scala
import dns.*
import zio.*
import zio.dns.DnsClient

val program: ZIO[DnsClient, DnsError, Unit] =
  for
    srvs <- DnsClient.resolve(domain"_grpc._tcp.api.internal", RecordType.SRV)
    _    <- ZIO.foreachDiscard(srvs)(rr => Console.printLine(s"${rr.data.target}:${rr.data.port}").orDie)
  yield ()

// Production layer: reads /etc/resolv.conf + single-flight TTL cache
val app = program.provide(DnsClient.live)
```

## Development

```bash
# Run all tests (core, sync, zio)
sbt test

# Format code with scalafmt
sbt scalafmtAll

# Check formatting
sbt scalafmtCheckAll

# Publish locally (~/.ivy2/local) to test from another sbt project
sbt publishLocal
```

## Releasing

Releases are automated via GitHub Actions and `sbt-ci-release` targeting the Sonatype Central Portal.

```bash
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```

## License

Licensed under the [Apache License 2.0](LICENSE).
