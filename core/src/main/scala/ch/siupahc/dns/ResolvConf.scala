package ch.siupahc.dns

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, NoSuchFileException, Path}
import scala.util.control.NonFatal

import java.time.Duration

/** Parsed representation of a POSIX `/etc/resolv.conf` file (`resolv.conf(5)`). */
final case class ResolvConf(
    nameservers: Vector[DnsServer] = Vector.empty,
    searchDomains: Vector[DomainName] = Vector.empty,
    ndots: Int = ResolvConf.DefaultNdots,
    timeout: Duration = ResolvConf.DefaultTimeout,
    attempts: Int = ResolvConf.DefaultAttempts
):
  /** Generates the ordered, deduplicated list of candidate [[DomainName]]s to query for a raw input
    * name, applying `ndots` and `searchDomains` rules from `resolv.conf(5)`.
    */
  def candidates(rawName: String): Either[DnsError.InvalidDomainName, Vector[DomainName]] =
    DomainName
      .fromString(rawName)
      .map: base =>
        if base.isRoot || rawName.endsWith(".") || searchDomains.isEmpty then Vector(base)
        else
          val dotCount = rawName.count(_ == '.')
          val expanded = searchDomains.flatMap(suffix => base.append(suffix).toOption)
          val ordered  = if dotCount >= ndots then base +: expanded else expanded :+ base
          ordered.distinct

object ResolvConf:
  private[dns] def readStrict(path: Path): Either[SystemDnsConfigError, ResolvConf] =
    try
      val conf    = ResolvConf.parse(Files.readString(path, StandardCharsets.ISO_8859_1))
      val servers =
        conf.nameservers.filter { server =>
          if server.host.contains('%') then
            server.host.contains(':') && scala.util
              .Try(java.net.InetAddress.getByName(server.host))
              .isSuccess
          else HostsFile.parseIpLiteral(server.host).isDefined
        }
      Either.cond(
        servers.nonEmpty,
        conf.copy(nameservers = servers),
        SystemDnsConfigError.NoValidNameservers(path)
      )
    catch
      case _: NoSuchFileException => Left(SystemDnsConfigError.Missing(path))
      case NonFatal(cause)        => Left(SystemDnsConfigError.Unreadable(path, cause))

  val DefaultNdots: Int        = 1
  val MaxNdots: Int            = 15
  val DefaultTimeout: Duration = Duration.ofSeconds(5)
  val MaxTimeoutSeconds: Int   = 30
  val DefaultAttempts: Int     = 2
  val MaxAttempts: Int         = 5

  val empty: ResolvConf = ResolvConf()

  /** Purely parses the text contents of a `/etc/resolv.conf` file. */
  def parse(content: String): ResolvConf = content.linesIterator.foldLeft(empty): (conf, rawLine) =>
    val line = stripComment(rawLine).trim
    if line.isEmpty then conf
    else
      line.split("\\s+").toList match
        case "nameserver" :: host :: _ if host.nonEmpty =>
          conf.copy(nameservers = conf.nameservers :+ DnsServer.udp(host))
        case "search" :: domains =>
          val parsed = domains.flatMap(d => DomainName.fromString(d).toOption).toVector
          conf.copy(searchDomains = parsed)
        case "domain" :: single :: _ =>
          val parsed = DomainName.fromString(single).toOption.toVector
          conf.copy(searchDomains = parsed)
        case "options" :: opts =>
          opts.foldLeft(conf)(applyOption)
        case _ =>
          conf

  private def stripComment(line: String): String =
    val hashIdx = line.indexOf('#')
    val semiIdx = line.indexOf(';')
    val cutIdx  = (hashIdx, semiIdx) match
      case (-1, -1) => -1
      case (-1, s)  => s
      case (h, -1)  => h
      case (h, s)   => math.min(h, s)
    if cutIdx < 0 then line else line.substring(0, cutIdx)

  private def applyOption(conf: ResolvConf, token: String): ResolvConf =
    token.split(":", 2).toList match
      case "ndots" :: value :: Nil =>
        value.toIntOption.fold(conf)(n => conf.copy(ndots = n.max(0).min(MaxNdots)))
      case "timeout" :: value :: Nil =>
        value.toIntOption.fold(conf)(s =>
          conf.copy(timeout = Duration.ofSeconds(s.max(1).min(MaxTimeoutSeconds).toLong))
        )
      case "attempts" :: value :: Nil =>
        value.toIntOption.fold(conf)(a => conf.copy(attempts = a.max(1).min(MaxAttempts)))
      case _ =>
        conf
