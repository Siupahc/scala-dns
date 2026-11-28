package ch.siupahc.dns

import java.net.{Inet4Address, Inet6Address, InetAddress}
import java.time.Duration
import scala.util.Try

/** Parsed representation of a static `/etc/hosts` (or Windows `hosts`) file. */
final case class HostsFile(
    ipv4: Map[DomainName, Vector[Inet4Address]] = Map.empty,
    ipv6: Map[DomainName, Vector[Inet6Address]] = Map.empty
):
  def lookupA(domain: DomainName): Vector[Inet4Address] =
    ipv4.getOrElse(domain, Vector.empty)

  def lookupAAAA(domain: DomainName): Vector[Inet6Address] =
    ipv6.getOrElse(domain, Vector.empty)

  def lookupAddresses(domain: DomainName): Vector[InetAddress] =
    lookupA(domain) ++ lookupAAAA(domain)

  /** Looks up static host records matching `recordType` (`A` or `AAAA`), returning `None` if no
    * entry of that family exists for `domain` (allowing fallback to DNS).
    */
  def lookupRecords[A <: RecordData](
      domain: DomainName,
      recordType: RecordType[A]
  ): Option[Vector[ResourceRecord[A]]] = recordType match
    case RecordType.A =>
      val addrs = lookupA(domain)
      Option.when(addrs.nonEmpty)(
        addrs.map(ip =>
          ResourceRecord(domain, DnsClass.IN, Duration.ZERO, RecordData.A(ip))
            .asInstanceOf[ResourceRecord[A]]
        )
      )
    case RecordType.AAAA =>
      val addrs = lookupAAAA(domain)
      Option.when(addrs.nonEmpty)(
        addrs.map(ip =>
          ResourceRecord(domain, DnsClass.IN, Duration.ZERO, RecordData.AAAA(ip))
            .asInstanceOf[ResourceRecord[A]]
        )
      )
    case _ =>
      None

object HostsFile:
  val empty: HostsFile = HostsFile()

  /** Purely parses the text contents of a POSIX `/etc/hosts` or Windows `hosts` file.
    *
    * Strips leading UTF-8 BOM if present and never performs any network or JVM DNS lookup.
    */
  def parse(content: String): HostsFile =
    val normalized = stripBom(content)
    normalized.linesIterator.foldLeft(empty): (acc, rawLine) =>
      val hashIdx = rawLine.indexOf('#')
      val line    = (if hashIdx < 0 then rawLine else rawLine.substring(0, hashIdx)).trim
      if line.isEmpty then acc
      else
        line.split("\\s+").toList match
          case ipToken :: hostTokens if hostTokens.nonEmpty =>
            parseIpLiteral(ipToken) match
              case Some(v4: Inet4Address) =>
                val names  = hostTokens.flatMap(h => DomainName.fromString(h).toOption)
                val nextV4 = names.foldLeft(acc.ipv4): (m, name) =>
                  val existing = m.getOrElse(name, Vector.empty)
                  if existing.contains(v4) then m else m.updated(name, existing :+ v4)
                acc.copy(ipv4 = nextV4)
              case Some(v6: Inet6Address) =>
                val names  = hostTokens.flatMap(h => DomainName.fromString(h).toOption)
                val nextV6 = names.foldLeft(acc.ipv6): (m, name) =>
                  val existing = m.getOrElse(name, Vector.empty)
                  if existing.contains(v6) then m else m.updated(name, existing :+ v6)
                acc.copy(ipv6 = nextV6)
              case _ =>
                acc
          case _ =>
            acc

  private def stripBom(s: String): String =
    if s.startsWith("\uFEFF") then s.substring(1)
    else if s.startsWith("\u00EF\u00BB\u00BF") then
      s.substring(3) // UTF-8 BOM decoded as ISO-8859-1
    else s

  /** Parses an IPv4 or IPv6 literal strictly without ever triggering a DNS lookup. */
  private[dns] def parseIpLiteral(token: String): Option[InetAddress] =
    parseIpv4Strict(token).orElse(parseIpv6Literal(token))

  private def parseIpv4Strict(s: String): Option[Inet4Address] =
    val parts = s.split("\\.", -1)
    if parts.length != 4 then None
    else
      val octets = parts.flatMap: p =>
        // Reject leading zeros (e.g. "010") to avoid octal vs decimal ambiguity across platforms
        if p.isEmpty || p.length > 3 || (p.length > 1 && p.charAt(0) == '0') || !p.forall(c =>
            c >= '0' && c <= '9'
          )
        then None
        else p.toIntOption.filter(n => n >= 0 && n <= 255).map(_.toByte)
      if octets.length != 4 then None
      else Try(InetAddress.getByAddress(octets).asInstanceOf[Inet4Address]).toOption

  private def parseIpv6Literal(token: String): Option[Inet6Address] =
    val cleaned =
      val pctIdx = token.indexOf('%')
      if pctIdx >= 0 then token.substring(0, pctIdx) else token
    if !cleaned.contains(':') || !cleaned.forall(c =>
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':' || c == '.'
      )
    then None
    else
      Try(InetAddress.getByName(cleaned)).toOption.flatMap:
        case a: Inet6Address => Some(a)
        case a: Inet4Address =>
          val v4     = a.getAddress
          val mapped =
            Array[Byte](
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0xff.toByte,
              0xff.toByte,
              v4(0),
              v4(1),
              v4(2),
              v4(3)
            )
          Try(Inet6Address.getByAddress(null, mapped, -1)).toOption
        case _ => None
