package dns

import scala.annotation.targetName
import scala.concurrent.duration.*

/** Parsed representation of a POSIX `/etc/resolv.conf` file (`resolv.conf(5)`). */
final case class ResolvConf(
    nameservers: Vector[DnsServer] = Vector.empty,
    searchDomains: Vector[DomainName] = Vector.empty,
    ndots: Int = ResolvConf.DefaultNdots,
    timeout: FiniteDuration = ResolvConf.DefaultTimeout,
    attempts: Int = ResolvConf.DefaultAttempts
):
   /** Generates the ordered list of candidate [[DomainName]]s to query for a raw input name, applying `ndots` and `searchDomains` rules from
     * `resolv.conf(5)`.
     *
     *   - An explicit FQDN ending with `.` (or `"."` itself) is never combined with `searchDomains`.
     *   - If the name has at least `ndots` dots, it is tried as-is first, then with each search domain appended.
     *   - Otherwise, each search domain is tried first, followed by the name as-is.
     */
   @targetName("candidatesString")
   def candidates(rawName: String): Either[DnsError.InvalidDomainName, Vector[DomainName]] = DomainName
     .fromString(rawName)
     .map: base =>
        if base.isRoot || rawName.endsWith(".") || searchDomains.isEmpty then Vector(base)
        else
           val dotCount = rawName.count(_ == '.')
           val expanded = searchDomains.flatMap(suffix => DomainName.fromString(s"${base.value}.${suffix.value}").toOption)
           if dotCount >= ndots then base +: expanded
           else expanded :+ base

   /** Generates candidate [[DomainName]]s for an already-validated [[DomainName]]. */
   def candidates(domain: DomainName): Vector[DomainName] =
     if domain.isRoot || searchDomains.isEmpty then Vector(domain)
     else
        val dotCount = domain.value.count(_ == '.')
        val expanded = searchDomains.flatMap(suffix => DomainName.fromString(s"${domain.value}.${suffix.value}").toOption)
        if dotCount >= ndots then domain +: expanded
        else expanded :+ domain

object ResolvConf:
   val DefaultNdots: Int              = 1
   val MaxNdots: Int                  = 15
   val DefaultTimeout: FiniteDuration = 5.seconds
   val MaxTimeoutSeconds: Int         = 30
   val DefaultAttempts: Int           = 2
   val MaxAttempts: Int               = 5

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

   private def applyOption(conf: ResolvConf, token: String): ResolvConf = token.split(":", 2).toList match
      case "ndots" :: value :: Nil =>
        value.toIntOption.fold(conf)(n => conf.copy(ndots = n.max(0).min(MaxNdots)))
      case "timeout" :: value :: Nil =>
        value.toIntOption.fold(conf)(s => conf.copy(timeout = s.max(1).min(MaxTimeoutSeconds).seconds))
      case "attempts" :: value :: Nil =>
        value.toIntOption.fold(conf)(a => conf.copy(attempts = a.max(1).min(MaxAttempts)))
      case _ =>
        conf
