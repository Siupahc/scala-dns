package dns

import scala.annotation.tailrec

/** A validated DNS domain name according to RFC 1034 §3.1 and RFC 1035 §2.3.4.
  *
  * Stored in canonical lowercase form without a trailing dot, except for the root domain which is represented as `"."`.
  *
  * Invariants:
  *   - Each label is 1 to 63 ASCII octets.
  *   - Total wire-format length (sum of `label.length + 1` plus the terminating root null octet) is at most 255 octets.
  */
opaque type DomainName = String

object DomainName:
   val MaxLabelLength: Int = 63
   val MaxWireLength: Int  = 255

   /** The DNS root domain (`"."`), encoded on the wire as a single `0x00` octet. */
   val Root: DomainName = "."

   def fromString(raw: String): Either[DnsError.InvalidDomainName, DomainName] =
     if raw.isEmpty then Left(DnsError.InvalidDomainName(raw, "Domain name cannot be empty"))
     else if raw == "." then Right(Root)
     else
        val withoutTrailingDot =
          if raw.endsWith(".") then raw.dropRight(1) else raw
        if withoutTrailingDot.isEmpty then Left(DnsError.InvalidDomainName(raw, "Domain name contains empty labels"))
        else
           val parts = withoutTrailingDot.split("\\.", -1).toVector
           fromLabels(parts).left.map(err => DnsError.InvalidDomainName(raw, err.reason))

   def fromLabels(labels: Vector[String]): Either[DnsError.InvalidDomainName, DomainName] =
     if labels.isEmpty then Right(Root)
     else
        @tailrec
        def loop(index: Int, wireLength: Int): Either[DnsError.InvalidDomainName, DomainName] =
          if index >= labels.length then
             if wireLength > MaxWireLength then
                Left(
                  DnsError.InvalidDomainName(
                    labels.mkString("."),
                    s"Wire length $wireLength exceeds maximum of $MaxWireLength octets"
                  )
                )
             else Right(labels.map(_.toLowerCase(java.util.Locale.ROOT)).mkString("."))
          else
             val label = labels(index)
             if label.isEmpty then Left(DnsError.InvalidDomainName(labels.mkString("."), "Empty label is not allowed"))
             else if label.length > MaxLabelLength then
                Left(
                  DnsError.InvalidDomainName(
                    labels.mkString("."),
                    s"Label '$label' exceeds maximum length of $MaxLabelLength octets"
                  )
                )
             else if !isValidLabel(label) then
                Left(
                  DnsError.InvalidDomainName(
                    labels.mkString("."),
                    s"Label '$label' contains invalid non-ASCII or control characters"
                  )
                )
             else loop(index + 1, wireLength + 1 + label.length)

        loop(index = 0, wireLength = 1) // 1 for terminating 0x00 root label

   def unsafe(raw: String): DomainName = fromString(raw).fold(err => throw new IllegalArgumentException(err.reason), identity)

   // Printable non-whitespace ASCII (0x21..0x7E), excluding '.'
   private def isValidLabel(label: String): Boolean = label.forall(c => c >= 0x21 && c <= 0x7e && c != '.')

   extension (name: DomainName)
      def value: String = name

      def isRoot: Boolean = name == "."

      /** Fully qualified domain name with a trailing dot (e.g. `"example.com."`, or `"."` for root).
        */
      def fqdn: String = if name == "." then "." else s"$name."

      def labels: Vector[String] =
        if name == "." then Vector.empty
        else name.split("\\.").toVector

      /** Wire-format size in octets (RFC 1035 §3.1), including length prefixes and root null octet.
        */
      def wireLength: Int =
        if name == "." then 1
        else labels.foldLeft(1)((acc, l) => acc + 1 + l.length)
