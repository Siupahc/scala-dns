package dns

import scala.annotation.tailrec

/** A validated DNS domain name according to RFC 1034 §3.1, RFC 1035 §2.3.4, and RFC 2181 §11.
  *
  * Always represents an absolute domain name as its canonical sequence of labels, preserving exact label boundaries even when wire-decoded labels
  * contain literal dots. The root domain (`"."`) is represented as `Vector.empty`.
  *
  * Invariants:
  *   - Each label is 1 to 63 octets.
  *   - Total wire-format length (sum of `label.length + 1` plus the terminating root null octet) is at most 255 octets.
  */
opaque type DomainName = Vector[String]

object DomainName:
   val MaxLabelLength: Int = 63
   val MaxWireLength: Int  = 255

   /** The DNS root domain (`"."`), encoded on the wire as a single `0x00` octet. */
   val Root: DomainName = Vector.empty

   /** Internal zero-overhead constructor for compile-time validated literals. */
   private[dns] def trusted(labels: Vector[String]): DomainName = labels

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

   def fromLabels(labels: Vector[String]): Either[DnsError.InvalidDomainName, DomainName] = validateLabels(labels, strictAscii = true)

   /** Permissive constructor for wire-decoded DNS names (RFC 1035 §2.3.3 / RFC 2181 §11), where labels may contain arbitrary octets such as spaces or
     * literal dots in DNS-SD service names.
     */
   private[dns] def fromWireLabels(labels: Vector[String]): Either[DnsError.InvalidDomainName, DomainName] =
     validateLabels(labels, strictAscii = false)

   private def validateLabels(
       labels: Vector[String],
       strictAscii: Boolean
   ): Either[DnsError.InvalidDomainName, DomainName] =
     if labels.isEmpty then Right(Root)
     else
        @tailrec
        def loop(index: Int, wireLength: Int, acc: Vector[String]): Either[DnsError.InvalidDomainName, DomainName] =
          if index >= labels.length then
             if wireLength > MaxWireLength then
                Left(
                  DnsError.InvalidDomainName(
                    labels.mkString("."),
                    s"Wire length $wireLength exceeds maximum of $MaxWireLength octets"
                  )
                )
             else Right(acc)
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
             else if strictAscii && !isValidLabel(label) then
                Left(
                  DnsError.InvalidDomainName(
                    labels.mkString("."),
                    s"Label '$label' contains invalid non-ASCII or control characters"
                  )
                )
             else loop(index + 1, wireLength + 1 + label.length, acc :+ lowercaseAscii(label))

        loop(index = 0, wireLength = 1, acc = Vector.empty) // 1 for terminating 0x00 root label

   def unsafe(raw: String): DomainName = fromString(raw).fold(err => throw new IllegalArgumentException(err.reason), identity)

   // Printable non-whitespace ASCII (0x21..0x7E), excluding '.'
   private def isValidLabel(label: String): Boolean = label.forall(c => c >= 0x21 && c <= 0x7e && c != '.')

   // RFC 1035 §2.3.3: only ASCII A-Z are case-folded, preserving non-ASCII octets intact
   private def lowercaseAscii(s: String): String = s.map(c => if c >= 'A' && c <= 'Z' then (c + 32).toChar else c)

   extension (name: DomainName)
      def value: String = if name.isEmpty then "." else name.mkString(".")

      def isRoot: Boolean = name.isEmpty

      /** Fully qualified domain name with a trailing dot (e.g. `"example.com."`, or `"."` for root).
        */
      def fqdn: String = if name.isEmpty then "." else s"${name.mkString(".")}."

      def labels: Vector[String] = name

      /** Appends another [[DomainName]] as a suffix, validating the combined wire length. */
      def append(suffix: DomainName): Either[DnsError.InvalidDomainName, DomainName] =
        if suffix.isEmpty then Right(name)
        else validateLabels(name ++ suffix, strictAscii = false)

      /** Wire-format size in octets (RFC 1035 §3.1), including length prefixes and root null octet.
        */
      def wireLength: Int = name.foldLeft(1)((acc, l) => acc + 1 + l.length)
