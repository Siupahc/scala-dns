package dns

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
        var wireLength            = 1 // terminating 0x00 root label
        var error: Option[String] = None
        var i                     = 0
        while i < labels.length && error.isEmpty do
           val label = labels(i)
           if label.isEmpty then error = Some("Empty label is not allowed")
           else if label.length > MaxLabelLength then error = Some(s"Label '$label' exceeds maximum length of $MaxLabelLength octets")
           else if !isValidLabel(label) then error = Some(s"Label '$label' contains invalid non-ASCII or control characters")
           else wireLength += 1 + label.length
           i += 1

        error match
           case Some(reason) =>
             Left(DnsError.InvalidDomainName(labels.mkString("."), reason))
           case None if wireLength > MaxWireLength =>
             Left(
               DnsError.InvalidDomainName(
                 labels.mkString("."),
                 s"Wire length $wireLength exceeds maximum of $MaxWireLength octets"
               )
             )
           case None =>
             Right(labels.map(_.toLowerCase(java.util.Locale.ROOT)).mkString("."))

   def unsafe(raw: String): DomainName = fromString(raw).fold(err => throw new IllegalArgumentException(err.reason), identity)

   private def isValidLabel(label: String): Boolean =
      var i = 0
      while i < label.length do
         val c = label.charAt(i)
         // Printable non-whitespace ASCII (0x21..0x7E), excluding '.'
         if c < 0x21 || c > 0x7e || c == '.' then return false
         i += 1
      true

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
