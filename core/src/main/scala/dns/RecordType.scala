package dns

/** GADT mapping each DNS `TYPE` / `QTYPE` code (RFC 1035 §3.2.2) to its typed [[RecordData]]. */
sealed trait RecordType[A <: RecordData]:
   def code: Int

object RecordType:
   case object A extends RecordType[RecordData.A]:
      val code: Int = 1
   case object NS extends RecordType[RecordData.NS]:
      val code: Int = 2
   case object CNAME extends RecordType[RecordData.CNAME]:
      val code: Int = 5
   case object SOA extends RecordType[RecordData.SOA]:
      val code: Int = 6
   case object PTR extends RecordType[RecordData.PTR]:
      val code: Int = 12
   case object MX extends RecordType[RecordData.MX]:
      val code: Int = 15
   case object TXT extends RecordType[RecordData.TXT]:
      val code: Int = 16
   case object AAAA extends RecordType[RecordData.AAAA]:
      val code: Int = 28
   case object SRV extends RecordType[RecordData.SRV]:
      val code: Int = 33
   case object OPT extends RecordType[RecordData.OPT]:
      val code: Int = 41

   final case class Unknown private[dns] (code: Int) extends RecordType[RecordData.Unknown]

   def fromCode(code: Int): RecordType[? <: RecordData] = (code & 0xffff) match
      case 1  => A
      case 2  => NS
      case 5  => CNAME
      case 6  => SOA
      case 12 => PTR
      case 15 => MX
      case 16 => TXT
      case 28 => AAAA
      case 33 => SRV
      case 41 => OPT
      case c  => Unknown(c)
