package dns

/** DNS header `OPCODE` (4-bit field, RFC 1035 §4.1.1). */
enum Opcode(val code: Int):
   case Query                           extends Opcode(0)
   case IQuery                          extends Opcode(1)
   case Status                          extends Opcode(2)
   case Unknown(override val code: Int) extends Opcode(code)

object Opcode:
   def fromCode(code: Int): Opcode = code match
      case 0 => Query
      case 1 => IQuery
      case 2 => Status
      case c => Unknown(c)

/** DNS header `RCODE` (4-bit response code, RFC 1035 §4.1.1). */
enum RCode(val code: Int):
   case NoError                         extends RCode(0)
   case FormErr                         extends RCode(1)
   case ServFail                        extends RCode(2)
   case NxDomain                        extends RCode(3)
   case NotImp                          extends RCode(4)
   case Refused                         extends RCode(5)
   case Unknown(override val code: Int) extends RCode(code)

object RCode:
   def fromCode(code: Int): RCode = code match
      case 0 => NoError
      case 1 => FormErr
      case 2 => ServFail
      case 3 => NxDomain
      case 4 => NotImp
      case 5 => Refused
      case c => Unknown(c)

/** The fixed 12-octet DNS message header (RFC 1035 §4.1.1).
  *
  * {{{
  *                                 1  1  1  1  1  1
  *   0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
  * +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
  * |                      ID                       |
  * +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
  * |QR|   Opcode  |AA|TC|RD|RA|   Z    |   RCODE   |
  * +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
  * |                    QDCOUNT                    |
  * +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
  * |                    ANCOUNT                    |
  * +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
  * |                    NSCOUNT                    |
  * +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
  * |                    ARCOUNT                    |
  * +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
  * }}}
  */
final case class DnsHeader(
    id: Int,
    isResponse: Boolean,
    opcode: Opcode,
    authoritativeAnswer: Boolean,
    truncated: Boolean,
    recursionDesired: Boolean,
    recursionAvailable: Boolean,
    z: Int,
    rcode: RCode,
    qdCount: Int,
    anCount: Int,
    nsCount: Int,
    arCount: Int
)

object DnsHeader:
   val SizeBytes: Int = 12

   def query(id: Int, recursionDesired: Boolean = true, qdCount: Int = 1): DnsHeader = DnsHeader(
     id = id & 0xffff,
     isResponse = false,
     opcode = Opcode.Query,
     authoritativeAnswer = false,
     truncated = false,
     recursionDesired = recursionDesired,
     recursionAvailable = false,
     z = 0,
     rcode = RCode.NoError,
     qdCount = qdCount,
     anCount = 0,
     nsCount = 0,
     arCount = 0
   )
