package ch.siupahc.dns

/** DNS `CLASS` / `QCLASS` values defined in RFC 1035 §3.2.4 and §3.2.5. */
enum DnsClass(val code: Int):
  case IN                                            extends DnsClass(1)
  case CS                                            extends DnsClass(2)
  case CH                                            extends DnsClass(3)
  case HS                                            extends DnsClass(4)
  case ANY                                           extends DnsClass(255)
  case Unknown private[dns] (override val code: Int) extends DnsClass(code)

object DnsClass:
  def fromCode(code: Int): DnsClass = (code & 0xffff) match
    case 1   => IN
    case 2   => CS
    case 3   => CH
    case 4   => HS
    case 255 => ANY
    case c   => Unknown(c)
