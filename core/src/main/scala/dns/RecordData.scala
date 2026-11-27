package dns

import java.net.{Inet4Address, Inet6Address}
import scala.concurrent.duration.FiniteDuration

/** Typed payload of a DNS Resource Record (RFC 1035 §3.3, AAAA RFC 3596, SRV RFC 2782, OPT RFC 6891). */
enum RecordData:
   /** IPv4 host address (RFC 1035 §3.4.1, TYPE = 1, CLASS = IN). */
   case A(address: Inet4Address)

   /** Authoritative name server (RFC 1035 §3.3.11, TYPE = 2). */
   case NS(nsdname: DomainName)

   /** Canonical name for an alias (RFC 1035 §3.3.1, TYPE = 5). */
   case CNAME(cname: DomainName)

   /** Start of a zone of authority (RFC 1035 §3.3.13, TYPE = 6). */
   case SOA(
       mname: DomainName,
       rname: DomainName,
       serial: Long,
       refresh: FiniteDuration,
       retry: FiniteDuration,
       expire: FiniteDuration,
       minimum: FiniteDuration
   )

   /** Domain name pointer (RFC 1035 §3.3.12, TYPE = 12). */
   case PTR(ptrdname: DomainName)

   /** Mail exchange (RFC 1035 §3.3.9, TYPE = 15). */
   case MX(preference: Int, exchange: DomainName)

   /** Text strings (RFC 1035 §3.3.14, TYPE = 16). */
   case TXT(strings: Vector[String])

   /** IPv6 host address (RFC 3596, TYPE = 28, CLASS = IN). */
   case AAAA(address: Inet6Address)

   /** Service locator (RFC 2782, TYPE = 33). */
   case SRV(priority: Int, weight: Int, port: Int, target: DomainName)

   /** EDNS0 OPT pseudo-record (RFC 6891 §6, TYPE = 41). */
   case OPT(
       udpPayloadSize: Int,
       extendedRCode: Int,
       version: Int,
       dnssecOk: Boolean,
       rawOptions: Vector[Byte]
   )

   /** Unrecognized or class-specific unparsed record type, preserved as raw octets. */
   case Unknown(typeCode: Int, raw: Vector[Byte])
