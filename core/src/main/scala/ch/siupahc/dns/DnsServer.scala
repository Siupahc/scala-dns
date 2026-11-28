package ch.siupahc.dns

/** Transport protocol used to communicate with a DNS server. */
enum DnsTransport:
  case Udp
  case Tcp

/** A target DNS resolver endpoint. */
final case class DnsServer(
    host: String,
    port: Int = 53,
    transport: DnsTransport = DnsTransport.Udp
)

object DnsServer:
  val DefaultPort: Int = 53

  def udp(host: String, port: Int = DefaultPort): DnsServer =
    DnsServer(host, port, DnsTransport.Udp)

  def tcp(host: String, port: Int = DefaultPort): DnsServer =
    DnsServer(host, port, DnsTransport.Tcp)

  val Cloudflare: DnsServer          = udp("1.1.1.1")
  val CloudflareSecondary: DnsServer = udp("1.0.0.1")
  val Google: DnsServer              = udp("8.8.8.8")
  val GoogleSecondary: DnsServer     = udp("8.8.4.4")
  val Quad9: DnsServer               = udp("9.9.9.9")
