import dns.*
import java.net.{DatagramPacket, DatagramSocket, InetAddress}

// 1. Validation de noms de domaine (RFC 1034 / 1035)
val good   = DomainName.fromString("GitHub.COM.")
val root   = DomainName.fromString(".")
val srv    = DomainName.fromString("_grpc._tcp.orders.svc.cluster.local")
val bad    = DomainName.fromString("foo..bar.com")
val domain = DomainName.unsafe("github.com")

domain.value
domain.fqdn
domain.labels
domain.wireLength

// 2. Construction et encodage binaire d'une requête DNS
val query   = DnsQuery(id = 0x4242, domain = domain, recordType = RecordType.A)
val encoded = DnsCodec.encode(query)
encoded.map(b => f"${b & 0xff}%02x").mkString(" ")

// 3. Envoi réel en UDP vers 1.1.1.1:53 et décodage de la réponse
def queryUdp(q: DnsQuery, server: String = "1.1.1.1", port: Int = 53): Either[DnsError, DnsResponse] =
  val socket = new DatagramSocket()
  try
    socket.setSoTimeout(3000)
    val reqBytes = DnsCodec.encode(q)
    val reqPkt   = new DatagramPacket(reqBytes, reqBytes.length, InetAddress.getByName(server), port)
    socket.send(reqPkt)

    val buf    = new Array[Byte](512)
    val resPkt = new DatagramPacket(buf, buf.length)
    socket.receive(resPkt)

    DnsCodec.decode(java.util.Arrays.copyOf(buf, resPkt.getLength))
  finally socket.close()

val aResp   = queryUdp(DnsQuery(0x1111, DomainName.unsafe("github.com"), RecordType.A))
val mxResp  = queryUdp(DnsQuery(0x2222, DomainName.unsafe("gmail.com"), RecordType.MX))
val txtResp = queryUdp(DnsQuery(0x3333, DomainName.unsafe("github.com"), RecordType.TXT))

// 4. Extraction typée (sans cast !) grâce au GADT RecordType[A]
val ips = aResp.map(_.answersOf(RecordType.A).map(rr => s"${rr.data.address.getHostAddress} (TTL=${rr.ttl})"))
val mxs = mxResp.map(_.answersOf(RecordType.MX).map(rr => s"${rr.data.preference} -> ${rr.data.exchange}"))
val txts = txtResp.map(_.answersOf(RecordType.TXT).flatMap(_.data.strings))
