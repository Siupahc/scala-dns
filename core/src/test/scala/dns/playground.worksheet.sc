import dns.*
import java.net.{DatagramPacket, DatagramSocket, InetAddress}

// 1. Validation de noms de domaine (compile-time & runtime)
val compiled = domain"GitHub.COM."
val root     = domain"."
val srv      = domain"_grpc._tcp.orders.svc.cluster.local"
val dynamic  = DomainName.fromString("foo..bar.com")

compiled.value
compiled.fqdn
compiled.labels
compiled.wireLength

// 2. Construction et encodage binaire d'une requête DNS (sans inventer d'ID !)
val query   = DnsQuery(domain"github.com", RecordType.A, id = Some(0x4242))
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

val aResp   = queryUdp(DnsQuery(domain"github.com", RecordType.A))
val mxResp  = queryUdp(DnsQuery(domain"gmail.com", RecordType.MX))
val txtResp = queryUdp(DnsQuery(domain"github.com", RecordType.TXT))

// 4. Extraction typée (sans cast !) grâce au GADT RecordType[A]
val ips  = aResp.map(_.answersOf(RecordType.A).map(rr => s"${rr.data.address.getHostAddress} (TTL=${rr.ttl})"))
val mxs  = mxResp.map(_.answersOf(RecordType.MX).map(rr => s"${rr.data.preference} -> ${rr.data.exchange}"))
val txts = txtResp.map(_.answersOf(RecordType.TXT).flatMap(_.data.strings))
