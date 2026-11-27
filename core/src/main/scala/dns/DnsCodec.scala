package dns

import java.io.ByteArrayOutputStream
import java.net.{Inet4Address, Inet6Address, InetAddress}
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit
import scala.concurrent.duration.FiniteDuration

/** Pure binary encoder and decoder for DNS messages according to RFC 1035 §4.1 and §4.2.2. */
object DnsCodec:

   /** Encodes a [[DnsQuery]] into wire-format DNS bytes (network byte order / big-endian). */
   def encode(query: DnsQuery): Array[Byte] =
      val out    = new ByteArrayOutputStream(64)
      val header = DnsHeader.query(
        id = query.id,
        recursionDesired = query.recursionDesired,
        qdCount = 1
      )
      writeHeader(out, header)
      writeDomainName(out, query.question.name)
      writeU16(out, query.question.recordType.code)
      writeU16(out, query.question.dnsClass.code)
      out.toByteArray

   /** Decodes a wire-format DNS message into a [[DnsResponse]]. */
   def decode(bytes: Array[Byte]): Either[DnsError, DnsResponse] =
     for
        header   <- readHeader(bytes)
        qsResult <- readQuestions(bytes, DnsHeader.SizeBytes, header.qdCount)
        (questions, afterQs) = qsResult
        ansResult <- readRecords(bytes, afterQs, header.anCount)
        (answers, afterAns) = ansResult
        authResult <- readRecords(bytes, afterAns, header.nsCount)
        (authorities, afterAuths) = authResult
        addResult <- readRecords(bytes, afterAuths, header.arCount)
        (additionals, _) = addResult
     yield DnsResponse(
       header = header,
       questions = questions,
       answers = answers,
       authorities = authorities,
       additionals = additionals
     )

   /** Wraps a DNS wire message with a 2-octet big-endian length prefix for TCP (RFC 1035 §4.2.2). */
   def frameTcp(payload: Array[Byte]): Either[DnsError, Array[Byte]] =
     if payload.length > 0xffff then Left(DnsError.MalformedPacket(s"TCP DNS message too large: ${payload.length} bytes"))
     else
        val framed = new Array[Byte](payload.length + 2)
        framed(0) = ((payload.length >>> 8) & 0xff).toByte
        framed(1) = (payload.length & 0xff).toByte
        System.arraycopy(payload, 0, framed, 2, payload.length)
        Right(framed)

   /** Strips and validates the 2-octet TCP length prefix (RFC 1035 §4.2.2). */
   def unframeTcp(framed: Array[Byte]): Either[DnsError, Array[Byte]] =
     if framed.length < 2 then Left(DnsError.UnexpectedEof(0, 2, framed.length))
     else
        val expectedLen = readU16Unsafe(framed, 0)
        if framed.length < 2 + expectedLen then Left(DnsError.UnexpectedEof(2, expectedLen, framed.length - 2))
        else Right(java.util.Arrays.copyOfRange(framed, 2, 2 + expectedLen))

   // --- Encoding helpers ---

   private def writeHeader(out: ByteArrayOutputStream, h: DnsHeader): Unit =
      writeU16(out, h.id)
      val flags =
        ((if h.isResponse then 1 else 0) << 15) |
          ((h.opcode.code & 0x0f) << 11) |
          ((if h.authoritativeAnswer then 1 else 0) << 10) |
          ((if h.truncated then 1 else 0) << 9) |
          ((if h.recursionDesired then 1 else 0) << 8) |
          ((if h.recursionAvailable then 1 else 0) << 7) |
          ((h.z & 0x07) << 4) |
          (h.rcode.code & 0x0f)
      writeU16(out, flags)
      writeU16(out, h.qdCount)
      writeU16(out, h.anCount)
      writeU16(out, h.nsCount)
      writeU16(out, h.arCount)

   private def writeDomainName(out: ByteArrayOutputStream, name: DomainName): Unit =
      for label <- name.labels do
         val raw = label.getBytes(StandardCharsets.US_ASCII)
         out.write(raw.length & 0xff)
         out.write(raw, 0, raw.length)
      out.write(0) // terminating root label

   private def writeU16(out: ByteArrayOutputStream, value: Int): Unit =
      out.write((value >>> 8) & 0xff)
      out.write(value & 0xff)

   // --- Decoding helpers ---

   private def readHeader(bytes: Array[Byte]): Either[DnsError, DnsHeader] =
     if bytes.length < DnsHeader.SizeBytes then Left(DnsError.UnexpectedEof(0, DnsHeader.SizeBytes, bytes.length))
     else
        val id    = readU16Unsafe(bytes, 0)
        val flags = readU16Unsafe(bytes, 2)
        Right(
          DnsHeader(
            id = id,
            isResponse = ((flags >>> 15) & 0x01) == 1,
            opcode = Opcode.fromCode((flags >>> 11) & 0x0f),
            authoritativeAnswer = ((flags >>> 10) & 0x01) == 1,
            truncated = ((flags >>> 9) & 0x01) == 1,
            recursionDesired = ((flags >>> 8) & 0x01) == 1,
            recursionAvailable = ((flags >>> 7) & 0x01) == 1,
            z = (flags >>> 4) & 0x07,
            rcode = RCode.fromCode(flags & 0x0f),
            qdCount = readU16Unsafe(bytes, 4),
            anCount = readU16Unsafe(bytes, 6),
            nsCount = readU16Unsafe(bytes, 8),
            arCount = readU16Unsafe(bytes, 10)
          )
        )

   private def readQuestions(
       bytes: Array[Byte],
       startOffset: Int,
       count: Int
   ): Either[DnsError, (Vector[DnsQuestion], Int)] =
      val builder = Vector.newBuilder[DnsQuestion]
      var offset  = startOffset
      var i       = 0
      while i < count do
         readDomainName(bytes, offset) match
            case Left(err)                => return Left(err)
            case Right((name, afterName)) =>
              if afterName + 4 > bytes.length then return Left(DnsError.UnexpectedEof(afterName, 4, bytes.length - afterName))
              val qtype  = RecordType.fromCode(readU16Unsafe(bytes, afterName))
              val qclass = DnsClass.fromCode(readU16Unsafe(bytes, afterName + 2))
              builder += DnsQuestion(name, qtype, qclass)
              offset = afterName + 4
         i += 1
      Right((builder.result(), offset))

   private def readRecords(
       bytes: Array[Byte],
       startOffset: Int,
       count: Int
   ): Either[DnsError, (Vector[ResourceRecord[RecordData]], Int)] =
      val builder = Vector.newBuilder[ResourceRecord[RecordData]]
      var offset  = startOffset
      var i       = 0
      while i < count do
         readRecord(bytes, offset) match
            case Left(err)               => return Left(err)
            case Right((rr, nextOffset)) =>
              builder += rr
              offset = nextOffset
         i += 1
      Right((builder.result(), offset))

   private def readRecord(
       bytes: Array[Byte],
       startOffset: Int
   ): Either[DnsError, (ResourceRecord[RecordData], Int)] =
     for
        nameResult <- readDomainName(bytes, startOffset)
        (name, afterName) = nameResult
        _ <- requireBytes(bytes, afterName, 10)
        typeCode    = readU16Unsafe(bytes, afterName)
        dnsClass    = DnsClass.fromCode(readU16Unsafe(bytes, afterName + 2))
        ttlSeconds  = readU32Unsafe(bytes, afterName + 4)
        rdLength    = readU16Unsafe(bytes, afterName + 8)
        rdataOffset = afterName + 10
        _    <- requireBytes(bytes, rdataOffset, rdLength)
        data <- readRecordData(bytes, typeCode, rdataOffset, rdLength)
     yield
        val rr = ResourceRecord(
          name = name,
          dnsClass = dnsClass,
          ttl = FiniteDuration(ttlSeconds, TimeUnit.SECONDS),
          data = data
        )
        (rr, rdataOffset + rdLength)

   /** Decodes a domain name with RFC 1035 §4.1.4 pointer compression and loop protection. */
   private def readDomainName(
       bytes: Array[Byte],
       startOffset: Int
   ): Either[DnsError, (DomainName, Int)] =
      val labels     = Vector.newBuilder[String]
      var pos        = startOffset
      var nextOffset = -1 // offset to resume after the name once a pointer is followed
      var visited    = Set.empty[Int]
      var wireLen    = 1  // terminating 0x00 octet
      var done       = false

      while !done do
         if pos >= bytes.length then return Left(DnsError.UnexpectedEof(pos, 1, 0))

         val len = bytes(pos) & 0xff
         if len == 0 then
            if nextOffset == -1 then nextOffset = pos + 1
            done = true
         else if (len & 0xc0) == 0xc0 then
            // Compression pointer (RFC 1035 §4.1.4)
            if pos + 1 >= bytes.length then return Left(DnsError.UnexpectedEof(pos, 2, bytes.length - pos))
            val target = ((len & 0x3f) << 8) | (bytes(pos + 1) & 0xff)
            if target >= bytes.length then return Left(DnsError.InvalidPointer(pos, target))
            if visited.contains(pos) || visited.contains(target) || target == pos then return Left(DnsError.CompressionLoop(target))
            visited = visited + pos
            if nextOffset == -1 then nextOffset = pos + 2
            pos = target
         else if (len & 0xc0) != 0 then
            return Left(
              DnsError.MalformedPacket(f"Invalid label length prefix 0x$len%02x at offset $pos")
            )
         else
            if pos + 1 + len > bytes.length then return Left(DnsError.UnexpectedEof(pos + 1, len, bytes.length - (pos + 1)))
            wireLen += 1 + len
            if wireLen > DomainName.MaxWireLength then
               return Left(
                 DnsError.MalformedPacket(
                   s"Decoded domain name exceeds maximum wire length of ${DomainName.MaxWireLength} octets"
                 )
               )
            labels += new String(bytes, pos + 1, len, StandardCharsets.US_ASCII)
            pos += 1 + len

      DomainName.fromLabels(labels.result()).map(name => (name, nextOffset))

   private def readRecordData(
       bytes: Array[Byte],
       typeCode: Int,
       offset: Int,
       rdLength: Int
   ): Either[DnsError, RecordData] =
      val rdEnd = offset + rdLength
      RecordType.fromCode(typeCode) match
         case RecordType.A =>
           if rdLength != 4 then Left(DnsError.MalformedPacket(s"A record RDLENGTH must be 4, got $rdLength"))
           else
              val addr = InetAddress
                .getByAddress(java.util.Arrays.copyOfRange(bytes, offset, rdEnd))
                .asInstanceOf[Inet4Address]
              Right(RecordData.A(addr))

         case RecordType.AAAA =>
           if rdLength != 16 then Left(DnsError.MalformedPacket(s"AAAA record RDLENGTH must be 16, got $rdLength"))
           else
              val addr = InetAddress
                .getByAddress(java.util.Arrays.copyOfRange(bytes, offset, rdEnd))
                .asInstanceOf[Inet6Address]
              Right(RecordData.AAAA(addr))

         case RecordType.NS =>
           readExactName(bytes, offset, rdEnd, "NS").map(RecordData.NS.apply)

         case RecordType.CNAME =>
           readExactName(bytes, offset, rdEnd, "CNAME").map(RecordData.CNAME.apply)

         case RecordType.PTR =>
           readExactName(bytes, offset, rdEnd, "PTR").map(RecordData.PTR.apply)

         case RecordType.MX =>
           if rdLength < 3 then Left(DnsError.MalformedPacket(s"MX record RDLENGTH too short: $rdLength"))
           else
              val preference = readU16Unsafe(bytes, offset)
              readExactName(bytes, offset + 2, rdEnd, "MX").map(RecordData.MX(preference, _))

         case RecordType.TXT =>
           readTxtStrings(bytes, offset, rdEnd).map(RecordData.TXT.apply)

         case RecordType.SOA =>
           for
              mnameResult <- readDomainName(bytes, offset)
              (mname, afterMname) = mnameResult
              rnameResult <- readDomainName(bytes, afterMname)
              (rname, afterRname) = rnameResult
              _ <-
                if afterRname + 20 != rdEnd then
                   Left(
                     DnsError.MalformedPacket(
                       s"SOA record length mismatch: expected end at $rdEnd, got ${afterRname + 20}"
                     )
                   )
                else Right(())
           yield RecordData.SOA(
             mname = mname,
             rname = rname,
             serial = readU32Unsafe(bytes, afterRname),
             refresh = FiniteDuration(readU32Unsafe(bytes, afterRname + 4), TimeUnit.SECONDS),
             retry = FiniteDuration(readU32Unsafe(bytes, afterRname + 8), TimeUnit.SECONDS),
             expire = FiniteDuration(readU32Unsafe(bytes, afterRname + 12), TimeUnit.SECONDS),
             minimum = FiniteDuration(readU32Unsafe(bytes, afterRname + 16), TimeUnit.SECONDS)
           )

         case RecordType.SRV =>
           if rdLength < 7 then Left(DnsError.MalformedPacket(s"SRV record RDLENGTH too short: $rdLength"))
           else
              val priority = readU16Unsafe(bytes, offset)
              val weight   = readU16Unsafe(bytes, offset + 2)
              val port     = readU16Unsafe(bytes, offset + 4)
              readExactName(bytes, offset + 6, rdEnd, "SRV").map(
                RecordData.SRV(priority, weight, port, _)
              )

         case RecordType.Unknown(code) =>
           val raw = java.util.Arrays.copyOfRange(bytes, offset, rdEnd).toVector
           Right(RecordData.Unknown(code, raw))

   private def readExactName(
       bytes: Array[Byte],
       offset: Int,
       rdEnd: Int,
       recordLabel: String
   ): Either[DnsError, DomainName] = readDomainName(bytes, offset).flatMap: (name, nextOffset) =>
      if nextOffset != rdEnd then
         Left(
           DnsError.MalformedPacket(
             s"$recordLabel record length mismatch: expected end at $rdEnd, got $nextOffset"
           )
         )
      else Right(name)

   private def readTxtStrings(
       bytes: Array[Byte],
       offset: Int,
       rdEnd: Int
   ): Either[DnsError, Vector[String]] =
      val builder = Vector.newBuilder[String]
      var pos     = offset
      while pos < rdEnd do
         val strLen = bytes(pos) & 0xff
         pos += 1
         if pos + strLen > rdEnd then
            return Left(
              DnsError.MalformedPacket(
                s"TXT character-string length $strLen exceeds RDATA boundary at offset $pos"
              )
            )
         builder += new String(bytes, pos, strLen, StandardCharsets.UTF_8)
         pos += strLen
      Right(builder.result())

   private def requireBytes(bytes: Array[Byte], offset: Int, needed: Int): Either[DnsError, Unit] =
     if offset + needed > bytes.length then Left(DnsError.UnexpectedEof(offset, needed, math.max(0, bytes.length - offset)))
     else Right(())

   private def readU16Unsafe(bytes: Array[Byte], offset: Int): Int = ((bytes(offset) & 0xff) << 8) | (bytes(offset + 1) & 0xff)

   private def readU32Unsafe(bytes: Array[Byte], offset: Int): Long = ((bytes(offset) & 0xffL) << 24) |
     ((bytes(offset + 1) & 0xffL) << 16) |
     ((bytes(offset + 2) & 0xffL) << 8) |
     (bytes(offset + 3) & 0xffL)
