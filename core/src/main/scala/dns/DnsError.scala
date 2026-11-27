package dns

import scala.concurrent.duration.FiniteDuration

enum DnsError:
   case InvalidDomainName(input: String, reason: String)
   case MalformedPacket(reason: String)
   case UnexpectedEof(offset: Int, needed: Int, available: Int)
   case CompressionLoop(offset: Int)
   case InvalidPointer(pointerOffset: Int, targetOffset: Int)
   case ResponseMismatch(reason: String)
   case TruncatedResponse(domain: DomainName)
   case NoServersConfigured
   case NxDomain(domain: DomainName)
   case ServFail(message: String)
   case Refused(message: String)
   case FormatError(message: String)
   case NotImplemented(message: String)
   case UnexpectedRCode(rcode: RCode)
   case Timeout(after: FiniteDuration)
   case NetworkFailure(cause: Throwable)
