package ch.siupahc.dns

import java.nio.file.Path

enum SystemDnsConfigError:
  case Missing(path: Path)
  case Unreadable(path: Path, cause: Throwable)
  case NoValidNameservers(path: Path)

  def message: String = this match
    case Missing(path)           => s"Resolver configuration is missing: $path"
    case Unreadable(path, cause) => s"Cannot read resolver configuration $path: ${cause.getMessage}"
    case NoValidNameservers(path) => s"No valid nameserver IP addresses in $path"
