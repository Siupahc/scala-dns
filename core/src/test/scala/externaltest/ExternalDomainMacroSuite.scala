package externaltest

import ch.siupahc.dns.*
import munit.FunSuite

class ExternalDomainMacroSuite extends FunSuite:
  test("domain interpolator compiles and works from an external package"):
    val d: DomainName = domain"Example.COM."
    assertEquals(d.value, "example.com")
    assertEquals(domain".", DomainName.Root)
    assert(compileErrors("""domain"bad..name"""").nonEmpty)
