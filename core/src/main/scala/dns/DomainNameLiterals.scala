package dns

import scala.quoted.*

extension (inline sc: StringContext)
   /** Compile-time validated DNS domain name literal (e.g. `domain"example.com"`). */
   inline def domain(inline args: Any*): DomainName = ${ DomainNameLiterals.domainImpl('sc, 'args) }

private object DomainNameLiterals:
   def domainImpl(sc: Expr[StringContext], args: Expr[Seq[Any]])(using Quotes): Expr[DomainName] =
      import quotes.reflect.*

      val parts = sc match
         case '{ StringContext(${ Varargs(rawParts) }*) } =>
           rawParts.map(_.valueOrAbort)
         case _ =>
           report.errorAndAbort("domain\"...\" must be used with a compile-time string literal")

      val hasArgs = args match
         case Varargs(exprs) => exprs.nonEmpty
         case _              => true

      if hasArgs || parts.length != 1 then
         report.errorAndAbort(
           "domain\"...\" only supports compile-time string literals; use DomainName.fromString(...) for dynamic values"
         )

      val raw = parts.head
      DomainName.fromString(raw) match
         case Left(err) =>
           report.errorAndAbort(s"Invalid DNS domain name '$raw': ${err.reason}")
         case Right(validated) =>
           val labelExprs = Expr.ofSeq(validated.labels.map(Expr(_)))
           '{ DomainName.trusted(Vector.from($labelExprs)) }
