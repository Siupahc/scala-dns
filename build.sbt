val scala3LtsVersion       = "3.3.9"
val zioVersion             = "2.1.27"
val munitVersion           = "1.3.6"
val munitScalacheckVersion = "1.3.1"

inThisBuild(
  List(
    scalaVersion := scala3LtsVersion,
    organization := "ch.siupahc",
    homepage     := Some(url("https://github.com/Siupahc/scala-dns")),
    licenses     := List(License.Apache2),
    developers   := List(
      Developer(
        id = "Siupahc",
        name = "Louis Chapuis",
        email = "97094195+Siupahc@users.noreply.github.com",
        url = url("https://github.com/Siupahc")
      )
    ),
    scmInfo := Some(
      ScmInfo(
        url("https://github.com/Siupahc/scala-dns"),
        "scm:git:git@github.com:Siupahc/scala-dns.git"
      )
    ),
    versionScheme := Some("early-semver"),
    scalacOptions ++= Seq(
      "-release",
      "17",
      "-deprecation",
      "-feature",
      "-unchecked",
      "-Wunused:imports"
    )
  )
)

lazy val root = project
  .in(file("."))
  .aggregate(core, sync, zio)
  .settings(
    name           := "scala-dns",
    publish / skip := true
  )

lazy val core = project
  .in(file("core"))
  .settings(
    name := "scala-dns-core",
    description := "Pure Scala 3 DNS protocol models, codecs, and utilities with zero external dependencies",
    libraryDependencies ++= Seq(
      "org.scalameta" %% "munit"            % munitVersion           % Test,
      "org.scalameta" %% "munit-scalacheck" % munitScalacheckVersion % Test
    )
  )

lazy val sync = project
  .in(file("sync"))
  .dependsOn(core)
  .settings(
    name        := "scala-dns-sync",
    description := "Synchronous Scala 3 DNS client built on the JVM standard library",
    libraryDependencies += "org.scalameta" %% "munit" % munitVersion % Test
  )

lazy val zio = project
  .in(file("zio"))
  .dependsOn(core)
  .settings(
    name        := "scala-dns-zio",
    description := "Idiomatic ZIO 2 DNS client",
    libraryDependencies ++= Seq(
      "dev.zio" %% "zio"          % zioVersion,
      "dev.zio" %% "zio-test"     % zioVersion % Test,
      "dev.zio" %% "zio-test-sbt" % zioVersion % Test
    ),
    testFrameworks += new TestFramework("zio.test.sbt.ZTestFramework")
  )
