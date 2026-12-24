// Runs the generated Kotlin bindings on the JVM against the host build of the
// library: scripts/mobile/build-host.sh builds it and the fixture-vault example
// and generates generated/ first. The build directory is -PnativeDir, by
// default the workspace's target/debug.
plugins {
    kotlin("jvm") version "2.4.21"
}

kotlin {
    jvmToolchain(21)
    sourceSets["main"].kotlin.srcDir("generated")
}

dependencies {
    implementation("net.java.dev.jna:jna:5.19.1")
    testImplementation(kotlin("test-junit"))
}

tasks.test {
    val nativeDir =
        providers
            .gradleProperty("nativeDir")
            .orElse(layout.projectDirectory.dir("../../../target/debug").asFile.absolutePath)
    systemProperty("jna.library.path", nativeDir.get())
    systemProperty("fixtureVault", "${nativeDir.get()}/examples/fixture-vault")
    testLogging {
        events("passed", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
