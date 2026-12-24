plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ktlint)
    alias(libs.plugins.animalsniffer)
}

kotlin {
    jvmToolchain(21)
}

// What the phones say in every state: the table both apps render, packaged as it stands in spec/.
sourceSets.main {
    resources.srcDir(rootProject.layout.projectDirectory.dir("../../spec"))
    resources.include("phone-states.json")
}

dependencies {
    api(libs.okhttp)
    api(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.serialization.json)

    // The kit runs on Android 8: every call it makes into Java's library must exist at API 26.
    signature(variantOf(libs.gummy.bears.api) { artifactType("signature") })

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.okhttp.mockwebserver)
}

// Only the kit's own code runs on the phone; its tests run on the JVM alone.
animalsniffer {
    sourceSets = listOf(project.sourceSets.main.get())
}
