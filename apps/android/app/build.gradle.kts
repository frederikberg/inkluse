plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.roborazzi)
    alias(libs.plugins.ktlint)
}

// versionCode is derived from the one version source, so an upgrade is always accepted by Android:
// 1.2.3 -> 10203. A pre-release suffix ("-rc1") does not change the code.
val appVersionName: String = providers.gradleProperty("appVersionName").get()
val appVersionCode: Int =
    appVersionName
        .substringBefore('-')
        .split('.')
        .map(String::toInt)
        .let { (major, minor, patch) -> major * 10_000 + minor * 100 + patch }

// Where scripts/mobile/build-android.sh puts the bindings and the native libraries.
val mobileBindings: Directory = rootProject.layout.projectDirectory.dir("../../crates/mobile/kotlin")

// The release keystore reaches the build as a file path and a password in the environment; a
// debug build signs with the SDK's debug key and needs neither.
val releaseKeystoreFile: Provider<String> = providers.environmentVariable("RELEASE_KEYSTORE_FILE")
val releaseKeystorePassword: Provider<String> = providers.environmentVariable("RELEASE_KEYSTORE_PASSWORD")

android {
    namespace = "com.frederikberg.inkluse"
    compileSdk {
        version =
            release(37) {
                minorApiLevel = 2
            }
    }

    defaultConfig {
        applicationId = "com.frederikberg.inkluse"
        minSdk = 26
        targetSdk = 37
        versionCode = appVersionCode
        versionName = appVersionName

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        // The ABIs the import library is built for. Without the filter JNA's AAR adds its native
        // part for every other ABI, and a 32-bit phone would install an app that fails at its
        // first call into the library.
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    signingConfigs {
        if (releaseKeystoreFile.isPresent && releaseKeystorePassword.isPresent) {
            create("release") {
                storeFile = file(releaseKeystoreFile.get())
                storePassword = releaseKeystorePassword.get()
                keyAlias = "release"
                keyPassword = releaseKeystorePassword.get()
            }
        }
    }

    buildTypes {
        // Only a build installed from a release looks at the releases feed for a newer version.
        debug {
            buildConfigField("boolean", "CHECKS_RELEASES", "false")
        }
        release {
            buildConfigField("boolean", "CHECKS_RELEASES", "true")
            isMinifyEnabled = false
            signingConfigs.findByName("release")?.let { signingConfig = it }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true
    }

    // The import library: its generated Kotlin bindings and the native library for each ABI, both made
    // by scripts/mobile/build-android.sh at the repository's root before any build of the app.
    sourceSets.getByName("main") {
        kotlin.directories += mobileBindings.dir("generated").asFile.path
        jniLibs.directories += mobileBindings.dir("jniLibs").asFile.path
    }
}

ktlint {
    val generated = mobileBindings.asFile.path
    filter { exclude { it.file.path.startsWith(generated) } }
}

// An app without the import library would build and then fail at its first call.
val requireMobileLibrary =
    tasks.register("requireMobileLibrary") {
        val bindings = mobileBindings.file("generated/com/frederikberg/inkluse/mobile/inkluse_mobile.kt").asFile
        val message = "The import library is missing: run scripts/mobile/build-android.sh at the repository's root."
        doLast { check(bindings.isFile) { message } }
    }
tasks.matching { it.name.startsWith("compile") && it.name.endsWith("Kotlin") }.configureEach {
    dependsOn(requireMobileLibrary)
}

kotlin {
    jvmToolchain(21)
}

// The approved screenshots are what the screen tests compare against: a changed picture runs them again.
tasks.withType<Test>().configureEach {
    inputs
        .dir("src/test/screenshots")
        .withPropertyName("approvedScreenshots")
        .withPathSensitivity(PathSensitivity.RELATIVE)
}

// An unsigned release APK installs nowhere, so a release build without the keystore fails instead
// of producing one.
val requireReleaseSigning =
    tasks.register("requireReleaseSigning") {
        val present = releaseKeystoreFile.isPresent && releaseKeystorePassword.isPresent
        val message = "A release build needs RELEASE_KEYSTORE_FILE and RELEASE_KEYSTORE_PASSWORD in the environment."
        doLast { check(present) { message } }
    }
tasks.matching { it.name == "packageRelease" || it.name == "bundleRelease" }.configureEach {
    dependsOn(requireReleaseSigning)
}

dependencies {
    implementation(project(":kit"))

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.browser)
    implementation(libs.androidx.work.runtime)
    implementation(libs.androidx.biometric)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.timber)
    // The bindings' runtime; the AAR carries its native part for every ABI, abiFilters above keeps two.
    implementation(libs.jna) { artifact { type = "aar" } }

    debugImplementation(libs.nanohttpd)
    debugImplementation(libs.androidx.compose.ui.test.manifest)

    testImplementation(libs.junit)
    testImplementation(libs.robolectric)
    testImplementation(libs.androidx.test.core)
    testImplementation(libs.androidx.work.testing)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(platform(libs.androidx.compose.bom))
    testImplementation(libs.androidx.compose.ui.test.junit4)
    testImplementation(libs.roborazzi)
    testImplementation(libs.roborazzi.compose)
    testImplementation(libs.roborazzi.junit.rule)

    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.core)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.work.testing)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
}

// The libraries the release build packages, each with the licence its published POM names (or its
// parent POM's) and its address, one per line separated by tabs; tooling/third_party_notices.py reads it.
tasks.register("thirdPartyLibraries") {
    notCompatibleWithConfigurationCache("resolves POMs of the release classpath while it runs")
    doLast {
        fun pom(coordinates: String): org.w3c.dom.Element? =
            runCatching {
                val file = configurations.detachedConfiguration(dependencies.create("$coordinates@pom")).singleFile
                javax.xml.parsers.DocumentBuilderFactory
                    .newInstance()
                    .newDocumentBuilder()
                    .parse(file)
                    .documentElement
            }.getOrNull()

        fun org.w3c.dom.Element.child(name: String): org.w3c.dom.Element? =
            (0 until childNodes.length).map(childNodes::item).filterIsInstance<org.w3c.dom.Element>().firstOrNull {
                it.tagName == name
            }

        val components =
            configurations
                .getByName("releaseRuntimeClasspath")
                .incoming.resolutionResult.allComponents
                .mapNotNull { it.id as? org.gradle.api.artifacts.component.ModuleComponentIdentifier }
                .map { "${it.group}:${it.module}:${it.version}" }
                .sorted()
        for (coordinates in components) {
            var at: String? = coordinates
            var url = ""
            var licence = "licence not stated in its POM"
            while (at != null) {
                val root = pom(at) ?: break
                if (url.isEmpty()) {
                    url =
                        root
                            .child("url")
                            ?.textContent
                            ?.trim()
                            .orEmpty()
                }
                val licences =
                    root
                        .child("licenses")
                        ?.getElementsByTagName("license")
                        ?.let { list ->
                            (0 until list.length).map { list.item(it) as org.w3c.dom.Element }.map { lic ->
                                listOfNotNull(
                                    lic.child("name"),
                                    lic.child("url"),
                                ).joinToString(" ") { it.textContent.trim() }
                            }
                        }.orEmpty()
                if (licences.isNotEmpty()) {
                    licence = licences.joinToString("; ")
                    break
                }
                at =
                    root.child("parent")?.let { p ->
                        listOf(
                            "groupId",
                            "artifactId",
                            "version",
                        ).joinToString(":") {
                            p
                                .child(it)
                                ?.textContent
                                ?.trim()
                                .orEmpty()
                        }
                    }
            }
            println("$coordinates\t$licence\t$url")
        }
    }
}
