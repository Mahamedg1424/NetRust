import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.netrust.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.netrust.app"
        minSdk = 26
        targetSdk = 35
        // Standard Android versionCode progression. Legacy uses a separate
        // package and a +100000 versionCode namespace (see the legacy flavor).
        versionCode = 4908
        versionName = "0.50.0-nightly.8"
    }

    flavorDimensions += "edition"
    productFlavors {
        create("standard") {
            dimension = "edition"
            minSdk = 26
            buildConfigField("boolean", "LEGACY_EDITION", "false")
            ndk {
                // Ship a single universal APK with 64-bit and 32-bit ARM plus
                // the emulator ABI. CI builds and verifies every Rust target below.
                abiFilters.addAll(listOf("armeabi-v7a", "arm64-v8a", "x86_64"))
            }
        }
        create("legacy") {
            dimension = "edition"
            applicationIdSuffix = ".legacy"
            minSdk = 24
            // Legacy versionCode namespace: standard + 100000 (PR #5's 4525
            // baseline maps to 104525, current nightly.8 4908 maps to 104908).
            // Separate package prevents cross-install; the offset keeps codes
            // monotonic and unambiguous for manual legacy APK updates.
            versionCode = 104908
            versionNameSuffix = "-legacy"
            buildConfigField("boolean", "LEGACY_EDITION", "true")
            ndk {
                // Legacy CI packages one split APK per ABI by passing
                // -PlegacyAbi=<abi>; local builds default to both ARM ABIs.
                val requestedAbi = (project.findProperty("legacyAbi") as? String)
                    ?.trim()
                    .orEmpty()
                if (requestedAbi.isNotEmpty()) {
                    abiFilters.add(requestedAbi)
                } else {
                    abiFilters.addAll(listOf("armeabi-v7a", "arm64-v8a"))
                }
            }
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }

    signingConfigs {
        create("release") {
            // Enable JAR (v1) signing alongside v2/v3 explicitly. minSdk 26
            // makes AGP skip v1 by default, which older/TV installers cannot
            // verify when they reject v2-only signature blocks.
            enableV1Signing = true
            enableV2Signing = true
            enableV3Signing = true
            enableV4Signing = false
            // Release tags use the repository secrets. Local and pull-request
            // builds fall back to the fixed CI key so the workflow always
            // produces an installable, upgrade-compatible APK.
            storeFile = System.getenv("ANDROID_KEYSTORE_PATH")?.let { file(it) }
                ?: rootProject.file("../.github/release-fallback.keystore")
            storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
                ?.takeIf { it.isNotBlank() } ?: "netrust-ci-fallback"
            keyAlias = System.getenv("ANDROID_KEY_ALIAS")
                ?.takeIf { it.isNotBlank() } ?: "netrust"
            keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
                ?.takeIf { it.isNotBlank() } ?: "netrust-ci-fallback"
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }
}

androidComponents {
    onVariants { variant ->
        if (variant.flavorName == "legacy") {
            // Android 7.0/7.1 package parsers and several TV-box installers
            // need an extracted native-lib layout; keep standard unchanged.
            variant.packaging.jniLibs.useLegacyPackaging.set(true)
            variant.proguardFiles.add(
                project.layout.projectDirectory.file("proguard-legacy-rules.pro"),
            )
        }
    }
}

// Compatibility aliases for CI workflows that predate the edition flavors.
// They keep the existing Build Android APK workflow working while the new
// nightly/release workflow calls the flavor-specific tasks directly.
afterEvaluate {
    val standardDebugTest = tasks.findByName("testStandardDebugUnitTest")
    val legacyDebugTest = tasks.findByName("testLegacyDebugUnitTest")
    if (standardDebugTest != null && legacyDebugTest != null) {
        val compatTest = tasks.findByName("testDebugUnitTest")
            ?: tasks.create("testDebugUnitTest")
        compatTest.dependsOn(standardDebugTest, legacyDebugTest)
        compatTest.doLast {
            val results = layout.buildDirectory.dir("test-results").get().asFile
            val compatDir = results.resolve("testDebugUnitTest")
            compatDir.mkdirs()
            for (name in listOf("testStandardDebugUnitTest", "testLegacyDebugUnitTest")) {
                val dir = results.resolve(name)
                if (dir.isDirectory) {
                    dir.listFiles()?.filter { it.extension == "xml" }?.forEach { file ->
                        file.copyTo(
                            File(compatDir, "$name-${file.name}"),
                            overwrite = true,
                        )
                    }
                }
            }
        }
    }
    val standardDebugAssemble = tasks.findByName("assembleStandardDebug")
    if (standardDebugAssemble != null) {
        val compatAssemble = tasks.findByName("assembleDebug")
            ?: tasks.create("assembleDebug")
        compatAssemble.dependsOn(standardDebugAssemble)
        compatAssemble.doLast {
            val out = layout.buildDirectory.dir("outputs/apk").get().asFile
            val src = File(out, "standard/debug/app-standard-debug.apk")
            if (src.isFile) {
                val dst = File(out, "debug/app-debug.apk")
                dst.parentFile.mkdirs()
                src.copyTo(dst, overwrite = true)
            }
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)

    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    // UniFFI's generated Kotlin bindings use JNA for the native call layer.
    implementation("net.java.dev.jna:jna:5.14.0@aar")

    // Privileged test-network creation for the transparent hotspot bridge.
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    // `ITestNetworkManager`, `TestNetworkManager`, and LinkAddress's
    // package-private constructor are hidden framework APIs.
    implementation("org.lsposed.hiddenapibypass:hiddenapibypass:4.3")

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.animation:animation")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.compose.material:material-icons-extended")
    // QR generation and the bounded still-image decoder use ZXing core; the
    // embedded scanner supplies the camera CaptureActivity and permission flow.
    implementation("com.google.zxing:core:3.5.3")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")

    testImplementation("junit:junit:4.13.2")

    debugImplementation("androidx.compose.ui:ui-tooling")
}
