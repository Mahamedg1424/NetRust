package com.netrust.app

/**
 * Pure compatibility contract mirrored by app/build.gradle.kts, AndroidManifest.xml
 * and verified on GitHub Actions with apksigner/aapt. Kept free of Android imports
 * so JVM unit tests never touch android.jar stubs.
 */
object AndroidCompatibilityPolicy {
    const val MIN_SUPPORTED_SDK = 26
    const val TARGET_SUPPORTED_SDK = 35
    const val MIN_SUPPORTED_ANDROID_NAME = "Android 8.0 Oreo"

    val SUPPORTED_ABIS: Set<String> = linkedSetOf("armeabi-v7a", "arm64-v8a", "x86_64")

    const val V1_SIGNING_ENABLED = true
    const val V2_SIGNING_ENABLED = true
    const val V3_SIGNING_ENABLED = true
    const val TOUCHSCREEN_REQUIRED = false
    const val CAMERA_HARDWARE_REQUIRED = false
    const val LEANBACK_REQUIRED = false

    fun isDeviceSupported(deviceSdk: Int): Boolean = deviceSdk >= MIN_SUPPORTED_SDK

    fun unsupportedDeviceMessage(deviceSdk: Int): String? =
        if (isDeviceSupported(deviceSdk)) {
            null
        } else {
            "NetRust requires $MIN_SUPPORTED_ANDROID_NAME (API $MIN_SUPPORTED_SDK) or newer; " +
                "this device runs API $deviceSdk."
        }

    fun usesFeatureFlagSummary(): String =
        "touchscreen_required=$TOUCHSCREEN_REQUIRED camera_required=$CAMERA_HARDWARE_REQUIRED " +
            "leanback_required=$LEANBACK_REQUIRED"
}
