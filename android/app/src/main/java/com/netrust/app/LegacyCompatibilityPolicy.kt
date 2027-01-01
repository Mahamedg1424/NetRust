package com.netrust.app

/**
 * Pure contract for the Android 7.0+ legacy edition. Mirrors the `legacy`
 * Gradle flavor and is verified on GitHub Actions with aapt/apksigner/ELF
 * checks. Kept free of Android imports for plain JVM unit tests.
 */
object LegacyCompatibilityPolicy {
    const val MIN_SUPPORTED_SDK = 24
    const val TARGET_SUPPORTED_SDK = 35
    const val MIN_SUPPORTED_ANDROID_NAME = "Android 7.0 Nougat"
    const val APPLICATION_ID_SUFFIX = ".legacy"
    const val VERSION_NAME_SUFFIX = "-legacy"
    const val EXTRACT_NATIVE_LIBS = true
    const val IN_APP_UPDATES_ENABLED = false
    const val VERSION_CODE_OFFSET = 100_000
    const val MIN_LEGACY_VERSION_CODE = 104_525

    val SUPPORTED_ABIS: Set<String> = linkedSetOf("armeabi-v7a", "arm64-v8a")

    fun isDeviceSupported(deviceSdk: Int): Boolean = deviceSdk >= MIN_SUPPORTED_SDK

    fun legacyVersionCodeFor(standardVersionCode: Int): Int =
        standardVersionCode + VERSION_CODE_OFFSET
}
