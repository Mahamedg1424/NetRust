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

    val SUPPORTED_ABIS: Set<String> = linkedSetOf("armeabi-v7a", "arm64-v8a")

    fun isDeviceSupported(deviceSdk: Int): Boolean = deviceSdk >= MIN_SUPPORTED_SDK
}
