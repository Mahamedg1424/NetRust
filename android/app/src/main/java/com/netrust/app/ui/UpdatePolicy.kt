package com.netrust.app.ui

import java.security.MessageDigest

/** Install-gate states for a verified Android APK update. */
enum class UpdateInstallGate {
    MISSING_APK,
    NEEDS_PERMISSION,
    NOT_VERIFIED,
    READY,
}

/**
 * Pure, JVM-testable update policy shared by UpdateManager and its tests.
 *
 * Version ordering itself lives in netrust-core (strict SemVer 2.0.0); this
 * object only decides defaults, suppression, throttling, ABI selection, and
 * the install gate state machine.
 */
object UpdatePolicy {
    const val AUTO_CHECK_INTERVAL_MS: Long = 6L * 60L * 60L * 1000L
    const val LEGACY_MANUAL_UPDATE_NOTE =
        "Legacy build (Android 7.0+) - manual updates only"

    fun supportsInAppUpdates(legacyEdition: Boolean): Boolean = !legacyEdition

    fun updateNote(legacyEdition: Boolean): String? =
        if (legacyEdition) LEGACY_MANUAL_UPDATE_NOTE else null

    /**
     * Legacy builds never select an update channel or read standard
     * latest.json/nightly.json manifests: those advertise minSdk 26 APKs.
     */
    fun updateChannelFor(legacyEdition: Boolean, receiveNightly: Boolean): String? = when {
        !supportsInAppUpdates(legacyEdition) -> null
        receiveNightly -> "nightly"
        else -> "stable"
    }

    fun manifestNamesForEdition(legacyEdition: Boolean): List<String> =
        if (supportsInAppUpdates(legacyEdition)) {
            listOf("latest.json", "nightly.json")
        } else {
            emptyList()
        }

    /** Manifest keys Legacy must never download, even if a channel is forced. */
    fun standardApkAssetKeysForEdition(legacyEdition: Boolean): List<String> =
        if (supportsInAppUpdates(legacyEdition)) {
            listOf("android", "android_armv7")
        } else {
            emptyList()
        }

    fun isNightlyBuild(version: String): Boolean =
        version.trim().trimStart('v').substringAfter('-', "")
            .split('.')
            .any { it.equals("nightly", ignoreCase = true) }

    fun defaultReceiveNightly(version: String): Boolean = isNightlyBuild(version)

    fun effectiveReceiveNightly(version: String, explicitChoice: Boolean?): Boolean =
        explicitChoice ?: defaultReceiveNightly(version)

    /** Background checks run at most once per six hours. */
    fun shouldAutoCheck(
        nowMs: Long,
        lastCheckMs: Long,
        intervalMs: Long = AUTO_CHECK_INTERVAL_MS,
    ): Boolean = lastCheckMs <= 0L || nowMs < lastCheckMs || nowMs - lastCheckMs >= intervalMs

    /**
     * Skip-version suppresses background prompts for that exact version only.
     * A manual check always bypasses skip suppression and the throttle.
     */
    fun shouldOfferUpdate(
        updateAvailable: Boolean,
        latestVersion: String,
        skippedVersion: String?,
        manual: Boolean,
    ): Boolean {
        if (!updateAvailable) return false
        if (manual) return true
        return skippedVersion.isNullOrBlank() || skippedVersion != latestVersion
    }

    fun statusForResult(
        updateAvailable: Boolean,
        statusMessage: String,
        latestVersion: String,
        suppressed: Boolean,
    ): String = when {
        suppressed -> "Skipped v$latestVersion"
        statusMessage.isNotBlank() -> statusMessage
        updateAvailable -> "Update available: v$latestVersion"
        else -> "Up to date"
    }

    /** Pick the Android target whose manifest asset matches the device ABI. */
    fun assetTargetForAbis(abis: List<String>): String {
        val normalized = abis.map { it.lowercase() }
        return when {
            normalized.any { it == "arm64-v8a" || it == "arm64" } -> "android-arm64"
            normalized.any { it == "armeabi-v7a" || it == "armeabi" } -> "android-armv7"
            normalized.any { it == "x86_64" } -> "android-x86_64"
            else -> "android-arm64"
        }
    }

    /** Gate order: APK exists, install permission granted, SHA-256 verified. */
    fun installGate(
        apkExists: Boolean,
        hasInstallPermission: Boolean,
        digestMatches: Boolean,
    ): UpdateInstallGate = when {
        !apkExists -> UpdateInstallGate.MISSING_APK
        !hasInstallPermission -> UpdateInstallGate.NEEDS_PERMISSION
        !digestMatches -> UpdateInstallGate.NOT_VERIFIED
        else -> UpdateInstallGate.READY
    }

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    fun sha256Matches(fileBytes: ByteArray, expectedHex: String): Boolean =
        expectedHex.length == 64 &&
            sha256Hex(fileBytes).equals(expectedHex.trim(), ignoreCase = true)
}
