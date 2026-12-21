package com.netrust.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdatePolicyTest {
    @Test
    fun nightliesDefaultToNightlyUpdatesAndStableBuildsDoNot() {
        assertTrue(UpdatePolicy.isNightlyBuild("0.45.0-nightly.7"))
        assertTrue(UpdatePolicy.isNightlyBuild("v0.45.0-nightly.7"))
        assertFalse(UpdatePolicy.isNightlyBuild("0.45.0"))
        assertTrue(UpdatePolicy.effectiveReceiveNightly("0.45.0-nightly.7", null))
        assertFalse(UpdatePolicy.effectiveReceiveNightly("0.45.0", null))
    }

    @Test
    fun explicitToggleChoiceOverridesSmartDefault() {
        assertFalse(UpdatePolicy.effectiveReceiveNightly("0.45.0-nightly.7", false))
        assertTrue(UpdatePolicy.effectiveReceiveNightly("0.44.9", true))
    }

    @Test
    fun backgroundChecksAreThrottledToSixHours() {
        val now = 10_000_000_000L
        assertTrue(UpdatePolicy.shouldAutoCheck(now, 0L))
        assertFalse(UpdatePolicy.shouldAutoCheck(now, now - 60_000L))
        assertTrue(UpdatePolicy.shouldAutoCheck(now, now - UpdatePolicy.AUTO_CHECK_INTERVAL_MS))
        assertTrue(UpdatePolicy.shouldAutoCheck(now, now - UpdatePolicy.AUTO_CHECK_INTERVAL_MS - 1L))
    }

    @Test
    fun skipSuppressesOnlyBackgroundPromptForThatExactVersion() {
        assertFalse(
            UpdatePolicy.shouldOfferUpdate(
                updateAvailable = true,
                latestVersion = "0.45.0-nightly.7",
                skippedVersion = "0.45.0-nightly.7",
                manual = false,
            ),
        )
        assertTrue(
            UpdatePolicy.shouldOfferUpdate(
                updateAvailable = true,
                latestVersion = "0.45.0-nightly.7",
                skippedVersion = "0.45.0-nightly.7",
                manual = true,
            ),
        )
        assertTrue(
            UpdatePolicy.shouldOfferUpdate(
                updateAvailable = true,
                latestVersion = "0.45.0-nightly.8",
                skippedVersion = "0.45.0-nightly.7",
                manual = false,
            ),
        )
        assertEquals(
            "Skipped v0.45.0-nightly.7",
            UpdatePolicy.statusForResult(
                updateAvailable = true,
                statusMessage = "Update available: v0.45.0-nightly.7",
                latestVersion = "0.45.0-nightly.7",
                suppressed = true,
            ),
        )
    }

    @Test
    fun downgradeRefusalIsPreservedForStableChannel() {
        assertFalse(
            UpdatePolicy.shouldOfferUpdate(
                updateAvailable = false,
                latestVersion = "0.44.9",
                skippedVersion = null,
                manual = true,
            ),
        )
        assertEquals(
            "Up to date (running newer pre-release)",
            UpdatePolicy.statusForResult(
                updateAvailable = false,
                statusMessage = "Up to date (running newer pre-release)",
                latestVersion = "0.44.9",
                suppressed = false,
            ),
        )
    }

    @Test
    fun abiSelectionPicksMatchingAndroidAsset() {
        assertEquals("android-arm64", UpdatePolicy.assetTargetForAbis(listOf("arm64-v8a", "armeabi-v7a")))
        assertEquals("android-armv7", UpdatePolicy.assetTargetForAbis(listOf("armeabi-v7a")))
        assertEquals("android-x86_64", UpdatePolicy.assetTargetForAbis(listOf("x86_64")))
    }

    @Test
    fun installGateRequiresFilePermissionAndMatchingSha256() {
        assertEquals(
            UpdateInstallGate.MISSING_APK,
            UpdatePolicy.installGate(apkExists = false, hasInstallPermission = true, digestMatches = true),
        )
        assertEquals(
            UpdateInstallGate.NEEDS_PERMISSION,
            UpdatePolicy.installGate(apkExists = true, hasInstallPermission = false, digestMatches = true),
        )
        assertEquals(
            UpdateInstallGate.NOT_VERIFIED,
            UpdatePolicy.installGate(apkExists = true, hasInstallPermission = true, digestMatches = false),
        )
        assertEquals(
            UpdateInstallGate.READY,
            UpdatePolicy.installGate(apkExists = true, hasInstallPermission = true, digestMatches = true),
        )
    }

    @Test
    fun sha256MatchesKnownDigestOnly() {
        val bytes = "netrust".toByteArray()
        val digest = UpdatePolicy.sha256Hex(bytes)
        assertEquals(64, digest.length)
        assertTrue(UpdatePolicy.sha256Matches(bytes, digest.uppercase()))
        assertFalse(UpdatePolicy.sha256Matches(bytes, "0".repeat(64)))
        assertFalse(UpdatePolicy.sha256Matches(bytes, "not-a-digest"))
    }
}
