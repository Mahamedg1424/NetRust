package com.netrust.app

import com.netrust.app.ui.UpdatePolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LegacyEditionTest {
    @Test
    fun legacyBuildUsesApi24LegacyPackageAndOffsetVersionCode() {
        assertTrue(BuildConfig.LEGACY_EDITION)
        assertEquals("com.netrust.app.legacy", BuildConfig.APPLICATION_ID)
        assertTrue(BuildConfig.VERSION_NAME.endsWith("-legacy"))
        assertTrue(
            BuildConfig.VERSION_CODE >= LegacyCompatibilityPolicy.MIN_LEGACY_VERSION_CODE,
        )
        assertTrue(BuildConfig.VERSION_CODE > 100_000)
    }

    @Test
    fun legacyPolicyTargetsApi24WithOnlyArmAbis() {
        assertEquals(24, LegacyCompatibilityPolicy.MIN_SUPPORTED_SDK)
        assertEquals(35, LegacyCompatibilityPolicy.TARGET_SUPPORTED_SDK)
        assertEquals(
            linkedSetOf("armeabi-v7a", "arm64-v8a"),
            LegacyCompatibilityPolicy.SUPPORTED_ABIS,
        )
        assertTrue(LegacyCompatibilityPolicy.isDeviceSupported(24))
        assertTrue(LegacyCompatibilityPolicy.isDeviceSupported(26))
        assertFalse(LegacyCompatibilityPolicy.isDeviceSupported(23))
        assertFalse(LegacyCompatibilityPolicy.IN_APP_UPDATES_ENABLED)
        assertTrue(LegacyCompatibilityPolicy.EXTRACT_NATIVE_LIBS)
        assertEquals(104_908, LegacyCompatibilityPolicy.legacyVersionCodeFor(4908))
        assertEquals(104_525, LegacyCompatibilityPolicy.legacyVersionCodeFor(4525))
    }

    @Test
    fun legacyEditionDisablesInAppUpdaterAndExplainsManualUpdates() {
        assertFalse(UpdatePolicy.supportsInAppUpdates(legacyEdition = true))
        assertTrue(UpdatePolicy.supportsInAppUpdates(legacyEdition = false))
        assertEquals(
            UpdatePolicy.LEGACY_MANUAL_UPDATE_NOTE,
            UpdatePolicy.updateNote(legacyEdition = true),
        )
        assertNull(UpdatePolicy.updateNote(legacyEdition = false))
    }

    @Test
    fun legacyUpdaterNeverPullsStandardNightlyOrStableApks() {
        assertNull(UpdatePolicy.updateChannelFor(legacyEdition = true, receiveNightly = true))
        assertNull(UpdatePolicy.updateChannelFor(legacyEdition = true, receiveNightly = false))
        assertEquals(
            "nightly",
            UpdatePolicy.updateChannelFor(legacyEdition = false, receiveNightly = true),
        )
        assertEquals(
            "stable",
            UpdatePolicy.updateChannelFor(legacyEdition = false, receiveNightly = false),
        )
        assertTrue(UpdatePolicy.manifestNamesForEdition(legacyEdition = true).isEmpty())
        assertTrue(UpdatePolicy.standardApkAssetKeysForEdition(legacyEdition = true).isEmpty())
        assertEquals(
            listOf("latest.json", "nightly.json"),
            UpdatePolicy.manifestNamesForEdition(legacyEdition = false),
        )
        assertEquals(
            listOf("android", "android_armv7"),
            UpdatePolicy.standardApkAssetKeysForEdition(legacyEdition = false),
        )
    }

    @Test
    fun api24And25UseRenameFallbackWithoutCallingNioMove() {
        for (sdk in listOf(24, 25)) {
            var atomicCalls = 0
            var renameCalls = 0
            val moved = replaceDiagFile(
                sdkInt = sdk,
                atomicMove = {
                    atomicCalls += 1
                    true
                },
                renameFallback = {
                    renameCalls += 1
                    true
                },
            )
            assertTrue(moved)
            assertEquals(0, atomicCalls)
            assertEquals(1, renameCalls)
        }
    }

    @Test
    fun api26UsesAtomicMoveAndFallsBackWhenItFails() {
        var renameCalls = 0
        assertTrue(
            replaceDiagFile(
                sdkInt = 26,
                atomicMove = { true },
                renameFallback = {
                    renameCalls += 1
                    true
                },
            ),
        )
        assertEquals(0, renameCalls)

        assertTrue(
            replaceDiagFile(
                sdkInt = 26,
                atomicMove = { false },
                renameFallback = {
                    renameCalls += 1
                    true
                },
            ),
        )
        assertEquals(1, renameCalls)
    }

    @Test
    fun replaceDiagFileFallsBackOnAtomicExceptionAndReportsBothFailures() {
        var renameCalls = 0
        assertTrue(
            replaceDiagFile(
                sdkInt = 26,
                atomicMove = { error("nio unavailable") },
                renameFallback = {
                    renameCalls += 1
                    true
                },
            ),
        )
        assertEquals(1, renameCalls)

        assertFalse(
            replaceDiagFile(
                sdkInt = 24,
                atomicMove = { true },
                renameFallback = { false },
            ),
        )
        assertFalse(
            replaceDiagFile(
                sdkInt = 26,
                atomicMove = { false },
                renameFallback = { error("rename failed") },
            ),
        )
    }
}
