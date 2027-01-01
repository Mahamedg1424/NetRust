package com.netrust.app

import com.netrust.app.ui.UpdatePolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StandardEditionTest {
    @Test
    fun standardBuildKeepsPackageApi26AndInAppUpdates() {
        assertFalse(BuildConfig.LEGACY_EDITION)
        assertEquals("com.netrust.app", BuildConfig.APPLICATION_ID)
        assertFalse(BuildConfig.VERSION_NAME.endsWith("-legacy"))
        assertTrue(BuildConfig.VERSION_CODE in 4526..100_000)
        assertTrue(UpdatePolicy.supportsInAppUpdates(legacyEdition = false))
        assertEquals(
            "nightly",
            UpdatePolicy.updateChannelFor(legacyEdition = false, receiveNightly = true),
        )
        assertEquals(
            "stable",
            UpdatePolicy.updateChannelFor(legacyEdition = false, receiveNightly = false),
        )
    }
}
