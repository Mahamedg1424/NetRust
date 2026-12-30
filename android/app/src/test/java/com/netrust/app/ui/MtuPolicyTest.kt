package com.netrust.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MtuPolicyTest {
    @Test
    fun presetsStayInsideTheSafeRangeAndKeepTheExistingDefault() {
        assertEquals(listOf(1280, 1350, 1380, 1420, 1500), SettingsStore.MTU_PRESETS)
        assertEquals(1380, SettingsStore.DEFAULT_MTU)
        assertTrue(SettingsStore.MTU_PRESETS.all { it in SettingsStore.MIN_MTU..SettingsStore.MAX_MTU })
    }

    @Test
    fun outOfRangeValuesAreClamped() {
        assertEquals(1280, normalizeMtu(0))
        assertEquals(1280, normalizeMtu(1279))
        assertEquals(1380, normalizeMtu(1380))
        assertEquals(1500, normalizeMtu(1501))
        assertEquals(1500, normalizeMtu(9999))
    }
}
