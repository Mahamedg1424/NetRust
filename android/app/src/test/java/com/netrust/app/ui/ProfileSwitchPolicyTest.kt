package com.netrust.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProfileSwitchPolicyTest {
    @Test
    fun switchRowEligibilityRequiresConnectedAndExcludesActiveRow() {
        assertEquals(
            ProfileSwitchRowState.Hidden,
            profileSwitchRowState(connected = false, active = false, switching = false),
        )
        assertEquals(
            ProfileSwitchRowState.Hidden,
            profileSwitchRowState(connected = true, active = true, switching = false),
        )
        assertEquals(
            ProfileSwitchRowState.Enabled,
            profileSwitchRowState(connected = true, active = false, switching = false),
        )
    }

    @Test
    fun switchingInProgressDisablesSwitchRowsAndChangesLabel() {
        assertEquals(
            ProfileSwitchRowState.DisabledSwitching,
            profileSwitchRowState(connected = true, active = false, switching = true),
        )
        assertEquals("Switching...", profileSwitchLabel(switching = true))
        assertEquals("Switch", profileSwitchLabel(switching = false))
    }

    @Test
    fun freeNodeSaveThenSwitchPlanHandlesUnsavedActiveAndBusyRows() {
        val unsaved = planFreeNodeSwitch(
            savedProfileId = null,
            connected = true,
            active = false,
            activeNode = false,
            switching = false,
        )
        assertTrue(unsaved.requiresSave)
        assertTrue(unsaved.canSwitch)
        assertTrue(unsaved.action.showSwitch)
        assertTrue(unsaved.action.switchEnabled)
        assertEquals("Switch", unsaved.action.label)

        val saved = planFreeNodeSwitch(
            savedProfileId = 42L,
            connected = true,
            active = false,
            activeNode = false,
            switching = false,
        )
        assertFalse(saved.requiresSave)
        assertTrue(saved.canSwitch)

        val activeNode = planFreeNodeSwitch(
            savedProfileId = 42L,
            connected = true,
            active = false,
            activeNode = true,
            switching = false,
        )
        assertFalse(activeNode.canSwitch)
        assertFalse(activeNode.action.showSwitch)
        assertEquals("Connected", activeNode.action.label)

        val busy = planFreeNodeSwitch(
            savedProfileId = 42L,
            connected = true,
            active = false,
            activeNode = false,
            switching = true,
        )
        assertFalse(busy.canSwitch)
        assertFalse(busy.action.switchEnabled)
        assertEquals("Switching...", busy.action.label)

        val disconnected = planFreeNodeSwitch(
            savedProfileId = null,
            connected = false,
            active = false,
            activeNode = false,
            switching = false,
        )
        assertFalse(disconnected.action.showSwitch)
        assertEquals("Connect", disconnected.action.label)
        assertTrue(disconnected.action.connectEnabled)
    }

    @Test
    fun sharedSwitchProgressAndFeedbackSettleConsistently() {
        NetRustState.reset()
        NetRustState.setActiveProfile(1L)
        NetRustState.beginProfileSwitch(2L, "Edge Example")
        assertEquals(2L, NetRustState.switchingProfile.value?.id)
        assertNull(NetRustState.switchFeedback.value)

        NetRustState.completeProfileSwitch(2L, "Edge Example")
        assertNull(NetRustState.switchingProfile.value)
        assertEquals(2L, NetRustState.activeProfileId.value)
        val success = NetRustState.switchFeedback.value
        assertTrue(success != null && success.success)
        assertEquals("Switched to Edge Example", success?.message)
        NetRustState.consumeProfileSwitchFeedback(success!!.eventId)
        assertNull(NetRustState.switchFeedback.value)

        NetRustState.beginProfileSwitch(3L, "Other")
        NetRustState.failProfileSwitch(3L)
        assertNull(NetRustState.switchingProfile.value)
        assertEquals(2L, NetRustState.activeProfileId.value)
        val failure = NetRustState.switchFeedback.value
        assertTrue(failure != null && !failure.success)
        assertEquals(PROFILE_SWITCH_FAILURE_MESSAGE, failure?.message)
        NetRustState.consumeProfileSwitchFeedback(failure!!.eventId)
        assertNull(NetRustState.switchFeedback.value)

        NetRustState.reset()
        assertNull(NetRustState.activeProfileId.value)
        assertNull(NetRustState.switchingProfile.value)
    }
}
