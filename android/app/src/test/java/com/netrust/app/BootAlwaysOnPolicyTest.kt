package com.netrust.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BootAlwaysOnPolicyTest {
    @Test
    fun `framework always-on action is mapped to a real automatic start reason`() {
        assertTrue(VpnStartIntentPolicy.isAlwaysOnSystemIntent("android.net.VpnService"))
        assertFalse(VpnStartIntentPolicy.isAlwaysOnSystemIntent(null))
        assertFalse(
            VpnStartIntentPolicy.isAlwaysOnSystemIntent("com.netrust.app.action.START"),
        )
        assertEquals(
            VpnStartIntentPolicy.ALWAYS_ON_VPN_START,
            VpnStartIntentPolicy.startReasonFor("android.net.VpnService", null),
        )
        assertTrue(
            VpnStartIntentPolicy.isAutomaticStartReason(
                VpnStartIntentPolicy.ALWAYS_ON_VPN_START,
            ),
        )
    }

    @Test
    fun `always-on starts only with a remembered profile and no user stop`() {
        assertEquals(AlwaysOnVpnAction.START, AlwaysOnVpnPolicy.decide(true, false))
        assertEquals(AlwaysOnVpnAction.SKIP_NO_PROFILE, AlwaysOnVpnPolicy.decide(false, false))
        assertEquals(AlwaysOnVpnAction.SKIP_USER_STOPPED, AlwaysOnVpnPolicy.decide(true, true))
    }

    @Test
    fun `boot waits for network without retries then starts immediately`() {
        assertEquals(
            BootNetworkWaitAction.WAIT_FOR_NETWORK,
            BootAutoConnectActionPolicy.networkWaitAction(
                VpnStartIntentPolicy.AUTO_CONNECT_ON_BOOT,
                hasInternetNetwork = false,
            ),
        )
        assertEquals(
            BootNetworkWaitAction.START_IMMEDIATELY,
            BootAutoConnectActionPolicy.networkWaitAction(
                VpnStartIntentPolicy.AUTO_CONNECT_ON_BOOT,
                hasInternetNetwork = true,
            ),
        )
        assertEquals(
            BootNetworkWaitAction.WAIT_FOR_NETWORK,
            BootAutoConnectActionPolicy.networkWaitAction(
                VpnStartIntentPolicy.ALWAYS_ON_VPN_START,
                hasInternetNetwork = false,
            ),
        )
        assertEquals(
            BootNetworkWaitAction.NOT_AUTO_START,
            BootAutoConnectActionPolicy.networkWaitAction("UserStart", false),
        )
    }

    @Test
    fun `boot reconnect ramp is one two four seconds while normal keeps long cap`() {
        assertEquals(1_000L, BootReconnectBackoff.delayMs(1, bootInitiated = true))
        assertEquals(2_000L, BootReconnectBackoff.delayMs(2, bootInitiated = true))
        assertEquals(4_000L, BootReconnectBackoff.delayMs(3, bootInitiated = true))
        assertEquals(4_000L, BootReconnectBackoff.delayMs(8, bootInitiated = true))
        assertEquals(1_500L, BootReconnectBackoff.delayMs(1, bootInitiated = false))
        assertEquals(24_000L, BootReconnectBackoff.delayMs(5, bootInitiated = false))
        assertEquals(30_000L, BootReconnectBackoff.delayMs(9, bootInitiated = false))
    }
}
