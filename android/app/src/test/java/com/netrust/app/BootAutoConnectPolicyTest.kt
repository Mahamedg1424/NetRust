package com.netrust.app

import org.junit.Assert.assertEquals
import org.junit.Test

class BootAutoConnectPolicyTest {
    @Test
    fun `off skips even with profile and TUN consent`() {
        assertEquals(
            BootAutoConnectAction.SKIP_DISABLED,
            BootAutoConnectPolicy.decide(
                enabled = false,
                hasProfile = true,
                mode = BootMode.TUN,
                tunConsentRequired = false,
            ),
        )
    }

    @Test
    fun `on without saved profile skips`() {
        assertEquals(
            BootAutoConnectAction.SKIP_NO_PROFILE,
            BootAutoConnectPolicy.decide(
                enabled = true,
                hasProfile = false,
                mode = BootMode.TUN,
                tunConsentRequired = true,
            ),
        )
    }

    @Test
    fun `TUN without consent asks for permission instead of starting`() {
        assertEquals(
            BootAutoConnectAction.NOTIFY_TUN_CONSENT,
            BootAutoConnectPolicy.decide(
                enabled = true,
                hasProfile = true,
                mode = BootMode.TUN,
                tunConsentRequired = true,
            ),
        )
    }

    @Test
    fun `consented TUN starts`() {
        assertEquals(
            BootAutoConnectAction.START,
            BootAutoConnectPolicy.decide(
                enabled = true,
                hasProfile = true,
                mode = BootMode.TUN,
                tunConsentRequired = false,
            ),
        )
    }

    @Test
    fun `saved PROXY mode starts without TUN consent`() {
        assertEquals(
            BootAutoConnectAction.START,
            BootAutoConnectPolicy.decide(
                enabled = true,
                hasProfile = true,
                mode = BootMode.PROXY,
                tunConsentRequired = true,
            ),
        )
    }

    @Test
    fun `stored mode is parsed case-insensitively and defaults to TUN`() {
        assertEquals(BootMode.PROXY, BootMode.fromStored("Proxy"))
        assertEquals(BootMode.PROXY, BootMode.fromStored("PROXY"))
        assertEquals(BootMode.TUN, BootMode.fromStored(null))
        assertEquals(BootMode.TUN, BootMode.fromStored("something-else"))
    }
}
