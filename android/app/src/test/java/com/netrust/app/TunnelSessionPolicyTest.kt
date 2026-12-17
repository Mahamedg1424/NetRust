package com.netrust.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelSessionPolicyTest {
    private val base = TunnelStartIdentity(
        configHash = "canonical-hash",
        bypassPackages = setOf("com.example.bypass"),
    )

    @Test
    fun sameCanonicalIdentityAndBypassSetIsAStrictNoOp() {
        assertTrue(
            TunnelSessionPolicy.shouldIgnoreDuplicate(
                live = true,
                previous = base,
                next = base.copy(),
            ),
        )
    }

    @Test
    fun aRealTunnelOrBypassChangeIsNotADuplicate() {
        assertFalse(
            TunnelSessionPolicy.shouldIgnoreDuplicate(
                live = true,
                previous = base,
                next = base.copy(configHash = "different-hash"),
            ),
        )
        assertFalse(
            TunnelSessionPolicy.shouldIgnoreDuplicate(
                live = true,
                previous = base,
                next = base.copy(bypassPackages = setOf("com.example.other")),
            ),
        )
    }

    @Test
    fun noLiveSessionOrMissingPreviousIdentityNeverSuppressesAStart() {
        assertFalse(
            TunnelSessionPolicy.shouldIgnoreDuplicate(
                live = false,
                previous = base,
                next = base,
            ),
        )
        assertFalse(
            TunnelSessionPolicy.shouldIgnoreDuplicate(
                live = true,
                previous = null,
                next = base,
            ),
        )
        assertFalse(
            TunnelSessionPolicy.shouldIgnoreDuplicate(
                live = true,
                previous = base.copy(configHash = ""),
                next = base,
            ),
        )
    }
}
