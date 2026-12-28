package com.netrust.app

import org.junit.Assert.assertNotNull
import org.junit.Test

class ReachabilityCompatTest {
    @Test
    fun keepAliveHandlesNullAndNonNullOnPreApi28Path() {
        ReachabilityCompat.keepAlive(null, 24)
        ReachabilityCompat.keepAlive(null, 27)

        val ref = Any()
        ReachabilityCompat.keepAlive(ref, 24)
        ReachabilityCompat.keepAlive(ref, 27)

        // Also exercise the public Build.VERSION.SDK_INT entry point.
        ReachabilityCompat.keepAlive(null)
        ReachabilityCompat.keepAlive(ref)
        assertNotNull(ref)
    }

    @Test
    fun keepAliveHandlesNullAndNonNullOnApi28Path() {
        ReachabilityCompat.keepAlive(null, 28)

        val ref = Any()
        ReachabilityCompat.keepAlive(ref, 28)
        ReachabilityCompat.keepAlive(ref, 35)
        assertNotNull(ref)
    }
}
