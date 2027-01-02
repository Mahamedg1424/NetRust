package com.netrust.app

import org.junit.Assert.assertNotNull
import org.junit.Test

class ReachabilityCompatTest {
    @Test
    fun keepAliveHandlesNullAndNonNullOnPreApi28Path() {
        val ref = Any()
        for (sdk in listOf(24, 25, 26, 27)) {
            ReachabilityCompat.keepAlive(null, sdk)
            ReachabilityCompat.keepAlive(ref, sdk)
        }

        ReachabilityCompat.keepAlive(null)
        ReachabilityCompat.keepAlive(ref)
        assertNotNull(ref)
    }

    @Test
    fun keepAliveHandlesNullAndNonNullOnApi28Path() {
        val ref = Any()
        for (sdk in listOf(28, 35)) {
            ReachabilityCompat.keepAlive(null, sdk)
            ReachabilityCompat.keepAlive(ref, sdk)
        }
        assertNotNull(ref)
    }
}
