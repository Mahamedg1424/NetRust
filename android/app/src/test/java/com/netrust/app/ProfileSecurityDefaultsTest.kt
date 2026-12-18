package com.netrust.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProfileSecurityDefaultsTest {
    @Test
    fun missingAndLegacyToggleValuesDefaultToTolerantTls() {
        assertTrue(ProfileSecurityDefaults.resolveAllowInsecure(null))
        assertTrue(ProfileSecurityDefaults.resolveAllowInsecure(true))
    }

    @Test
    fun explicitOptOutIsRespected() {
        assertFalse(ProfileSecurityDefaults.resolveAllowInsecure(false))
    }

    @Test
    fun insecureToggleOnlyAppliesToTls() {
        assertTrue(ProfileSecurityDefaults.supportsInsecure(true, "Tls"))
        assertFalse(ProfileSecurityDefaults.supportsInsecure(true, "None"))
        assertFalse(ProfileSecurityDefaults.supportsInsecure(true, "Reality"))
        assertFalse(ProfileSecurityDefaults.supportsInsecure(false, "Tls"))
    }
}
