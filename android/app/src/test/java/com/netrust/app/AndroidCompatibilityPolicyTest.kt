package com.netrust.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidCompatibilityPolicyTest {
    @Test fun sdkFloorAndAbisStayExplicitForHonestCompatibilityGuidance() {
        assertEquals(26, AndroidCompatibilityPolicy.MIN_SUPPORTED_SDK)
        assertEquals(35, AndroidCompatibilityPolicy.TARGET_SUPPORTED_SDK)
        assertEquals(
            setOf("armeabi-v7a", "arm64-v8a", "x86_64"),
            AndroidCompatibilityPolicy.SUPPORTED_ABIS,
        )
        assertTrue(AndroidCompatibilityPolicy.isDeviceSupported(26))
        assertTrue(AndroidCompatibilityPolicy.isDeviceSupported(35))
        assertFalse(AndroidCompatibilityPolicy.isDeviceSupported(25))
        assertFalse(AndroidCompatibilityPolicy.isDeviceSupported(23))

        assertNull(AndroidCompatibilityPolicy.unsupportedDeviceMessage(26))
        val oldBox = AndroidCompatibilityPolicy.unsupportedDeviceMessage(25)
        assertTrue(oldBox!!.contains("Android 8.0 Oreo"))
        assertTrue(oldBox.contains("API 26"))
        assertFalse(oldBox.contains("http"))
    }

    @Test fun signingAndOptionalHardwareContractsMatchBuildAndManifestPolicy() {
        assertTrue(AndroidCompatibilityPolicy.V1_SIGNING_ENABLED)
        assertTrue(AndroidCompatibilityPolicy.V2_SIGNING_ENABLED)
        assertTrue(AndroidCompatibilityPolicy.V3_SIGNING_ENABLED)
        assertFalse(AndroidCompatibilityPolicy.TOUCHSCREEN_REQUIRED)
        assertFalse(AndroidCompatibilityPolicy.CAMERA_HARDWARE_REQUIRED)
        assertFalse(AndroidCompatibilityPolicy.LEANBACK_REQUIRED)
        assertEquals(
            "touchscreen_required=false camera_required=false leanback_required=false",
            AndroidCompatibilityPolicy.usesFeatureFlagSummary(),
        )
    }
}
