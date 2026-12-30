package com.netrust.app

import android.net.wifi.WifiManager
import org.junit.Assert.assertEquals
import org.junit.Test

@Suppress("DEPRECATION")
class WifiLockModePolicyTest {
    @Test fun lowLatencyModeIsSelectedOnApi29AndNewer() {
        assertEquals(WifiManager.WIFI_MODE_FULL_LOW_LATENCY, wifiLockModeForSdk(29))
        assertEquals(WifiManager.WIFI_MODE_FULL_LOW_LATENCY, wifiLockModeForSdk(35))
    }

    @Test fun highPerfFallbackIsKeptBelowApi29() {
        assertEquals(WifiManager.WIFI_MODE_FULL_HIGH_PERF, wifiLockModeForSdk(26))
        assertEquals(WifiManager.WIFI_MODE_FULL_HIGH_PERF, wifiLockModeForSdk(28))
    }
}
