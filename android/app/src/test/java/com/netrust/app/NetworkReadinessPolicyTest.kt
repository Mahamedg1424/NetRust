package com.netrust.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkReadinessPolicyTest {
    @Test
    fun unvalidatedInternetPhysicalNetworkIsReadyForBootConnect() {
        assertTrue(
            NetworkReadinessPolicy.isUsablePhysicalNetwork(
                hasInternet = true,
                hasNotVpn = true,
                hasNotSuspended = true,
                isVpnTransport = false,
                isValidated = false,
            ),
        )
    }

    @Test
    fun vpnSuspendedOrOfflineNetworksAreNotReady() {
        assertFalse(
            NetworkReadinessPolicy.isUsablePhysicalNetwork(
                hasInternet = true,
                hasNotVpn = true,
                hasNotSuspended = true,
                isVpnTransport = true,
                isValidated = true,
            ),
        )
        assertFalse(
            NetworkReadinessPolicy.isUsablePhysicalNetwork(
                hasInternet = true,
                hasNotVpn = false,
                hasNotSuspended = true,
                isVpnTransport = false,
                isValidated = true,
            ),
        )
        assertFalse(
            NetworkReadinessPolicy.isUsablePhysicalNetwork(
                hasInternet = true,
                hasNotVpn = true,
                hasNotSuspended = false,
                isVpnTransport = false,
                isValidated = true,
            ),
        )
    }

    @Test
    fun notSuspendedCapabilityIsAssumedBeforeApi28() {
        assertTrue(
            NetworkReadinessPolicy.hasNotSuspendedCapability(
                sdkInt = 26,
                reportedNotSuspended = false,
            ),
        )
        assertTrue(
            NetworkReadinessPolicy.hasNotSuspendedCapability(
                sdkInt = 28,
                reportedNotSuspended = true,
            ),
        )
        assertFalse(
            NetworkReadinessPolicy.hasNotSuspendedCapability(
                sdkInt = 28,
                reportedNotSuspended = false,
            ),
        )
    }

    @Test
    fun dialReadinessRequiresValidationAndDnsServers() {
        assertTrue(
            NetworkReadinessPolicy.isReadyForDial(
                hasInternet = true,
                hasNotVpn = true,
                hasNotSuspended = true,
                isVpnTransport = false,
                isValidated = true,
                hasDnsServers = true,
            ),
        )
        assertFalse(
            NetworkReadinessPolicy.isReadyForDial(
                hasInternet = true,
                hasNotVpn = true,
                hasNotSuspended = true,
                isVpnTransport = false,
                isValidated = false,
                hasDnsServers = true,
            ),
        )
        assertFalse(
            NetworkReadinessPolicy.isReadyForDial(
                hasInternet = true,
                hasNotVpn = true,
                hasNotSuspended = true,
                isVpnTransport = false,
                isValidated = true,
                hasDnsServers = false,
            ),
        )
    }

    @Test
    fun sameHandleRetriesWhenPinMissingOrResolveFailed() {
        assertFalse(
            NetworkReadinessPolicy.shouldRetrySameHandle(
                hasPinnedServerAddress = true,
                dialStage = "connect",
                dnsErrors = 0,
            ),
        )
        assertTrue(
            NetworkReadinessPolicy.shouldRetrySameHandle(
                hasPinnedServerAddress = false,
                dialStage = "connect",
                dnsErrors = 0,
            ),
        )
        assertTrue(
            NetworkReadinessPolicy.shouldRetrySameHandle(
                hasPinnedServerAddress = true,
                dialStage = "resolve",
                dnsErrors = 0,
            ),
        )
        assertTrue(
            NetworkReadinessPolicy.shouldRetrySameHandle(
                hasPinnedServerAddress = true,
                dialStage = "connect",
                dnsErrors = 2,
            ),
        )
    }
}
