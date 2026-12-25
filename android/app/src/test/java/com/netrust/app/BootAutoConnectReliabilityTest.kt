package com.netrust.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BootAutoConnectReliabilityTest {
    @Test fun bootPackageReplaceAndOemQuickBootActionsAreAcceptedWithoutDirectBoot() {
        assertTrue(VpnStartIntentPolicy.isBootAction("android.intent.action.BOOT_COMPLETED"))
        assertTrue(VpnStartIntentPolicy.isBootAction("android.intent.action.MY_PACKAGE_REPLACED"))
        assertTrue(VpnStartIntentPolicy.isBootAction("android.intent.action.QUICKBOOT_POWERON"))
        assertTrue(VpnStartIntentPolicy.isBootAction("com.htc.intent.action.QUICKBOOT_POWERON"))
        assertFalse(VpnStartIntentPolicy.isBootAction("android.intent.action.LOCKED_BOOT_COMPLETED"))
        assertFalse(VpnStartIntentPolicy.isBootAction("android.intent.action.USER_PRESENT"))
        assertFalse(VpnStartIntentPolicy.isBootAction(null))
    }

    @Test fun fgsRestrictionsAreClassifiedAndRetriedBrieflyWithinBroadcastBudget() {
        assertTrue(BootFgsErrorPolicy.isForegroundServiceStartNotAllowed("ForegroundServiceStartNotAllowedException"))
        assertFalse(BootFgsErrorPolicy.isForegroundServiceStartNotAllowed("ActivityNotFoundException"))
        assertTrue(BootFgsErrorPolicy.isRecoverableStartBlock(SecurityException("fgs denied")))
        assertTrue(BootFgsErrorPolicy.isRecoverableStartBlock(IllegalStateException("Background start not allowed")))
        assertFalse(BootFgsErrorPolicy.isRecoverableStartBlock(NullPointerException("not a restriction")))

        val first = BootRetryPolicy.fgsRetryDelayMs(0)
        val second = BootRetryPolicy.fgsRetryDelayMs(1)
        assertEquals(1_500L, first)
        assertEquals(2_500L, second)
        assertEquals(null, BootRetryPolicy.fgsRetryDelayMs(2))
        assertTrue((first ?: 0L) + (second ?: 0L) < 9_000L)
    }

    @Test fun bootEngineStartupRetryBudgetIsBoundedAndExcludesFatalOrStoppedSessions() {
        assertTrue(
            BootRetryPolicy.canRetryBootEngineFailure(
                bootInitiatedStart = true,
                fatalError = false,
                stopping = false,
                elapsedSinceFirstAttemptMs = 20_000L,
            ),
        )
        assertFalse(
            BootRetryPolicy.canRetryBootEngineFailure(
                bootInitiatedStart = false,
                fatalError = false,
                stopping = false,
                elapsedSinceFirstAttemptMs = 20_000L,
            ),
        )
        assertFalse(
            BootRetryPolicy.canRetryBootEngineFailure(
                bootInitiatedStart = true,
                fatalError = true,
                stopping = false,
                elapsedSinceFirstAttemptMs = 20_000L,
            ),
        )
        assertFalse(
            BootRetryPolicy.canRetryBootEngineFailure(
                bootInitiatedStart = true,
                fatalError = false,
                stopping = true,
                elapsedSinceFirstAttemptMs = 20_000L,
            ),
        )
        assertFalse(
            BootRetryPolicy.canRetryBootEngineFailure(
                bootInitiatedStart = true,
                fatalError = false,
                stopping = false,
                elapsedSinceFirstAttemptMs = 120_000L,
            ),
        )
        for (attempt in 1..12) {
            assertTrue(BootReconnectBackoff.delayMs(attempt, bootInitiated = true) <= 4_000L)
        }
        assertTrue(BootRetryPolicy.networkWaitRecheckDelayMs(0L) < 60_000L)
        assertTrue(BootRetryPolicy.networkWaitRecheckDelayMs(120_000L) < 60_000L)
    }

    @Test fun networkReadinessUsesInternetWithoutValidatedGateAndPreservesNotSuspended() {
        assertTrue(
            NetworkReadinessPolicy.isUsablePhysicalNetwork(
                hasInternet = true,
                hasNotVpn = true,
                hasNotSuspended = true,
                isVpnTransport = false,
                isValidated = false,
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
                VpnStartIntentPolicy.AUTO_CONNECT_ON_BOOT,
                hasInternetNetwork = false,
            ),
        )
    }

    @Test fun bootPhaseDiagnosticsAndVpnSettingsFallbackAreExact() {
        val detail = BootPhasePolicy.phaseDetail(
            phase = BootPhasePolicy.PHASE_NETWORK_WAIT,
            nowElapsedMs = 12_500L,
            receiverAtMs = 10_000L,
        )
        assertEquals("phase=NetworkWait elapsed_ms=12500 since_receiver_ms=2500", detail)
        assertTrue(BootPhasePolicy.PHASE_RECEIVED.startsWith("Boot"))
        assertEquals("ServiceStartRequested", BootPhasePolicy.PHASE_SERVICE_START_REQUESTED)
        assertEquals("Connected", BootPhasePolicy.PHASE_CONNECTED)

        val candidates = VpnSettingsFallbackPlan.candidateActions()
        assertEquals("android.settings.VPN_SETTINGS", candidates.first())
        assertEquals(candidates.size, candidates.toSet().size)
    }

    @Test fun duplicateTunnelStartsRemainIgnoredByCanonicalHashGuard() {
        val identity = TunnelStartIdentity("canonical-hash-1", setOf("com.example.app"))
        assertTrue(
            TunnelSessionPolicy.shouldIgnoreDuplicate(
                live = true,
                previous = identity,
                next = identity,
            ),
        )
        assertFalse(
            TunnelSessionPolicy.shouldIgnoreDuplicate(
                live = false,
                previous = identity,
                next = identity,
            ),
        )
        assertFalse(
            TunnelSessionPolicy.shouldIgnoreDuplicate(
                live = true,
                previous = identity,
                next = identity.copy(configHash = "canonical-hash-2"),
            ),
        )
    }
}
