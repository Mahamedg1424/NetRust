package com.netrust.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ProbeTelemetryTest {
    @Test
    fun multipleSuccessfulSamplesProduceMeanJitterAndZeroLoss() {
        val telemetry = ProbeTelemetry()
        val epoch = telemetry.beginProbe(1L)
        telemetry.record(1L, 40, epoch)
        telemetry.record(1L, 52, epoch)
        val snapshot = telemetry.record(1L, 46, epoch)

        // |52 - 40| = 12, |46 - 52| = 6, mean = 9 ms.
        assertEquals(9, snapshot.jitterMs)
        assertEquals(0, snapshot.lossPct)
        assertEquals("9 ms", formatProbeJitter(snapshot.jitterMs))
        assertEquals("0%", formatProbeLoss(snapshot.lossPct))
    }

    @Test
    fun mixedSuccessAndFailureCountsRealLoss() {
        val telemetry = ProbeTelemetry()
        val epoch = telemetry.beginProbe(1L)
        telemetry.record(1L, 30, epoch)
        telemetry.record(1L, null, epoch)
        telemetry.record(1L, 50, epoch)
        val snapshot = telemetry.record(1L, null, epoch)

        assertEquals(20, snapshot.jitterMs)
        assertEquals(50, snapshot.lossPct)
        assertEquals("20 ms", formatProbeJitter(snapshot.jitterMs))
        assertEquals("50%", formatProbeLoss(snapshot.lossPct))
    }

    @Test
    fun allFailedProbesReportHundredPercentLossAndNullJitter() {
        val telemetry = ProbeTelemetry()
        val epoch = telemetry.beginProbe(1L)
        telemetry.record(1L, null, epoch)
        telemetry.record(1L, null, epoch)
        val snapshot = telemetry.record(1L, null, epoch)

        assertNull(snapshot.jitterMs)
        assertEquals(100, snapshot.lossPct)
        assertEquals("—", formatProbeJitter(snapshot.jitterMs))
        assertEquals("100%", formatProbeLoss(snapshot.lossPct))
    }

    @Test
    fun singleSuccessfulSampleKeepsValidPingAndPlaceholderJitter() {
        val telemetry = ProbeTelemetry()
        val epoch = telemetry.beginProbe(1L)
        val snapshot = telemetry.record(1L, 42, epoch)

        assertNull(snapshot.jitterMs)
        assertEquals(0, snapshot.lossPct)
        assertEquals("—", formatProbeJitter(snapshot.jitterMs))
        assertEquals("0%", formatProbeLoss(snapshot.lossPct))
    }

    @Test
    fun profileSwitchResetsWindowAndIgnoresStaleProbeResults() {
        val telemetry = ProbeTelemetry()
        val firstEpoch = telemetry.beginProbe(1L)
        telemetry.record(1L, 10, firstEpoch)
        telemetry.record(1L, 30, firstEpoch)
        assertEquals(20, telemetry.snapshot().jitterMs)

        val secondEpoch = telemetry.beginProbe(2L)
        assertNull(telemetry.snapshot().jitterMs)
        assertNull(telemetry.snapshot().lossPct)
        assertEquals(2L, telemetry.snapshot().probeProfileId)

        // A late result from profile 1 must not enter profile 2's window.
        val stale = telemetry.record(1L, 99, firstEpoch)
        assertNull(stale.jitterMs)
        assertNull(stale.lossPct)
        assertEquals(2L, stale.probeProfileId)

        val fresh = telemetry.record(2L, 44, secondEpoch)
        assertNull(fresh.jitterMs)
        assertEquals(0, fresh.lossPct)
        assertEquals(2L, fresh.probeProfileId)
    }

    @Test
    fun trafficStateUpdatesPreserveWindowButDisconnectReconnectAndHotSwitchResetIt() {
        val telemetry = ProbeTelemetry()
        telemetry.onConnectionState("connecting")
        telemetry.onConnectionState("connected")
        val epoch = telemetry.beginProbe(1L)
        telemetry.record(1L, 10, epoch)
        telemetry.record(1L, 20, epoch)
        assertEquals(10, telemetry.snapshot().jitterMs)

        // Repeated same-state traffic/stats callbacks must not wipe the tiles.
        val repeated = telemetry.onConnectionState("connected")
        assertEquals(10, repeated.jitterMs)
        assertEquals(0, repeated.lossPct)

        val disconnected = telemetry.onConnectionState("disconnected")
        assertNull(disconnected.jitterMs)
        assertNull(disconnected.lossPct)

        // Reconnect starts clean, then an upstream rebuild resets again.
        telemetry.onConnectionState("connecting")
        val reconnectEpoch = telemetry.beginProbe(1L)
        telemetry.record(1L, 12, reconnectEpoch)
        telemetry.record(1L, 18, reconnectEpoch)
        assertEquals(6, telemetry.snapshot().jitterMs)
        val reconnecting = telemetry.onConnectionState("reconnecting")
        assertNull(reconnecting.jitterMs)
        assertNull(reconnecting.lossPct)

        val afterSwitchEpoch = telemetry.beginProbe(2L)
        telemetry.record(2L, 25, afterSwitchEpoch)
        telemetry.record(2L, 35, afterSwitchEpoch)
        val switched = telemetry.onHotSwitch(3L)
        assertNull(switched.jitterMs)
        assertNull(switched.lossPct)
        assertEquals(3L, switched.probeProfileId)

        val stale = telemetry.record(2L, 40, afterSwitchEpoch)
        assertNull(stale.lossPct)
        assertEquals(3L, stale.probeProfileId)
    }

    @Test
    fun lossRoundsHalfUpAndWindowKeepsOnlyEightSuccessfulSamples() {
        val telemetry = ProbeTelemetry()
        val epoch = telemetry.beginProbe(1L)
        telemetry.record(1L, 10, epoch)
        telemetry.record(1L, null, epoch)
        telemetry.record(1L, 20, epoch)
        assertEquals(33, telemetry.snapshot().lossPct) // 1/3 rounds to 33%.

        repeat(8) { index -> telemetry.record(1L, index * 10, epoch) }
        val snapshot = telemetry.snapshot()
        // The latest 8 samples are 0..70, so every consecutive delta is 10 ms.
        assertEquals(10, snapshot.jitterMs)
        assertEquals(9, snapshot.lossPct) // 1 failure / 11 attempts rounds to 9%.
        assertEquals("—", formatProbeJitter(null))
        assertEquals("—", formatProbeLoss(null))
        val reset = telemetry.onServiceReset()
        assertNull(reset.jitterMs)
        assertNull(reset.lossPct)
        assertNull(telemetry.snapshot().probeProfileId)
    }
}
