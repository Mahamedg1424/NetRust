package com.netrust.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkChangeTrackerTest {
    private fun wifi() = PhysicalNetworkIdentity(
        handle = 10L,
        transports = 1,
        interfaceName = "wlan0",
        linkAddresses = listOf("192.168.1.20/24"),
        dnsServers = listOf("1.1.1.1", "1.0.0.1"),
    )

    private fun cellular() = PhysicalNetworkIdentity(
        handle = 20L,
        transports = 2,
        interfaceName = "rmnet0",
        linkAddresses = listOf("10.44.0.8/30"),
        dnsServers = listOf("8.8.8.8"),
    )

    @Test
    fun capabilityUpdatesAndDuplicateAvailableWithSameHandleNeverRebind() {
        val tracker = NetworkChangeTracker(settleDelayMs = 800L, lostConfirmMs = 1_500L)
        tracker.observeInitial(wifi())

        repeat(100) { index ->
            val changed = wifi().copy(
                transports = if (index % 2 == 0) 1 else 9,
                dnsServers = listOf("192.0.2.${index % 250}"),
            )
            assertTrue(
                tracker.onCapabilitiesChanged(changed, 1_000L + index) is NetworkDecision.Ignored,
            )
            assertTrue(
                tracker.onLinkPropertiesChanged(changed, 1_000L + index) is NetworkDecision.Ignored,
            )
            assertTrue(
                tracker.onAvailable(changed, 1_000L + index) is NetworkDecision.Ignored,
            )
        }

        assertSame(NetworkDecision.None, tracker.poll(100_000L))
        assertEquals(10L, tracker.currentHandle())
    }

    @Test
    fun aGenuinelyDifferentHandleRebindsExactlyOnceAfterDebounce() {
        val tracker = NetworkChangeTracker(settleDelayMs = 800L, lostConfirmMs = 1_500L)
        tracker.observeInitial(wifi())

        val pending = tracker.onAvailable(cellular(), nowMs = 5_000L)
        assertTrue(pending is NetworkDecision.Pending)
        assertEquals(5_800L, (pending as NetworkDecision.Pending).dueElapsedMs)
        assertSame(NetworkDecision.None, tracker.poll(5_500L))
        assertEquals(NetworkDecision.Rebind(20L), tracker.poll(5_800L))
        assertSame(NetworkDecision.None, tracker.poll(6_000L))
        assertEquals(20L, tracker.currentHandle())
    }

    @Test
    fun aTransientLossThatRecoversTheSameHandleDoesNotRebind() {
        val tracker = NetworkChangeTracker(settleDelayMs = 800L, lostConfirmMs = 1_500L)
        tracker.observeInitial(wifi())

        val lost = tracker.onLost(10L, nowMs = 5_000L)
        assertTrue(lost is NetworkDecision.Pending)
        assertTrue((lost as NetworkDecision.Pending).lost)
        assertEquals(6_500L, lost.dueElapsedMs)

        assertSame(NetworkDecision.None, tracker.poll(6_000L))
        val recovered = tracker.onAvailable(wifi(), nowMs = 6_100L)
        assertTrue(recovered is NetworkDecision.Ignored)
        assertSame(NetworkDecision.None, tracker.poll(6_500L))
        assertEquals(10L, tracker.currentHandle())
    }

    @Test
    fun aLossThatStaysLostPastConfirmationIsReportedOnce() {
        val tracker = NetworkChangeTracker(settleDelayMs = 800L, lostConfirmMs = 1_500L)
        tracker.observeInitial(wifi())

        assertTrue(tracker.onLost(10L, nowMs = 5_000L) is NetworkDecision.Pending)
        assertSame(NetworkDecision.None, tracker.poll(6_400L))
        assertEquals(NetworkDecision.Lost(10L), tracker.poll(6_500L))
        assertSame(NetworkDecision.None, tracker.poll(7_000L))
    }
}
