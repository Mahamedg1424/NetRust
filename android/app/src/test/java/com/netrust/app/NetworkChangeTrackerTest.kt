package com.netrust.app

import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    @Test
    fun hasIpv6IsFalseForIpv4OnlyNetworks() {
        val ipv4 = listOf(InetAddress.getByName("192.168.1.20"))
        assertFalse(Ipv6ReachabilityPolicy.hasGlobalIpv6(ipv4, routes = null))
        assertFalse(Ipv6ReachabilityPolicy.hasGlobalIpv6(ipv4, routes = emptyList()))
        assertFalse(
            Ipv6ReachabilityPolicy.hasGlobalIpv6(
                ipv4,
                routes = listOf(Ipv6RoutePrefix("::", 0)),
            ),
        )
    }

    @Test
    fun hasIpv6IsFalseForLinkLocalOnlyEvenWithDefaultRoute() {
        val linkLocal = listOf(InetAddress.getByName("fe80::1"))
        assertFalse(Ipv6ReachabilityPolicy.hasGlobalIpv6(linkLocal, routes = null))
        assertFalse(
            Ipv6ReachabilityPolicy.hasGlobalIpv6(
                linkLocal,
                routes = listOf(Ipv6RoutePrefix("::", 0)),
            ),
        )
    }

    @Test
    fun hasIpv6IsFalseForUlaOnlyFc00AndFd00Prefixes() {
        for (ula in listOf("fc00::1", "fd00::1", "fd12:3456:789a::1")) {
            val addresses = listOf(InetAddress.getByName(ula))
            assertFalse("$ula without routes", Ipv6ReachabilityPolicy.hasGlobalIpv6(addresses, null))
            assertFalse(
                "$ula with ::/0 route",
                Ipv6ReachabilityPolicy.hasGlobalIpv6(
                    addresses,
                    listOf(Ipv6RoutePrefix("::", 0)),
                ),
            )
        }
    }

    @Test
    fun hasIpv6IsTrueForGlobalAndDocumentationRangesWithDefaultOrMatchingRoute() {
        for ((global, prefix) in listOf("2001:db8::1" to "2001:db8::", "2001:4860:4860::8888" to "2001:4860::")) {
            val addresses = listOf(InetAddress.getByName(global))
            assertTrue("$global address-only", Ipv6ReachabilityPolicy.hasGlobalIpv6(addresses, null))
            assertTrue(
                "$global default route",
                Ipv6ReachabilityPolicy.hasGlobalIpv6(
                    addresses,
                    listOf(Ipv6RoutePrefix("::", 0)),
                ),
            )
            assertTrue(
                "$global matching prefix route",
                Ipv6ReachabilityPolicy.hasGlobalIpv6(
                    addresses,
                    listOf(Ipv6RoutePrefix(prefix, 32)),
                ),
            )
        }
    }

    @Test
    fun hasIpv6RequiresMatchingRouteWhenRoutesAreExposedAndRejectsSpecialAddresses() {
        val global = listOf(InetAddress.getByName("2001:db8::20"))
        // Routes exposed (non-null) but only non-IPv6 or non-covering prefixes.
        assertFalse(Ipv6ReachabilityPolicy.hasGlobalIpv6(global, routes = emptyList()))
        assertFalse(
            Ipv6ReachabilityPolicy.hasGlobalIpv6(
                global,
                routes = listOf(Ipv6RoutePrefix("fe80::", 64)),
            ),
        )
        assertFalse(
            Ipv6ReachabilityPolicy.hasGlobalIpv6(
                global,
                routes = listOf(Ipv6RoutePrefix("2001:db8:1::", 48)),
            ),
        )
        // Non-contiguous prefix length check (prefix length 33 does not cover).
        assertFalse(
            Ipv6ReachabilityPolicy.hasGlobalIpv6(
                listOf(InetAddress.getByName("2001:db8:8000::1")),
                routes = listOf(Ipv6RoutePrefix("2001:db8::", 33)),
            ),
        )

        for (special in listOf("::1", "::", "ff02::1")) {
            assertFalse(
                "$special must not count as global IPv6",
                Ipv6ReachabilityPolicy.hasGlobalIpv6(
                    listOf(InetAddress.getByName(special)),
                    routes = listOf(Ipv6RoutePrefix("::", 0)),
                ),
            )
        }

        // Mixed IPv4 + ULA + global link still reaches global via ::/0.
        assertTrue(
            Ipv6ReachabilityPolicy.hasGlobalIpv6(
                listOf(
                    InetAddress.getByName("192.168.1.20"),
                    InetAddress.getByName("fd00::1"),
                    InetAddress.getByName("2001:db8::20"),
                ),
                routes = listOf(Ipv6RoutePrefix("::", 0)),
            ),
        )
    }
}
