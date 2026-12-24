package com.netrust.app

import java.net.Inet6Address
import java.net.InetAddress

/**
 * Pure, testable identity tracker for Android's default physical network.
 *
 * Capability updates (RSSI, VALIDATED, captive-portal, transport bits) can
 * arrive on every screen wake or scan. They are recorded for diagnostics but
 * never schedule a tunnel rebuild. Only a different network handle, or a
 * current handle that stayed lost past the confirmation window, produces a
 * lifecycle decision.
 */
data class PhysicalNetworkIdentity(
    val handle: Long,
    val transports: Int = 0,
    val interfaceName: String = "",
    val linkAddresses: List<String> = emptyList(),
    val dnsServers: List<String> = emptyList(),
    val hasIpv6: Boolean = false,
)

sealed class NetworkDecision {
    data class Pending(
        val dueElapsedMs: Long,
        val handle: Long,
        val lost: Boolean,
    ) : NetworkDecision()

    data class Rebind(val handle: Long) : NetworkDecision()
    data class Lost(val handle: Long) : NetworkDecision()
    data class Ignored(val detail: String) : NetworkDecision()
    data object None : NetworkDecision()
}

class NetworkChangeTracker(
    private val settleDelayMs: Long = 800L,
    private val lostConfirmMs: Long = 1_500L,
) {
    private var active: PhysicalNetworkIdentity? = null
    private var pending: PhysicalNetworkIdentity? = null
    private var pendingDueMs: Long = 0L
    private var lostHandle: Long? = null
    private var lostDueMs: Long = 0L

    @Synchronized
    fun currentHandle(): Long? = active?.handle

    @Synchronized
    fun currentIdentity(): PhysicalNetworkIdentity? = active

    /** Seed the physical handle before the first network callback arrives. */
    @Synchronized
    fun observeInitial(identity: PhysicalNetworkIdentity) {
        if (active == null) active = identity
    }

    @Synchronized
    fun onAvailable(identity: PhysicalNetworkIdentity, nowMs: Long): NetworkDecision {
        if (active?.handle == identity.handle) {
            active = identity
            pending = null
            lostHandle = null
            return NetworkDecision.Ignored("same_handle")
        }
        lostHandle = null
        if (pending?.handle == identity.handle) {
            pending = identity
            return NetworkDecision.Pending(pendingDueMs, identity.handle, lost = false)
        }
        pending = identity
        pendingDueMs = nowMs + settleDelayMs
        return NetworkDecision.Pending(pendingDueMs, identity.handle, lost = false)
    }

    @Synchronized
    fun onCapabilitiesChanged(
        identity: PhysicalNetworkIdentity,
        @Suppress("UNUSED_PARAMETER") nowMs: Long,
    ): NetworkDecision {
        if (active?.handle == identity.handle) {
            active = identity
            return NetworkDecision.Ignored("capabilities_same_handle")
        }
        return NetworkDecision.Ignored("capabilities_unknown_handle")
    }

    @Synchronized
    fun onLinkPropertiesChanged(
        identity: PhysicalNetworkIdentity,
        @Suppress("UNUSED_PARAMETER") nowMs: Long,
    ): NetworkDecision {
        if (active?.handle == identity.handle) {
            active = identity
            return NetworkDecision.Ignored("link_properties_same_handle")
        }
        return NetworkDecision.Ignored("link_properties_unknown_handle")
    }

    @Synchronized
    fun onLost(handle: Long, nowMs: Long): NetworkDecision {
        if (lostHandle == handle && active?.handle == handle) {
            return NetworkDecision.Pending(lostDueMs, handle, lost = true)
        }
        val pendingNow = pending
        if (pendingNow != null) {
            if (pendingNow.handle == handle) {
                pending = null
                return NetworkDecision.Ignored("pending_network_lost")
            }
            return NetworkDecision.Ignored("loss_superseded_by_pending")
        }
        if (active?.handle != handle) return NetworkDecision.Ignored("unrelated_lost")
        // Keep the previous identity until the loss survives the confirmation
        // window. A matching onAvailable can then cancel the loss without a
        // spurious reconnect simply because Wi-Fi briefly missed a beacon.
        lostHandle = handle
        lostDueMs = nowMs + lostConfirmMs
        return NetworkDecision.Pending(lostDueMs, handle, lost = true)
    }

    @Synchronized
    fun poll(nowMs: Long): NetworkDecision {
        val candidate = pending
        if (candidate != null && nowMs >= pendingDueMs) {
            pending = null
            if (candidate.handle == active?.handle) {
                return NetworkDecision.Ignored("same_handle")
            }
            lostHandle = null
            active = candidate
            return NetworkDecision.Rebind(candidate.handle)
        }
        val lost = lostHandle
        if (lost != null && nowMs >= lostDueMs) {
            lostHandle = null
            if (active?.handle == lost) active = null
            return NetworkDecision.Lost(lost)
        }
        return NetworkDecision.None
    }
}

/** IPv6 route destination prefix used by pure reachability checks. */
data class Ipv6RoutePrefix(
    val address: String,
    val prefixLength: Int,
)

/**
 * Pure reachability policy behind `hasIpv6`.
 *
 * A globally reachable IPv6 candidate must be an IPv6 unicast address that is
 * not loopback, link-local, multicast, unspecified, deprecated site-local, or
 * unique-local (`fc00::/7` covers `0xfc` and `0xfd`). RFC 3849 documentation
 * addresses (`2001:db8::/32`) are NOT special-cased. When `LinkProperties`
 * exposes routes (`routes != null`), at least one IPv6 route (`::/0` or another
 * prefix) must cover the candidate; `routes == null` means routes were not
 * exposed yet and only the address check applies.
 */
object Ipv6ReachabilityPolicy {
    fun isGlobalUnicastIpv6(address: InetAddress): Boolean {
        if (address !is Inet6Address) return false
        if (
            address.isAnyLocalAddress ||
            address.isLoopbackAddress ||
            address.isLinkLocalAddress ||
            address.isMulticastAddress ||
            address.isSiteLocalAddress
        ) {
            return false
        }
        val bytes = address.address
        if (bytes.size != 16) return false
        return (bytes[0].toInt() and 0xFE) != 0xFC
    }

    fun hasGlobalIpv6(
        addresses: Collection<InetAddress>,
        routes: List<Ipv6RoutePrefix>? = null,
    ): Boolean {
        val candidates = addresses.filter(::isGlobalUnicastIpv6)
        if (candidates.isEmpty()) return false
        val exposedRoutes = routes ?: return true
        return candidates.any { candidate ->
            exposedRoutes.any { route -> routeCoversAddress(route, candidate) }
        }
    }

    private fun routeCoversAddress(route: Ipv6RoutePrefix, address: InetAddress): Boolean {
        if (route.prefixLength !in 0..128) return false
        val destination = runCatching { InetAddress.getByName(route.address) }.getOrNull()
        if (
            destination !is Inet6Address ||
            destination.isLinkLocalAddress ||
            destination.isMulticastAddress ||
            address.address.size != 16
        ) {
            return false
        }
        if (route.prefixLength == 0) return true
        val destBytes = destination.address
        val addrBytes = address.address
        val fullBytes = route.prefixLength / 8
        for (index in 0 until fullBytes) {
            if (destBytes[index] != addrBytes[index]) return false
        }
        val remainingBits = route.prefixLength % 8
        if (remainingBits == 0) return true
        val mask = (0xFF shl (8 - remainingBits)) and 0xFF
        return (destBytes[fullBytes].toInt() and mask) ==
            (addrBytes[fullBytes].toInt() and mask)
    }
}
