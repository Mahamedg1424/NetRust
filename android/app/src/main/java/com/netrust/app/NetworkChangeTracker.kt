package com.netrust.app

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
