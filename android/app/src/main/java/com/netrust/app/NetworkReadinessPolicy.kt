package com.netrust.app

/**
 * Readiness for VPN boot/reconnect. NET_CAPABILITY_VALIDATED is deliberately
 * ignored: captive, zero-rated and restricted mobile networks often lack it
 * before a VPN is established, yet INTERNET + NOT_VPN is enough to start the
 * first dial (which then fails over/retries gracefully if needed).
 */
object NetworkReadinessPolicy {
    private const val NOT_SUSPENDED_API = 28

    /** NET_CAPABILITY_NOT_SUSPENDED was added in API 28; older APIs cannot report it. */
    fun hasNotSuspendedCapability(sdkInt: Int, reportedNotSuspended: Boolean): Boolean =
        sdkInt < NOT_SUSPENDED_API || reportedNotSuspended

    @Suppress("UNUSED_PARAMETER")
    fun isUsablePhysicalNetwork(
        hasInternet: Boolean,
        hasNotVpn: Boolean,
        hasNotSuspended: Boolean,
        isVpnTransport: Boolean,
        isValidated: Boolean,
    ): Boolean = !isVpnTransport && hasInternet && hasNotVpn && hasNotSuspended

    /**
     * Stricter readiness used only for the bounded boot/cold-start wait: a
     * validated network with at least one DNS server. A network that never
     * reaches this state is still dialed after the short bounded wait so
     * captive or zero-rated links are not blocked forever.
     */
    @Suppress("UNUSED_PARAMETER")
    fun isReadyForDial(
        hasInternet: Boolean,
        hasNotVpn: Boolean,
        hasNotSuspended: Boolean,
        isVpnTransport: Boolean,
        isValidated: Boolean,
        hasDnsServers: Boolean,
    ): Boolean =
        isUsablePhysicalNetwork(
            hasInternet = hasInternet,
            hasNotVpn = hasNotVpn,
            hasNotSuspended = hasNotSuspended,
            isVpnTransport = isVpnTransport,
            isValidated = isValidated,
        ) && isValidated && hasDnsServers

    /**
     * A same-handle network callback must not be ignored while the tunnel has
     * no pinned server address or its previous dial failed in the resolve
     * stage. A healthy live route still ignores capability-only churn.
     */
    fun shouldRetrySameHandle(
        hasPinnedServerAddress: Boolean,
        dialStage: String,
        dnsErrors: Long,
    ): Boolean = !hasPinnedServerAddress || dialStage == "resolve" || dnsErrors > 0
}
