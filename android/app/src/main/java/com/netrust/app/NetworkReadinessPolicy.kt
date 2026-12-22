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
}
