package com.netrust.app

/**
 * Readiness for VPN boot/reconnect. NET_CAPABILITY_VALIDATED is deliberately
 * ignored: captive, zero-rated and restricted mobile networks often lack it
 * before a VPN is established, yet INTERNET + NOT_VPN is enough to start the
 * first dial (which then fails over/retries gracefully if needed).
 */
object NetworkReadinessPolicy {
    @Suppress("UNUSED_PARAMETER")
    fun isUsablePhysicalNetwork(
        hasInternet: Boolean,
        hasNotVpn: Boolean,
        hasNotSuspended: Boolean,
        isVpnTransport: Boolean,
        isValidated: Boolean,
    ): Boolean = !isVpnTransport && hasInternet && hasNotVpn && hasNotSuspended
}
