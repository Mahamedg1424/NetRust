package com.netrust.app

/**
 * Canonical identity of one start request. Only tunnel-affecting inputs are
 * represented here; display names and other UI fields never enter the hash.
 */
data class TunnelStartIdentity(
    val configHash: String,
    val bypassPackages: Set<String>,
)

/** Pure duplicate-start decision shared with JVM unit tests. */
object TunnelSessionPolicy {
    fun shouldIgnoreDuplicate(
        live: Boolean,
        previous: TunnelStartIdentity?,
        next: TunnelStartIdentity,
    ): Boolean =
        live &&
            previous != null &&
            previous.configHash.isNotBlank() &&
            previous.configHash == next.configHash &&
            previous.bypassPackages == next.bypassPackages
}

/** Product defaults shared by the profile editor and JVM unit tests. */
object ProfileSecurityDefaults {
    /** Missing/legacy toggle value means tolerant TLS. */
    fun resolveAllowInsecure(raw: Boolean?): Boolean = raw ?: true

    /** Insecure is only meaningful for proxy protocols with a TLS layer. */
    fun supportsInsecure(tlsCapableProtocol: Boolean, security: String): Boolean =
        tlsCapableProtocol && security.equals("Tls", ignoreCase = true)
}
