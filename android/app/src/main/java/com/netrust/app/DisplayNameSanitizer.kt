package com.netrust.app

const val MAX_DISPLAY_NAME_CHARS = 80

private val PROXY_URI_SCHEMES = listOf(
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "ssr://",
    "hysteria://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "wireguard://",
    "wg://",
    "socks://",
    "socks5://",
    "ssh://",
)

fun sanitizeDisplayName(raw: String, maxChars: Int = MAX_DISPLAY_NAME_CHARS): String {
    val normalized = buildString(raw.length) {
        var pendingSpace = false
        for (character in raw) {
            if (character.isWhitespace()) {
                if (isNotEmpty()) pendingSpace = true
            } else if (!character.isISOControl()) {
                if (pendingSpace) {
                    append(' ')
                    pendingSpace = false
                }
                append(character)
            }
        }
    }.trim()
    var cut = normalized.length
    for (scheme in PROXY_URI_SCHEMES) {
        val index = normalized.indexOf(scheme, ignoreCase = true)
        if (index >= 0 && index < cut) cut = index
    }
    val stripped = normalized.substring(0, cut).trimEnd()
    val limit = maxChars.coerceAtLeast(4)
    if (stripped.codePointCount(0, stripped.length) <= limit) return stripped
    val end = stripped.offsetByCodePoints(0, limit - 3)
    return stripped.substring(0, end) + "..."
}
