package com.netrust.app

private val SPLIT_PROXY_SCHEMES = listOf(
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

fun splitProxyLinks(text: String): List<String> {
    val links = ArrayList<String>()
    for (rawLine in text.lines()) {
        val line = rawLine.trim()
        if (line.isEmpty() || line.startsWith("#")) continue
        val starts = proxySchemeStarts(line)
        if (starts.isEmpty()) {
            links += line
            continue
        }
        for ((index, start) in starts.withIndex()) {
            val end = starts.getOrNull(index + 1) ?: line.length
            val link = line.substring(start, end).trim()
            if (link.isNotEmpty()) links += link
        }
    }
    return links
}

private fun proxySchemeStarts(line: String): List<Int> {
    val fragmentStart = line.indexOf('#')
    val starts = sortedSetOf<Int>()
    for (scheme in SPLIT_PROXY_SCHEMES) {
        var from = 0
        while (true) {
            val index = line.indexOf(scheme, from, ignoreCase = true)
            if (index < 0) break
            val boundary = index == 0 || line[index - 1].isWhitespace()
            val afterFragment = fragmentStart >= 0 && index > fragmentStart
            if (boundary || afterFragment) starts += index
            from = index + 1
        }
    }
    return starts.toList()
}
