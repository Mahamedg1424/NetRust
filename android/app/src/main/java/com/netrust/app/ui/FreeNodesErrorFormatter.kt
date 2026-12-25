package com.netrust.app.ui

/** Friendly error copy shown in the Free Nodes error card plus collapsible detail. */
data class FreeNodesErrorPresentation(
    val title: String,
    val message: String,
    val technical: String,
    val isTimeout: Boolean,
)

private val EXCEPTION_PREFIX_REGEX = Regex(
    "(?:^|\\s)(?:[\\w.$]*Exception(?:\\$[\\w]+)?|uniffi\\.[\\w.$]+)\\s*:\\s*",
    RegexOption.IGNORE_CASE,
)
private val NESTED_WRAPPER_REGEX = Regex(
    "^(?:free nodes error\\s*:\\s*|no free nodes could be loaded\\s*:\\s*)",
    RegexOption.IGNORE_CASE,
)

/**
 * Remove UniFFI/Rust exception wrappers (`uniffi.netrust_ffi.FfiException$FreeNodes:`,
 * `free nodes error:`, cause-chain separators) from a raw Free Nodes failure.
 */
fun stripFreeNodesErrorPrefixes(raw: String): String {
    var text = raw.trim()
    val firstCause = text.substringBefore(" <- ").trim()
    text = firstCause
    repeat(4) {
        val before = text
        text = EXCEPTION_PREFIX_REGEX.replaceFirst(text, "").trim()
        text = text.removePrefix("FfiException\$FreeNodes:").trim()
        text = NESTED_WRAPPER_REGEX.replace(text, "").trim()
        if (text == before) return@repeat
    }
    return text.trim().trimEnd('.').ifBlank { "Unknown feed error" }
}

/** Map a raw Free Nodes failure to concise, actionable card copy. */
fun formatFreeNodesError(raw: String?): FreeNodesErrorPresentation {
    val cleaned = stripFreeNodesErrorPrefixes(raw.orEmpty())
    val lower = cleaned.lowercase()
    val rawLower = raw.orEmpty().lowercase()
    val title = "Couldn't load free nodes"

    val timeout = listOf(
        "os error 11",
        "try again",
        "timed out",
        "timeout",
        "wouldblock",
        "temporarily unavailable",
        "eagain",
    ).any { it in lower || it in rawLower }

    val message = when {
        timeout ->
            "Feed request timed out. Try another source, check Sources, or retry."
        "http 502" in lower || "http 503" in lower || "http 504" in lower ||
            "bad gateway" in lower || "service unavailable" in lower || "gateway timeout" in lower ->
            "Feed servers are temporarily unavailable. Try again shortly or check Sources."
        "connection refused" in lower || "connection reset" in lower ||
            "failed to connect" in lower || "unreachable" in lower || "dns" in lower ||
            "could not resolve" in lower || "could not connect" in lower ->
            "Could not reach the feed servers. Check your internet connection, then retry."
        "all enabled free-node sources failed" in lower ||
            "no subscription feeds are enabled" in lower ||
            "none of the selected subscription feeds are enabled" in lower ->
            "No feed source could be loaded. Enable a source in Sources or tap Retry."
        cleaned == "Unknown feed error" || "uniffi." in lower || "exception$" in lower ->
            "Feeds could not be loaded right now. Try another source, check Sources, or retry."
        else -> cleaned.take(180)
    }
    return FreeNodesErrorPresentation(
        title = title,
        message = message,
        technical = cleaned.take(600),
        isTimeout = timeout,
    )
}

/** Compact chip label so Shadowsocks never clips on narrow phones. */
fun protocolChipLabel(filter: String): String =
    if (filter.equals("Shadowsocks", ignoreCase = true)) "SS" else filter

/** Non-blocking banner summarizing enabled sources that were skipped. */
fun skippedSourcesBanner(failedSources: List<String>): String? {
    if (failedSources.isEmpty()) return null
    val preview = failedSources.take(3).joinToString(", ")
    val extra = failedSources.size - 3
    val suffix = if (extra > 0) " +$extra more" else ""
    return "Skipped unavailable sources: $preview$suffix"
}
