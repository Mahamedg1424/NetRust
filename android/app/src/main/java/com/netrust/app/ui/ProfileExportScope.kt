package com.netrust.app.ui

import com.netrust.app.sanitizeDisplayName

/** Strictly scoped archive selection shared by the Profiles UI and unit tests. */
sealed interface ProfileExportScope {
    data object All : ProfileExportScope
    data class Single(val id: Long) : ProfileExportScope
    data class Group(val name: String) : ProfileExportScope

    fun select(all: List<SavedProfile>): List<SavedProfile> = when (this) {
        All -> all
        is Single -> all.filter { it.id == id }.take(1)
        is Group -> all.filter { it.group.equals(name.trim(), ignoreCase = true) }
    }

    fun title(all: List<SavedProfile>): String {
        val selected = select(all)
        return when (this) {
            All -> "All profiles (${selected.size} ${if (selected.size == 1) "server" else "servers"})"
            is Single -> {
                val label = selected.firstOrNull()?.let { sanitizeDisplayName(it.name) }
                    ?.ifBlank { "Unnamed server" }
                    ?: "Unavailable"
                "1 server: $label"
            }
            is Group -> "Group: $name (${selected.size} ${if (selected.size == 1) "server" else "servers"})"
        }
    }

    fun suggestedFileName(all: List<SavedProfile>): String = when (this) {
        All -> "netrust-profiles.nr"
        is Single -> ProfileExportFiles.fileName(selectedLabel(all, "profile"))
        is Group -> ProfileExportFiles.fileName(name.ifBlank { "group" })
    }
}

object ProfileExportFiles {
    private val reserved = Regex("^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$", RegexOption.IGNORE_CASE)

    /**
     * Preserve Unicode letters (including Arabic), replace path separators,
     * Windows-reserved punctuation, symbols and whitespace runs with a single
     * hyphen, reject traversal/reserved stems, and append exactly one `.nr`.
     */
    fun fileName(label: String): String {
        val out = StringBuilder()
        var gap = false
        for (ch in label.trim()) {
            when {
                ch.isISOControl() -> Unit
                ch == '/' || ch == '\\' || ch in "<>:\"|?*" || ch.isWhitespace() ||
                    ch == '.' || ch == '-' || ch == '_' || !ch.isLetterOrDigit() -> {
                    gap = out.isNotEmpty()
                }
                else -> {
                    if (gap && out.isNotEmpty() && out.last() != '-') out.append('-')
                    out.append(ch)
                    gap = false
                }
            }
        }
        var stem = out.toString().trim('-', '.', ' ').take(80)
        while (stem.toByteArray(Charsets.UTF_8).size > 180) stem = stem.dropLast(1)
        if (stem.isEmpty()) stem = "netrust-export"
        if (reserved.matches(stem)) stem = "_$stem"
        return "$stem.nr"
    }

    /** Explicit selected IDs only; never falls back to every profile. */
    fun selected(all: List<SavedProfile>, selectedIds: Set<Long>): List<SavedProfile> =
        all.filter { it.id in selectedIds }

    private fun selectedLabel(all: List<SavedProfile>, fallback: String): String {
        val name = all.firstOrNull()?.let { sanitizeDisplayName(it.name) }?.trim()
        return name?.takeIf { it.isNotEmpty() } ?: fallback
    }
}

private fun ProfileExportScope.selectedLabel(all: List<SavedProfile>, fallback: String): String {
    val name = ProfileExportFiles.selected(all, select(all).map { it.id }.toSet())
        .firstOrNull()?.let { sanitizeDisplayName(it.name) }?.trim()
    return name?.takeIf { it.isNotEmpty() } ?: fallback
}
