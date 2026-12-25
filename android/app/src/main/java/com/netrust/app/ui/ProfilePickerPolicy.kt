package com.netrust.app.ui

/**
 * Pure picker/fallback routing and user-facing error formatting for `.nr`
 * exports and document imports. Deliberately free of Android framework imports
 * so local JVM unit tests never touch android.jar stubs.
 */
object ProfilePickerPolicy {
    const val ARCHIVE_MIME = "application/x-netrust-profile"
    const val OCTET_STREAM_MIME = "application/octet-stream"
    const val MEDIA_STORE_MIN_SDK = 29

    enum class SaveRoute {
        SAF_DOCUMENT_PICKER,
        MEDIA_STORE_DOWNLOADS,
        APP_DOWNLOADS_AND_SHARE,
    }

    /**
     * Launch SAF first (never pre-skipped on Android 11+ package visibility
     * false negatives); only fall back after a real picker launch failure or a
     * confirmed missing handler. API 29+ writes MediaStore Downloads, older
     * devices write app Downloads and offer Share.
     */
    fun saveRoute(sdkInt: Int, pickerUsable: Boolean): SaveRoute = when {
        pickerUsable -> SaveRoute.SAF_DOCUMENT_PICKER
        sdkInt >= MEDIA_STORE_MIN_SDK -> SaveRoute.MEDIA_STORE_DOWNLOADS
        else -> SaveRoute.APP_DOWNLOADS_AND_SHARE
    }

    /** Pure classifier used by Android-side catch blocks and unit tests. */
    fun isPickerUnavailableExceptionClass(simpleName: String): Boolean =
        simpleName == "ActivityNotFoundException" || simpleName == "SecurityException"

    fun getContentFallbackMime(isImage: Boolean): String = if (isImage) "image/*" else "*/*"

    /** Always one `.nr` suffix, sanitized stem, never a path or traversal. */
    fun safeArchiveFileName(raw: String?): String {
        var stem = raw?.trim().orEmpty()
        while (stem.endsWith(".nr", ignoreCase = true)) {
            stem = stem.dropLast(3).trimEnd()
        }
        return ProfileExportFiles.fileName(stem)
    }

    fun formatMediaStoreSavedMessage(safeFileName: String): String =
        "Saved to Downloads/NetRust/$safeFileName"

    fun formatAppDownloadsSavedMessage(safeFileName: String): String =
        "Saved $safeFileName to app Downloads and opened Share."

    fun friendlyPickerUnavailableMessage(isImage: Boolean = false): String =
        if (isImage) {
            "No image or file picker app is available on this device. You can still scan a QR code with the camera."
        } else {
            "No file picker app is available on this device. You can still import with Paste link or Scan QR code."
        }

    fun friendlyExportFallbackFailedMessage(): String =
        "Couldn't open a file picker or write to Downloads. Use Share .nr to send the archive to another app."

    fun friendlyShareUnavailableMessage(): String =
        "No share app is available on this device to send the archive to."

    private val intentDump = Regex("""Intent\s*\{[^}]*\}""")
    private val ffiExceptionToken =
        Regex("""\b(?:[a-zA-Z_$][\w$]*\.)*FfiException(?:\$[A-Za-z_$][\w$]*)?""")
    private val qualifiedException = Regex("""\b(?:[a-zA-Z_$][\w$]*\.)+([A-Za-z_$][\w$]*Exception)\b""")
    private val qualifiedClassPrefix = Regex("""\b(?:[a-zA-Z_$][\w$]*\.){2,}[A-Za-z_$][\w$]*\s*:\s*""")
    private val nestedInvalidProfilePrefix = Regex("""(?i)^invalid profile\s*:\s*""")
    private val extraSpaces = Regex("""\s{2,}""")

    fun cleanExportError(raw: String): String = cleanUserMessage(
        raw = raw,
        fallback = "Could not save the archive to that location. Try Share .nr or retry.",
    )

    fun cleanImportError(raw: String, isImage: Boolean = false): String = cleanUserMessage(
        raw = raw,
        fallback = "Could not open the selected file. Choose another file or use Paste link.",
        isImage = isImage,
    )

    private fun cleanUserMessage(raw: String, fallback: String, isImage: Boolean = false): String {
        if (raw.isBlank()) return fallback
        val withoutIntent = raw.replace(intentDump, "")
        if (withoutIntent.contains("ActivityNotFoundException", ignoreCase = true) ||
            withoutIntent.contains("No Activity found to handle", ignoreCase = true)
        ) {
            return friendlyPickerUnavailableMessage(isImage)
        }
        var text = withoutIntent.replace(ffiExceptionToken, "")
        text = text.replace(qualifiedException) { match -> match.groupValues[1] }
        text = text.replace(qualifiedClassPrefix, "")
        val cleanedSegments = text.split(" <- ")
            .map { segment ->
                var item = segment.trim().trim(':', '-', ' ')
                while (item.isNotEmpty()) {
                    val stripped = item.replace(nestedInvalidProfilePrefix, "").trim()
                    if (stripped == item) break
                    item = stripped
                }
                item.trim(' ', ':', '-', '(', ')')
            }
            .filter { it.isNotEmpty() }
            .distinct()
        text = cleanedSegments.joinToString("; ").replace(extraSpaces, " ").trim()
        if (text.isEmpty() || text.contains("android.content.", ignoreCase = true)) return fallback
        if (text.contains("profile export JSON must be an array of profiles", ignoreCase = true)) {
            return "Selected profiles couldn't be prepared as a profile list. Please retry or update NetRust."
        }
        if (text.contains("uniffi", ignoreCase = true) || text.contains("FfiException", ignoreCase = true)) {
            return fallback
        }
        val readable = text.replaceFirstChar { ch -> if (ch.isLowerCase()) ch.titlecase() else ch.toString() }
        return readable.take(240)
    }
}

/**
 * Pure payload builder for the exact contract of Rust `export_profile_file*`:
 * one JSON array of profile objects (`[{"id":...}, ...]`).
 *
 * Never pass `List<String>` to `org.json.JSONArray(Collection)`: that quotes each
 * serialized profile JSON string into an array of string literals (`["{\"id\"...}"]`),
 * which Rust rejects at `Vec<Profile>` deserialization. Inserting each verified
 * `{...}` object string verbatim produces real JSON object elements.
 */
object ProfileExportPayload {
    fun arrayFromProfileJson(profileJsonObjects: List<String>): String {
        require(profileJsonObjects.isNotEmpty()) { "Select at least one profile to export." }
        val objects = profileJsonObjects.map { raw ->
            val trimmed = raw.trim()
            require(trimmed.length >= 2 && trimmed.startsWith('{') && trimmed.endsWith('}')) {
                "Profile export entry must be a JSON object"
            }
            trimmed
        }
        return objects.joinToString(separator = ",", prefix = "[", postfix = "]")
    }

    fun isObjectArrayShape(profilesJson: String): Boolean {
        val trimmed = profilesJson.trim()
        return trimmed.length > 2 && trimmed.startsWith('[') && trimmed.endsWith(']')
    }
}
