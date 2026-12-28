package com.netrust.app.ui

import com.netrust.app.sanitizeDisplayName
import com.netrust.app.splitProxyLinks
import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import androidx.annotation.RequiresApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import uniffi.netrust_ffi.ProfileFileImport
import uniffi.netrust_ffi.exportProfileFile
import uniffi.netrust_ffi.exportProfileFileWithNote
import uniffi.netrust_ffi.importProfileFile
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.File
import java.nio.charset.StandardCharsets

/** Result of saving an archive outside the SAF picker after a picker failure. */
data class FallbackArchiveSave(
    val message: String,
    val shareUri: Uri?,
)

/** Safe display projection of one imported profile; never contains credentials. */
data class ProfileFilePreviewItem(
    val name: String,
    val protocol: String,
    val endpoint: String,
)

/** Decrypted archive ready for the confirmation dialog. */
data class ProfileFilePreview(
    val encrypted: Boolean,
    val exportedAt: ULong,
    val appVersion: String,
    val profilesJson: String,
    val items: List<ProfileFilePreviewItem>,
    val totalCount: Int,
    val source: String,
) {
    val count: Int get() = totalCount
}

/**
 * Android file boundary for `.nr` archives and QR images.
 *
 * Every read is bounded before parsing, Argon2/AES work runs off the main
 * thread with a user-action timeout, and archive bytes are never logged.
 */
object ProfileFileTransfer {
    const val MAX_ARCHIVE_BYTES = 4 * 1024 * 1024
    const val MAX_QR_FILE_BYTES = 16 * 1024 * 1024
    const val TRANSFER_TIMEOUT_MS = 15_000L

    private const val MAX_PREVIEW_ITEMS = 12

    /** Read a content URI with a hard byte ceiling; no unbounded readBytes(). */
    fun readBounded(context: Context, uri: Uri, maxBytes: Int): ByteArray {
        val input = context.contentResolver.openInputStream(uri)
            ?: throw IOException("The selected file could not be opened.")
        input.use { stream ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(16 * 1024)
            var total = 0
            while (true) {
                val read = stream.read(buffer)
                if (read < 0) break
                total += read
                if (total > maxBytes) {
                    throw IOException("The selected file is larger than ${maxBytes / (1024 * 1024)} MiB.")
                }
                output.write(buffer, 0, read)
            }
            return output.toByteArray()
        }
    }

    private fun isPng(bytes: ByteArray): Boolean =
        bytes.size >= 8 &&
            bytes[0] == 0x89.toByte() && bytes[1] == 0x50.toByte() &&
            bytes[2] == 0x4E.toByte() && bytes[3] == 0x47.toByte() &&
            bytes[4] == 0x0D.toByte() && bytes[5] == 0x0A.toByte() &&
            bytes[6] == 0x1A.toByte() && bytes[7] == 0x0A.toByte()

    private fun isImage(bytes: ByteArray): Boolean =
        isPng(bytes) ||
            (bytes.size >= 3 && bytes[0] == 0xFF.toByte() && bytes[1] == 0xD8.toByte() && bytes[2] == 0xFF.toByte()) ||
            (bytes.size >= 12 && String(bytes, 0, 4, StandardCharsets.ISO_8859_1) == "RIFF" &&
                String(bytes, 8, 4, StandardCharsets.ISO_8859_1) == "WEBP")

    private fun isNrText(text: String): Boolean {
        val trimmed = text.trimStart()
        return trimmed.startsWith("{") && trimmed.contains("\"netrust-profile-file\"")
    }

    private fun protocolLabel(raw: String): String = when (raw.trim().lowercase()) {
        "vless" -> "VLESS"
        "vmess" -> "VMESS"
        "trojan" -> "TROJAN"
        "shadowsocks" -> "SHADOWSOCKS"
        "socks5" -> "SOCKS5"
        "http" -> "HTTP"
        "ssh" -> "SSH"
        else -> raw.trim().uppercase().ifEmpty { "PROXY" }
    }

    private fun previewFromImport(imported: ProfileFileImport, source: String): ProfileFilePreview {
        val array = JSONArray(imported.profilesJson)
        val items = ArrayList<ProfileFilePreviewItem>(minOf(array.length(), MAX_PREVIEW_ITEMS))
        for (index in 0 until minOf(array.length(), MAX_PREVIEW_ITEMS)) {
            val profile = array.optJSONObject(index) ?: continue
            val protocol = protocolLabel(profile.optString("protocol"))
            val address = profile.optString("address")
            val port = profile.optInt("port", 0)
            items += ProfileFilePreviewItem(
                name = sanitizeDisplayName(profile.optString("name")).ifEmpty { "Imported profile" },
                protocol = protocol,
                endpoint = if (port > 0) "$address:$port" else address,
            )
        }
        return ProfileFilePreview(
            encrypted = imported.encrypted,
            exportedAt = imported.exportedAt,
            appVersion = imported.appVersion,
            profilesJson = imported.profilesJson,
            items = items,
            totalCount = array.length(),
            source = source,
        )
    }

    private suspend fun importText(text: String, source: String, password: String?): ProfileFilePreview {
        if (!isNrText(text)) {
            // A scanned share link is normalized by the same native parser as
            // clipboard import, so its protocol fields are guaranteed current.
            val links = splitProxyLinks(text)
            if (links.isEmpty()) throw IOException("No readable profile URI was found in the QR code.")
            val normalizedProfiles = ArrayList<String>(links.size)
            for (link in links) {
                val normalized = runFfiIo(TRANSFER_TIMEOUT_MS) {
                    EngineHolder.engine().parseProfileUri(link)
                }?.getOrThrow() ?: throw IOException("Timed out while reading the QR code.")
                normalizedProfiles += normalized
            }
            val items = normalizedProfiles.map { normalized ->
                val profile = JSONObject(normalized)
                val address = profile.optString("address")
                val port = profile.optInt("port", 0)
                ProfileFilePreviewItem(
                    name = sanitizeDisplayName(profile.optString("name")).ifBlank { "Scanned profile" },
                    protocol = protocolLabel(profile.optString("protocol")),
                    endpoint = if (port > 0) "$address:$port" else address,
                )
            }
            return ProfileFilePreview(
                encrypted = false,
                exportedAt = 0uL,
                appVersion = "",
                profilesJson = normalizedProfiles.joinToString(prefix = "[", postfix = "]", separator = ","),
                items = items,
                totalCount = items.size,
                source = source,
            )
        }
        val imported = profileCall { importProfileFile(text.toByteArray(StandardCharsets.UTF_8), password) }
        return previewFromImport(imported, source)
    }

    /**
     * Decode/decrypt an opened `.nr` or QR image. Throws the FFI exception for
     * a wrong/missing password so the caller can distinguish a locked archive
     * and show the password prompt without guessing from arbitrary errors.
     */
    suspend fun decodeArchive(
        bytes: ByteArray,
        source: String,
        password: String? = null,
    ): ProfileFilePreview = withContext(Dispatchers.Default) {
        if (isImage(bytes)) {
            val text = QrCodec.decodeImage(bytes)
                ?: throw IOException("No readable QR code was found in this image.")
            return@withContext importText(text, source, password)
        }
        if (bytes.isEmpty()) throw IOException("The selected profile file is empty.")
        val imported = profileCall { importProfileFile(bytes, password) }
        previewFromImport(imported, source)
    }

    /** Parse a camera-scanned QR string into an import preview. */
    suspend fun decodeScannedText(text: String): ProfileFilePreview =
        importText(text.trim(), "Camera QR", null)

    private suspend fun profileCall(block: () -> ProfileFileImport): ProfileFileImport {
        val outcome = runFfiIo(TRANSFER_TIMEOUT_MS) { block() }
            ?: throw IOException("Timed out while opening the profile archive.")
        return outcome.getOrThrow()
    }

    /** Refuse non-object arrays before crossing UniFFI, with clean copy. */
    private fun requireObjectArrayPayload(profilesJson: String) {
        val array = runCatching { JSONArray(profilesJson) }.getOrNull()
            ?: throw IOException("Selected profiles could not be prepared as a profile list. Re-select and retry.")
        val allObjects = array.length() > 0 &&
            (0 until array.length()).all { array.optJSONObject(it) != null }
        if (!ProfileExportPayload.isObjectArrayShape(profilesJson) || !allObjects) {
            throw IOException("Selected profiles could not be prepared as a profile list. Re-select and retry.")
        }
    }

    /** Persist an encrypted or unlocked `.nr` archive to the user's SAF URI. */
    suspend fun exportArchive(
        context: Context,
        uri: Uri,
        profilesJson: String,
        password: String?,
        note: String? = null,
    ): Int {
        requireObjectArrayPayload(profilesJson)
        val outcome = runFfiIo(TRANSFER_TIMEOUT_MS) {
            exportProfileFileWithNote(
                profilesJson,
                password?.takeIf { it.isNotEmpty() },
                note?.trim()?.takeIf { it.isNotEmpty() },
            )
        } ?: throw IOException("Timed out while exporting profiles.")
        val bytes = outcome.getOrThrow()
        try {
            if (bytes.isEmpty()) throw IOException("The exported archive was empty.")
            withContext(Dispatchers.IO) {
                val output = context.contentResolver.openOutputStream(uri, "wt")
                    ?: throw IOException("The export destination could not be opened.")
                output.use { stream ->
                    stream.write(bytes)
                    stream.flush()
                }
            }
            return JSONArray(profilesJson).length()
        } finally {
            bytes.fill(0)
        }
    }

    /**
     * Fallback when `ACTION_CREATE_DOCUMENT` cannot be launched on this device
     * (for example a disabled DocumentsUI). API 29+ writes MediaStore Downloads
     * under `Download/NetRust/` with `IS_PENDING` cleanup; older devices (or a
     * failed MediaStore write) write app Downloads and return a FileProvider
     * share URI so Share is offered automatically. Never restarts the VPN.
     */
    suspend fun exportArchiveToFallback(
        context: Context,
        fileName: String,
        profilesJson: String,
        password: String?,
        note: String? = null,
    ): FallbackArchiveSave {
        requireObjectArrayPayload(profilesJson)
        var passwordRef: String? = password
        val outcome = try {
            runFfiIo(TRANSFER_TIMEOUT_MS) {
                exportProfileFileWithNote(
                    profilesJson,
                    passwordRef?.takeIf { it.isNotEmpty() },
                    note?.trim()?.takeIf { it.isNotEmpty() },
                )
            }
        } finally {
            passwordRef = null
        } ?: throw IOException("Timed out while exporting profiles.")
        val bytes = outcome.getOrThrow()
        try {
            if (bytes.isEmpty()) throw IOException("The exported archive was empty.")
            return withContext(Dispatchers.IO) {
                val safeName = ProfilePickerPolicy.safeArchiveFileName(fileName)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    val saved = runCatching { writeToMediaStoreDownloads(context, safeName, bytes) }
                    if (saved.isSuccess) {
                        return@withContext FallbackArchiveSave(
                            message = ProfilePickerPolicy.formatMediaStoreSavedMessage(safeName),
                            shareUri = null,
                        )
                    }
                }
                val appDir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
                    ?: File(context.filesDir, "exports")
                if (!appDir.isDirectory && !appDir.mkdirs()) {
                    throw IOException(ProfilePickerPolicy.friendlyExportFallbackFailedMessage())
                }
                val outFile = File(appDir, safeName)
                outFile.outputStream().use { stream ->
                    stream.write(bytes)
                    stream.flush()
                }
                if (!outFile.isFile || outFile.length() != bytes.size.toLong()) {
                    runCatching { outFile.delete() }
                    throw IOException(ProfilePickerPolicy.friendlyExportFallbackFailedMessage())
                }
                val shareUri = runCatching { writeShareableCacheCopy(context, safeName, bytes) }.getOrNull()
                FallbackArchiveSave(
                    message = ProfilePickerPolicy.formatAppDownloadsSavedMessage(safeName),
                    shareUri = shareUri,
                )
            }
        } finally {
            bytes.fill(0)
        }
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun writeToMediaStoreDownloads(context: Context, safeName: String, bytes: ByteArray) {
        val resolver = context.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, safeName)
            put(MediaStore.MediaColumns.MIME_TYPE, ProfilePickerPolicy.OCTET_STREAM_MIME)
            put(
                MediaStore.MediaColumns.RELATIVE_PATH,
                "${Environment.DIRECTORY_DOWNLOADS}/NetRust",
            )
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IOException("Could not create a Downloads entry.")
        var completed = false
        try {
            val output = resolver.openOutputStream(uri, "wt")
                ?: throw IOException("The Downloads entry could not be opened.")
            output.use { stream ->
                stream.write(bytes)
                stream.flush()
            }
            val check = resolver.openInputStream(uri)?.use { it.read() } ?: -1
            if (check < 0) throw IOException("The Downloads entry could not be verified.")
            resolver.update(
                uri,
                ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) },
                null,
                null,
            )
            completed = true
        } finally {
            if (!completed) runCatching { resolver.delete(uri, null, null) }
        }
    }

    private fun writeShareableCacheCopy(context: Context, safeName: String, bytes: ByteArray): Uri {
        val directory = File(context.cacheDir, "profile_exports").apply { mkdirs() }
        // Keep only the most recent transient archive.
        directory.listFiles()?.filter { it.name.endsWith(".nr") }?.forEach { it.delete() }
        val file = File(directory, safeName)
        file.outputStream().use { it.write(bytes) }
        return androidx.core.content.FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            file,
        )
    }

    /**
     * Build a cache-only `.nr` for an explicit user-initiated Android share.
     * The share URI is read-granted per intent and the cache retains one file.
     */
    suspend fun writeSharedArchive(
        context: Context,
        fileName: String,
        profilesJson: String,
        password: String?,
        note: String?,
    ): Uri {
        requireObjectArrayPayload(profilesJson)
        var passwordRef: String? = password
        val outcome = try {
            runFfiIo(TRANSFER_TIMEOUT_MS) {
                exportProfileFileWithNote(
                    profilesJson,
                    passwordRef?.takeIf { it.isNotEmpty() },
                    note?.trim()?.takeIf { it.isNotEmpty() },
                )
            }
        } finally {
            // Release the local password reference before disk I/O and
            // FileProvider handoff, even when the FFI call throws or times out.
            passwordRef = null
        } ?: throw IOException("Timed out while preparing the shared archive.")
        val bytes = outcome.getOrThrow()
        try {
            if (bytes.isEmpty()) throw IOException("The exported archive was empty.")
            return withContext(Dispatchers.IO) {
                val safeName = ProfilePickerPolicy.safeArchiveFileName(fileName)
                writeShareableCacheCopy(context, safeName, bytes)
            }
        } finally {
            bytes.fill(0)
        }
    }

    /** Import a previewed archive into app-private storage with fresh IDs. */
    fun savePreview(context: Context, preview: ProfileFilePreview): Int {
        val array = JSONArray(preview.profilesJson)
        val profiles = ArrayList<String>(array.length())
        for (index in 0 until array.length()) {
            array.optJSONObject(index)?.let { profiles += it.toString() }
        }
        return ProfileStore.addAll(context, profiles).size
    }
}
