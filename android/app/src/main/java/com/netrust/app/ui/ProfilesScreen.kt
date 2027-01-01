package com.netrust.app.ui

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import android.util.Base64
import com.netrust.app.ProfileSecurityDefaults
import com.netrust.app.sanitizeDisplayName
import com.netrust.app.splitProxyLinks
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import uniffi.netrust_ffi.exportProfileUri

private val PROFILE_SCHEMES = listOf(
    "vless://", "vmess://", "trojan://", "ss://", "socks5://",
)

/** Guarantees `CATEGORY_OPENABLE` even on OEM-customized contract behavior. */
private class OpenableCreateDocument : ActivityResultContracts.CreateDocument("application/octet-stream") {
    override fun createIntent(context: Context, input: String): Intent =
        super.createIntent(context, input).addCategory(Intent.CATEGORY_OPENABLE)
}

private class OpenableOpenDocument : ActivityResultContracts.OpenDocument() {
    override fun createIntent(context: Context, input: Array<String>): Intent =
        super.createIntent(context, input).addCategory(Intent.CATEGORY_OPENABLE)
}

private class OpenableGetContent : ActivityResultContracts.GetContent() {
    override fun createIntent(context: Context, input: String): Intent =
        super.createIntent(context, input).addCategory(Intent.CATEGORY_OPENABLE)
}

/** Profiles tab: batch import, select, ping, edit, and delete. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfilesScreen(
    pendingFile: Uri? = null,
    onFileConsumed: () -> Unit = {},
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    // Start empty and hydrate from a background read so the first frame never
    // parses profile JSON on the main thread.
    var profiles by remember { mutableStateOf<List<SavedProfile>>(emptyList()) }
    var selectedId by remember { mutableStateOf<Long?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    var messageIsError by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var showBatch by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<SavedProfile?>(null) }
    var creating by remember { mutableStateOf(false) }
    var groups by remember { mutableStateOf(listOf(DEFAULT_PROFILE_GROUP)) }
    var activeGroup by remember { mutableStateOf(DEFAULT_PROFILE_GROUP) }
    var showNewGroup by remember { mutableStateOf(false) }
    var showRenameGroup by remember { mutableStateOf(false) }
    var showDeleteGroup by remember { mutableStateOf(false) }
    var showExport by remember { mutableStateOf(false) }
    var exportPassword by remember { mutableStateOf("") }
    var exportConfirm by remember { mutableStateOf("") }
    var exportError by remember { mutableStateOf<String?>(null) }
    var pendingExportPassword by remember { mutableStateOf<String?>(null) }
    var pendingExportNote by remember { mutableStateOf<String?>(null) }
    var pendingExportFileName by remember { mutableStateOf("netrust-profiles.nr") }
    var pendingExportJson by remember { mutableStateOf<String?>(null) }
    var exportCandidates by remember { mutableStateOf<List<SavedProfile>>(emptyList()) }
    var exportSelectedIds by remember { mutableStateOf<Set<Long>>(emptySet()) }
    var exportScopeTitle by remember { mutableStateOf("") }
    var exportFileName by remember { mutableStateOf("netrust-profiles.nr") }
    var exportNote by remember { mutableStateOf("") }
    var showImport by remember { mutableStateOf(false) }
    var importPreview by remember { mutableStateOf<ProfileFilePreview?>(null) }
    var importLockedBytes by remember { mutableStateOf<ByteArray?>(null) }
    var importSource by remember { mutableStateOf("") }
    var importPassword by remember { mutableStateOf("") }
    var importError by remember { mutableStateOf<String?>(null) }
    var importBusy by remember { mutableStateOf(false) }
    var qrProfile by remember { mutableStateOf<SavedProfile?>(null) }
    var importSheetOpen by remember { mutableStateOf(false) }
    var headerMenuOpen by remember { mutableStateOf(false) }
    var searchOpen by remember { mutableStateOf(false) }
    var searchQuery by remember { mutableStateOf("") }
    val snapshot by NetRustState.snapshot.collectAsState()
    val activeProfileId by NetRustState.activeProfileId.collectAsState()
    val switchingProfile by NetRustState.switchingProfile.collectAsState()
    val switchFeedback by NetRustState.switchFeedback.collectAsState()

    suspend fun refresh() {
        val loaded = withContext(Dispatchers.IO) {
            val all = ProfileStore.all(context)
            Triple(all, ProfileStore.selected(context)?.id, GroupStore.all(context))
        }
        profiles = loaded.first
        selectedId = loaded.second
        groups = loaded.third
        if (activeGroup !in groups) activeGroup = DEFAULT_PROFILE_GROUP
    }

    LaunchedEffect(Unit) {
        refresh()
    }

    fun report(text: String, error: Boolean) {
        message = text
        messageIsError = error
    }

    LaunchedEffect(switchFeedback?.eventId) {
        val feedback = switchFeedback ?: return@LaunchedEffect
        report(feedback.message, !feedback.success)
        NetRustState.consumeProfileSwitchFeedback(feedback.eventId)
    }

    LaunchedEffect(switchingProfile?.id) {
        val target = switchingProfile ?: return@LaunchedEffect
        report("Switching to ${sanitizeDisplayName(target.name)}...", false)
    }

    fun switchProfile(profile: SavedProfile) {
        if (busy) return
        scope.launch {
            val routingJson = withContext(Dispatchers.IO) {
                RoutingStore.load(context).policy.toJson()
            }
            if (switchProfileLiveWithFeedback(
                    context,
                    profile.id,
                    profile.name,
                    profile.json,
                    routingJson,
                )
            ) {
                selectedId = profile.id
            }
        }
    }

    fun importText(raw: String) {
        if (raw.isBlank()) {
            report("Nothing to import.", true)
            return
        }
        if (busy) return
        busy = true
        scope.launch {
            try {
                val decoded = decodeSubscription(raw)
                val lines = decoded.lines()
                    .mapIndexedNotNull { index, rawLine ->
                        val line = rawLine.trim()
                        if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) {
                            null
                        } else if (line.startsWith("{")) {
                            listOf(index + 1 to line)
                        } else {
                            splitProxyLinks(line).map { link -> index + 1 to link }
                        }
                    }
                    .flatten()
                val (parsed, invalid) = runFfiIo(PROFILE_BATCH_PARSE_TIMEOUT_MS) {
                    val engine = EngineHolder.engine()
                    val result = mutableListOf<String>()
                    val rejected = mutableListOf<String>()
                    for ((lineNumber, line) in lines) {
                        if (line.startsWith("meow://", ignoreCase = true)) {
                            rejected += "line $lineNumber: meow:// is the transport library, not a profile URI"
                        } else if (PROFILE_SCHEMES.none { line.startsWith(it, ignoreCase = true) } &&
                            !line.startsWith("{")
                        ) {
                            rejected += "line $lineNumber: unsupported scheme"
                        } else {
                            try {
                                result += engine.parseProfileUri(line)
                            } catch (error: Throwable) {
                                rejected += error.message ?: "invalid profile"
                            }
                        }
                    }
                    result to rejected
                }.orTimeout("Timed out while parsing profiles.").getOrThrow()
                val added = withContext(Dispatchers.IO) {
                    ProfileStore.addAll(
                        context,
                        parsed.map { profileWithGroup(it, activeGroup) },
                    )
                }
                refresh()
                val invalidNote = if (invalid.isEmpty()) "" else " (${invalid.size} invalid)"
                report("Imported ${added.size} profile${if (added.size == 1) "" else "s"}$invalidNote.", false)
                if (invalid.isNotEmpty() && added.isEmpty()) {
                    report(invalid.first(), true)
                }
                showBatch = false
            } catch (error: Throwable) {
                report(describeThrowable(error), true)
            } finally {
                busy = false
            }
        }
    }

    fun importFromClipboard() {
        val text = try {
            clipboard.getText()?.text?.trim().orEmpty()
        } catch (error: Throwable) {
            report("Could not read the clipboard: ${describeThrowable(error)}", true)
            return
        }
        if (text.isEmpty()) {
            report("Clipboard is empty.", true)
            return
        }
        importText(text)
    }

    fun testLatency(profile: SavedProfile) {
        if (busy) return
        busy = true
        val displayName = sanitizeDisplayName(profile.name)
        report("Testing $displayName…", false)
        val probeEpoch = NetRustState.beginProbe(profile.id)
        scope.launch {
            try {
                val latency = runFfiIo(PROFILE_PING_TIMEOUT_MS) {
                    EngineHolder.engine().testProfilePing(profile.json)
                }.orTimeout("Timed out while testing $displayName.").getOrThrow()
                withContext(Dispatchers.IO) {
                    ProfileStore.setLatency(context, profile.id, latency.toInt())
                }
                NetRustState.recordProbeSample(profile.id, latency.toInt(), probeEpoch)
                refresh()
                report("$displayName: $latency ms.", false)
            } catch (error: Throwable) {
                NetRustState.recordProbeSample(profile.id, null, probeEpoch)
                report(describeThrowable(error), true)
            } finally {
                busy = false
            }
        }
    }

    fun saveEdit(profile: SavedProfile, name: String, json: String) {
        if (busy) return
        busy = true
        editing = null
        scope.launch {
            try {
                val normalized = runFfiIo(PROFILE_PARSE_TIMEOUT_MS) {
                    EngineHolder.engine().parseProfileUri(json)
                }.orTimeout("Timed out while updating the profile.").getOrThrow()
                val updatedName = sanitizeDisplayName(name).ifEmpty {
                    sanitizeDisplayName(profile.name)
                }
                withContext(Dispatchers.IO) {
                    ProfileStore.update(
                        context,
                        profile.id,
                        updatedName,
                        normalized,
                    )
                }
                refresh()
                report("Updated $updatedName.", false)
            } catch (error: Throwable) {
                report("Could not update profile: ${describeThrowable(error)}", true)
            } finally {
                busy = false
            }
        }
    }

    fun createProfile(groupName: String, json: String) {
        if (busy) return
        busy = true
        creating = false
        scope.launch {
            try {
                val normalized = runFfiIo(PROFILE_PARSE_TIMEOUT_MS) {
                    EngineHolder.engine().parseProfileUri(json)
                }.orTimeout("Timed out while creating the profile.").getOrThrow()
                val canonicalGroup = groups.firstOrNull {
                    it.equals(groupName, ignoreCase = true)
                } ?: normalizeGroupName(groupName)
                val saved = withContext(Dispatchers.IO) {
                    // Re-assert the chosen group so the profile cannot land in
                    // Default if a future parser drops the optional field.
                    ProfileStore.add(context, profileWithGroup(normalized, canonicalGroup))
                }
                activeGroup = saved.group
                refresh()
                report("Created ${sanitizeDisplayName(saved.name)} in ${saved.group}.", false)
            } catch (error: Throwable) {
                report("Could not create profile: ${describeThrowable(error)}", true)
            } finally {
                busy = false
            }
        }
    }

    /** Decode/decrypt one bounded archive or QR image entirely off the UI thread. */
    suspend fun loadPreview(bytes: ByteArray, source: String, password: String? = null) {
        importBusy = true
        busy = true
        try {
            val preview = ProfileFileTransfer.decodeArchive(bytes, source, password)
            importPreview = preview
            importLockedBytes = null
            importError = null
            importSource = source
            showImport = true
        } catch (error: Throwable) {
            val needsPassword = password == null && generateSequence<Throwable>(error) { it.cause }
                .any { it.message.orEmpty().contains("profile file is locked", ignoreCase = true) }
            if (needsPassword) {
                importLockedBytes = bytes
                importPreview = null
                importError = null
                importSource = source
                showImport = true
            } else {
                importPreview = null
                importError = ProfilePickerPolicy.cleanImportError(describeThrowable(error))
                showImport = true
            }
        } finally {
            importBusy = false
            busy = false
        }
    }

    fun openArchiveBytes(bytes: ByteArray, source: String) {
        if (importBusy) return
        scope.launch { loadPreview(bytes, source) }
    }

    suspend fun handleArchiveUri(uri: Uri?) {
        if (uri == null || importBusy) return
        try {
            val bytes = withContext(Dispatchers.IO) {
                ProfileFileTransfer.readBounded(
                    context,
                    uri,
                    ProfileFileTransfer.MAX_ARCHIVE_BYTES,
                )
            }
            val name = uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { null }
                ?: "Imported profile file"
            loadPreview(bytes, name)
        } catch (error: Throwable) {
            importPreview = null
            importLockedBytes = null
            importError = ProfilePickerPolicy.cleanImportError(describeThrowable(error))
            showImport = true
        }
    }

    suspend fun handleQrImageUri(uri: Uri?) {
        if (uri == null || importBusy) return
        try {
            val bytes = withContext(Dispatchers.IO) {
                ProfileFileTransfer.readBounded(
                    context,
                    uri,
                    ProfileFileTransfer.MAX_QR_FILE_BYTES,
                )
            }
            val name = uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { null }
                ?: "QR image"
            loadPreview(bytes, name)
        } catch (error: Throwable) {
            importPreview = null
            importLockedBytes = null
            importError = ProfilePickerPolicy.cleanImportError(
                describeThrowable(error),
                isImage = true,
            )
            showImport = true
        }
    }

    // A system document picker keeps saved exports inside scoped storage when
    // one exists; missing DocumentsUI falls back to MediaStore / app Downloads.
    val createArchive = rememberLauncherForActivityResult(
        remember { OpenableCreateDocument() },
    ) { uri ->
        val password = pendingExportPassword
        val note = pendingExportNote
        val profilesJson = pendingExportJson
        pendingExportPassword = null
        pendingExportNote = null
        pendingExportJson = null
        if (uri == null) return@rememberLauncherForActivityResult
        if (profilesJson == null) return@rememberLauncherForActivityResult
        if (busy) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            var passwordRef: String? = password
            try {
                val count = withContext(Dispatchers.IO) {
                    ProfileFileTransfer.exportArchive(
                        context,
                        uri,
                        profilesJson,
                        passwordRef,
                        note,
                    )
                }
                showExport = false
                exportPassword = ""
                exportConfirm = ""
                exportError = null
                report(
                    "Exported $count ${if (count == 1) "profile" else "profiles"} " +
                        if (passwordRef.isNullOrEmpty()) {
                            "(unlocked .nr)."
                        } else {
                            "(password-protected .nr)."
                        },
                    false,
                )
            } catch (error: Throwable) {
                exportError = ProfilePickerPolicy.cleanExportError(describeThrowable(error))
            } finally {
                passwordRef = null
                busy = false
            }
        }
    }
    val openArchive = rememberLauncherForActivityResult(
        remember { OpenableOpenDocument() },
    ) { uri ->
        scope.launch { handleArchiveUri(uri) }
    }
    val openArchiveGetContent = rememberLauncherForActivityResult(
        remember { OpenableGetContent() },
    ) { uri ->
        scope.launch { handleArchiveUri(uri) }
    }
    val openQrImageDocument = rememberLauncherForActivityResult(
        remember { OpenableOpenDocument() },
    ) { uri ->
        scope.launch { handleQrImageUri(uri) }
    }
    var lastCameraScanAt by remember { mutableStateOf(0L) }
    val scanQr = rememberLauncherForActivityResult(ScanContract()) { result ->
        val contents = result.contents
        val now = SystemClock.elapsedRealtime()
        // CameraX can deliver the same decoded frame more than once. Coalesce
        // rapid callbacks before launching a second import coroutine.
        if (!contents.isNullOrBlank() && !importBusy && now - lastCameraScanAt >= 700L) {
            lastCameraScanAt = now
            scope.launch {
                importBusy = true
                busy = true
                try {
                    importPreview = ProfileFileTransfer.decodeScannedText(contents)
                    importLockedBytes = null
                    importError = null
                    importSource = "Camera QR"
                    showImport = true
                } catch (error: Throwable) {
                    importPreview = null
                    importError = describeThrowable(error)
                    showImport = true
                } finally {
                    importBusy = false
                    busy = false
                }
            }
        }
    }
    val scanQrFromImage = rememberLauncherForActivityResult(
        remember { OpenableGetContent() },
    ) { uri ->
        scope.launch { handleQrImageUri(uri) }
    }

    LaunchedEffect(pendingFile) {
        val uri = pendingFile ?: return@LaunchedEffect
        try {
            if (!importBusy) {
                val bytes = withContext(Dispatchers.IO) {
                    ProfileFileTransfer.readBounded(
                        context,
                        uri,
                        ProfileFileTransfer.MAX_ARCHIVE_BYTES,
                    )
                }
                val name = uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { null }
                    ?: "Shared profile file"
                loadPreview(bytes, name)
            }
        } catch (error: Throwable) {
            importPreview = null
            importLockedBytes = null
            importError = describeThrowable(error)
            showImport = true
        } finally {
            onFileConsumed()
        }
    }

    fun openExport(selection: ProfileExportScope) {
        val selected = selection.select(profiles)
        if (selected.isEmpty()) {
            report("This selection has no profiles to export.", true)
            return
        }
        exportCandidates = selected
        exportSelectedIds = selected.map { it.id }.toSet()
        exportScopeTitle = selection.title(profiles)
        exportFileName = selection.suggestedFileName(profiles)
        exportNote = ""
        exportPassword = ""
        exportConfirm = ""
        exportError = null
        showExport = true
    }

    fun prepareExport(): Pair<String, List<SavedProfile>>? {
        val selected = ProfileExportFiles.selected(exportCandidates, exportSelectedIds)
        if (selected.isEmpty()) {
            exportError = "Select at least one profile to export."
            return null
        }
        if (exportPassword != exportConfirm) {
            exportError = "The passwords do not match."
            return null
        }
        if (exportPassword.toByteArray(Charsets.UTF_8).size > 1024) {
            exportError = "The password must be at most 1024 UTF-8 bytes."
            return null
        }
        if (exportNote.toByteArray(Charsets.UTF_8).size > 1024) {
            exportError = "The note must be at most 1024 UTF-8 bytes."
            return null
        }
        val payload = try {
            ProfileExportPayload.arrayFromProfileJson(selected.map { it.json })
        } catch (error: IllegalArgumentException) {
            exportError = ProfilePickerPolicy.cleanExportError(error.message.orEmpty())
            return null
        }
        exportError = null
        return payload to selected
    }

    fun launchExportFallback() {
        val password = pendingExportPassword
        val note = pendingExportNote
        val profilesJson = pendingExportJson
        val fileName = pendingExportFileName
        pendingExportPassword = null
        pendingExportNote = null
        pendingExportJson = null
        if (profilesJson == null || busy) {
            exportError = ProfilePickerPolicy.friendlyExportFallbackFailedMessage()
            return
        }
        busy = true
        scope.launch {
            var passwordRef: String? = password
            try {
                val result = withContext(Dispatchers.IO) {
                    ProfileFileTransfer.exportArchiveToFallback(
                        context.applicationContext,
                        fileName,
                        profilesJson,
                        passwordRef,
                        note,
                    )
                }
                showExport = false
                exportPassword = ""
                exportConfirm = ""
                exportError = null
                val shareUri = result.shareUri
                if (shareUri != null) {
                    val send = Intent(Intent.ACTION_SEND).apply {
                        type = ProfilePickerPolicy.ARCHIVE_MIME
                        putExtra(Intent.EXTRA_STREAM, shareUri)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                    val opened = runCatching {
                        context.startActivity(Intent.createChooser(send, "Share NetRust archive"))
                    }.isSuccess
                    report(
                        if (opened) {
                            result.message
                        } else {
                            "Saved ${ProfilePickerPolicy.safeArchiveFileName(fileName)} to app Downloads. Use Share .nr to send it."
                        },
                        false,
                    )
                } else {
                    report(result.message, false)
                }
            } catch (error: Throwable) {
                exportError = ProfilePickerPolicy.cleanExportError(describeThrowable(error))
            } finally {
                passwordRef = null
                busy = false
            }
        }
    }

    fun startExport() {
        val prepared = prepareExport() ?: return
        pendingExportPassword = exportPassword
        pendingExportNote = exportNote
        pendingExportJson = prepared.first
        pendingExportFileName = ProfilePickerPolicy.safeArchiveFileName(exportFileName)
        try {
            createArchive.launch(pendingExportFileName)
        } catch (error: Throwable) {
            if (error is ActivityNotFoundException || error is SecurityException) {
                launchExportFallback()
            } else {
                pendingExportPassword = null
                pendingExportNote = null
                pendingExportJson = null
                exportError = ProfilePickerPolicy.cleanExportError(describeThrowable(error))
            }
        }
    }

    fun launchOpenArchiveGetContentFallback() {
        try {
            openArchiveGetContent.launch(
                ProfilePickerPolicy.getContentFallbackMime(isImage = false),
            )
        } catch (error: Throwable) {
            importError = if (error is ActivityNotFoundException || error is SecurityException) {
                ProfilePickerPolicy.friendlyPickerUnavailableMessage(isImage = false)
            } else {
                ProfilePickerPolicy.cleanImportError(describeThrowable(error))
            }
            showImport = true
        }
    }

    fun launchOpenArchivePicker() {
        if (importBusy) return
        try {
            openArchive.launch(arrayOf("application/x-netrust-profile", "application/octet-stream"))
        } catch (error: Throwable) {
            if (error is ActivityNotFoundException || error is SecurityException) {
                launchOpenArchiveGetContentFallback()
            } else {
                importError = ProfilePickerPolicy.cleanImportError(describeThrowable(error))
                showImport = true
            }
        }
    }

    fun launchQrImageGetContentFallback() {
        try {
            scanQrFromImage.launch(ProfilePickerPolicy.getContentFallbackMime(isImage = true))
        } catch (error: Throwable) {
            importError = if (error is ActivityNotFoundException || error is SecurityException) {
                ProfilePickerPolicy.friendlyPickerUnavailableMessage(isImage = true)
            } else {
                ProfilePickerPolicy.cleanImportError(describeThrowable(error), isImage = true)
            }
            showImport = true
        }
    }

    fun launchQrImagePicker() {
        if (importBusy) return
        try {
            openQrImageDocument.launch(arrayOf("image/*"))
        } catch (error: Throwable) {
            if (error is ActivityNotFoundException || error is SecurityException) {
                launchQrImageGetContentFallback()
            } else {
                importError = ProfilePickerPolicy.cleanImportError(
                    describeThrowable(error),
                    isImage = true,
                )
                showImport = true
            }
        }
    }

    fun shareExport() {
        val prepared = prepareExport() ?: return
        var password: String? = exportPassword.takeIf { it.isNotEmpty() }
        val note = exportNote.takeIf { it.isNotBlank() }
        val fileName = exportFileName
        exportPassword = ""
        exportConfirm = ""
        busy = true
        scope.launch {
            try {
                val uri = withContext(Dispatchers.IO) {
                    ProfileFileTransfer.writeSharedArchive(
                        context.applicationContext,
                        fileName,
                        prepared.first,
                        password,
                        note,
                    )
                }
                val send = Intent(Intent.ACTION_SEND).apply {
                    type = "application/x-netrust-profile"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(Intent.createChooser(send, "Share NetRust archive"))
                showExport = false
            } catch (error: Throwable) {
                exportError = ProfilePickerPolicy.cleanExportError(describeThrowable(error))
            } finally {
                // Drop the coroutine closure's reference to the immutable
                // String password as soon as archive work and chooser launch
                // finish, instead of holding it for the frame's GC lifetime.
                password = null
                busy = false
            }
        }
    }

    fun confirmImport() {
        val preview = importPreview ?: return
        if (importBusy) return
        importBusy = true
        scope.launch {
            try {
                val count = withContext(Dispatchers.IO) {
                    ProfileFileTransfer.savePreview(context, preview)
                }
                refresh()
                showImport = false
                importPreview = null
                importLockedBytes = null
                importPassword = ""
                importError = null
                report("Imported $count ${if (count == 1) "profile" else "profiles"}.", false)
            } catch (error: Throwable) {
                importError = ProfilePickerPolicy.cleanImportError(describeThrowable(error))
            } finally {
                importBusy = false
            }
        }
    }

    fun unlockPreview() {
        val bytes = importLockedBytes ?: return
        val password = importPassword
        if (password.isEmpty()) {
            importError = "Enter the archive password."
            return
        }
        if (importBusy) return
        importPassword = ""
        scope.launch { loadPreview(bytes, importSource, password) }
    }

    fun launchCameraScanner() {
        try {
            scanQr.launch(
                ScanOptions()
                    .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                    .setPrompt("Scan a NetRust profile QR")
                    .setBeepEnabled(false)
                    .setTorchEnabled(false)
                    .setOrientationLocked(true)
                    .setBarcodeImageEnabled(false),
            )
        } catch (error: Throwable) {
            report("Could not open the camera scanner on this device. Try QR image or Paste link.", true)
        }
    }

    val visibleProfiles = profiles
        .filter { it.group.equals(activeGroup, ignoreCase = true) }
        .filter { profile ->
            val needle = searchQuery.trim().lowercase()
            needle.isEmpty() ||
                profile.name.lowercase().contains(needle) ||
                profile.json.lowercase().contains(needle)
        }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
    ) {
        Spacer(Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                "Profiles",
                fontSize = 24.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f),
                maxLines = 1,
            )
            IconButton(
                onClick = {
                    searchOpen = !searchOpen
                    if (!searchOpen) searchQuery = ""
                },
            ) {
                Icon(
                    if (searchOpen) Icons.Default.Close else Icons.Default.Search,
                    contentDescription = if (searchOpen) "Close search" else "Search profiles",
                    tint = NetRustMuted,
                )
            }
            Box {
                IconButton(onClick = { headerMenuOpen = true }) {
                    Icon(Icons.Default.MoreVert, contentDescription = "Profile tools", tint = NetRustMuted)
                }
                DropdownMenu(
                    expanded = headerMenuOpen,
                    onDismissRequest = { headerMenuOpen = false },
                ) {
                    profileHeaderActions().forEach { action ->
                        DropdownMenuItem(
                            text = { Text(action.label, fontSize = 13.sp) },
                            enabled = when (action) {
                                ProfileHeaderAction.ImportNr -> !busy && !importBusy
                                else -> !busy
                            },
                            onClick = {
                                headerMenuOpen = false
                                when (action) {
                                    ProfileHeaderAction.CreateProfile -> creating = true
                                    ProfileHeaderAction.NewGroup -> showNewGroup = true
                                    ProfileHeaderAction.ImportNr -> launchOpenArchivePicker()
                                    ProfileHeaderAction.ExportNr -> openExport(ProfileExportScope.All)
                                    ProfileHeaderAction.ExportGroupNr ->
                                        openExport(ProfileExportScope.Group(activeGroup))
                                }
                            },
                        )
                    }
                }
            }
        }

        if (searchOpen) {
            Spacer(Modifier.height(4.dp))
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("Search profiles...", fontSize = 12.sp) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            )
        }

        Spacer(Modifier.height(6.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            GroupDropdownChip(
                groups = groups,
                activeGroup = activeGroup,
                busy = busy,
                onSelect = { activeGroup = it },
                onNewGroup = { showNewGroup = true },
                onRename = { showRenameGroup = true },
                onDelete = { showDeleteGroup = true },
                onExportGroup = { group -> openExport(ProfileExportScope.Group(group)) },
                modifier = Modifier.weight(1f),
            )
            OutlinedButton(
                onClick = { creating = true },
                enabled = !busy,
                modifier = Modifier.heightIn(min = 48.dp),
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
            ) {
                Text("+ Create", fontSize = 12.sp, maxLines = 1, softWrap = false)
            }
            Button(
                onClick = { importSheetOpen = true },
                enabled = !busy,
                modifier = Modifier.heightIn(min = 48.dp),
                colors = ButtonDefaults.buttonColors(containerColor = NetRustBlue),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
            ) {
                Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(2.dp))
                Text("Import", fontSize = 12.sp, maxLines = 1, softWrap = false)
            }
        }

        message?.let {
            Surface(
                color = if (messageIsError) MaterialTheme.colorScheme.error.copy(alpha = 0.12f)
                else NetRustBlue.copy(alpha = 0.12f),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
            ) {
                Text(
                    text = it,
                    fontSize = 11.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    color = if (messageIsError) MaterialTheme.colorScheme.error else NetRustAccentLight,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                )
            }
        }

        Spacer(Modifier.height(6.dp))
        Row(
            modifier = Modifier.fillMaxWidth().heightIn(min = 32.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = serverCountLabel(visibleProfiles.size),
                fontSize = 11.sp,
                color = NetRustMuted,
                modifier = Modifier.weight(1f),
                maxLines = 1,
            )
            TextButton(
                onClick = { openExport(ProfileExportScope.Group(activeGroup)) },
                enabled = !busy && visibleProfiles.isNotEmpty(),
                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
            ) {
                Icon(Icons.Default.FileDownload, contentDescription = null, modifier = Modifier.size(14.dp))
                Spacer(Modifier.width(4.dp))
                Text("Export Group", fontSize = 11.sp, maxLines = 1)
            }
        }
        Spacer(Modifier.height(4.dp))

        if (visibleProfiles.isEmpty()) {
            EmptyProfiles(activeGroup)
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(visibleProfiles, key = { it.id }) { profile ->
                    ProfileCard(
                        profile = profile,
                        selected = profile.id == selectedId,
                        busy = busy,
                        connected = snapshot.connected,
                        active = profile.id == activeProfileId,
                        switching = switchingProfile != null,
                        onSelect = {
                            scope.launch {
                                withContext(Dispatchers.IO) {
                                    ProfileStore.select(context, profile.id)
                                }
                                refresh()
                            }
                        },
                        onPing = { testLatency(profile) },
                        onSwitch = { switchProfile(profile) },
                        onQr = { qrProfile = profile },
                        onExport = { openExport(ProfileExportScope.Single(profile.id)) },
                        onEdit = { editing = profile },
                        onDelete = {
                            scope.launch {
                                withContext(Dispatchers.IO) {
                                    ProfileStore.remove(context, profile.id)
                                }
                                refresh()
                                report("Removed ${sanitizeDisplayName(profile.name)}.", false)
                            }
                        },
                    )
                }
            }
        }
        Spacer(Modifier.height(8.dp))
    }

    if (importSheetOpen) {
        ModalBottomSheet(
            onDismissRequest = { importSheetOpen = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = NetRustSurface,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 32.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("Import profiles", fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(2.dp))
                importSheetMethods().forEach { method ->
                    val icon = when (method) {
                        ImportSheetMethod.PasteBatch -> Icons.Default.Link
                        ImportSheetMethod.ScanQr -> Icons.Default.QrCode2
                        ImportSheetMethod.QrImage -> Icons.Default.FileDownload
                        ImportSheetMethod.ImportNr -> Icons.Default.CreateNewFolder
                    }
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = NetRustSurfaceHigh,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 52.dp)
                            .clickable(enabled = !busy && !importBusy) {
                                importSheetOpen = false
                                when (method) {
                                    ImportSheetMethod.PasteBatch -> showBatch = true
                                    ImportSheetMethod.ScanQr -> launchCameraScanner()
                                    ImportSheetMethod.QrImage -> launchQrImagePicker()
                                    ImportSheetMethod.ImportNr -> launchOpenArchivePicker()
                                }
                            },
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(icon, contentDescription = null, tint = NetRustBlue, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(12.dp))
                            Text(
                                method.label,
                                fontSize = 14.sp,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
                Spacer(Modifier.height(2.dp))
                Text(PROFILE_IMPORT_CAPTION, fontSize = 11.sp, color = NetRustMuted, maxLines = 1)
            }
        }
    }

    if (showBatch) {
        BatchImportDialog(
            initialText = "",
            busy = busy,
            onDismiss = { showBatch = false },
            onImport = { importText(it) },
            onPasteClipboard = { importFromClipboard() },
        )
    }
    editing?.let { profile ->
        // The dialog owns the form state for exactly one profile id. Parent
        // refreshes (latency ticks, background list reloads) must not recreate
        // the form or rehydrate it from the saved JSON.
        key(profile.id) {
            ProfileEditDialog(
                profile = profile,
                groups = groups,
                onDismiss = { editing = null },
                onSave = { name, json -> saveEdit(profile, name, json) },
            )
        }
    }
    if (creating) {
        CreateProfileDialog(
            initialGroup = activeGroup,
            groups = groups,
            busy = busy,
            onDismiss = { creating = false },
            onCreate = { group, json -> createProfile(group, json) },
        )
    }
    if (showNewGroup) {
        GroupNameDialog(
            title = "New group",
            initial = "",
            confirmLabel = "Create",
            onDismiss = { showNewGroup = false },
            onConfirm = { name ->
                showNewGroup = false
                scope.launch {
                    val canonical = withContext(Dispatchers.IO) { GroupStore.add(context, name) }
                    refresh()
                    activeGroup = canonical
                    report("Group ${ltr(canonical)} is ready.", false)
                }
            },
        )
    }
    if (showRenameGroup) {
        GroupNameDialog(
            title = "Rename ${activeGroup}",
            initial = activeGroup,
            confirmLabel = "Rename",
            onDismiss = { showRenameGroup = false },
            onConfirm = { name ->
                showRenameGroup = false
                scope.launch {
                    val requested = normalizeGroupName(name)
                    val moved = withContext(Dispatchers.IO) {
                        GroupStore.rename(context, activeGroup, requested)
                    }
                    refresh()
                    activeGroup = groups.firstOrNull {
                        it.equals(requested, ignoreCase = true)
                    } ?: DEFAULT_PROFILE_GROUP
                    report("Renamed group; $moved profile(s) moved.", false)
                }
            },
        )
    }
    if (showDeleteGroup) {
        AlertDialog(
            onDismissRequest = { showDeleteGroup = false },
            title = { Text("Delete ${activeGroup}?") },
            text = {
                Text(
                    "Profiles in this group move to ${DEFAULT_PROFILE_GROUP}. " +
                        "No profile or credential is deleted.",
                    fontSize = 12.sp,
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    showDeleteGroup = false
                    val removed = activeGroup
                    scope.launch {
                        val moved = withContext(Dispatchers.IO) {
                            GroupStore.remove(context, removed)
                        }
                        activeGroup = DEFAULT_PROFILE_GROUP
                        refresh()
                        report("Deleted $removed; $moved profile(s) moved to Default.", false)
                    }
                }) { Text("Delete group") }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteGroup = false }) { Text("Cancel") }
            },
        )
    }
    if (showExport) {
        AlertDialog(
            onDismissRequest = {
                if (!busy) {
                    showExport = false
                    exportPassword = ""
                    exportConfirm = ""
                    exportError = null
                    exportNote = ""
                }
            },
            title = { Text("Export .nr", maxLines = 1) },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Surface(color = NetRustBlue.copy(alpha = 0.10f), shape = RoundedCornerShape(10.dp)) {
                        Column(Modifier.fillMaxWidth().padding(10.dp)) {
                            Text(exportScopeTitle, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            Text(exportFileName, fontSize = 10.sp, color = NetRustMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                    Text(
                        "Choose exactly which profiles to include. Archive work runs off the UI thread and never restarts the VPN.",
                        fontSize = 12.sp,
                    )
                    exportCandidates.forEach { candidate ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = candidate.id in exportSelectedIds,
                                onCheckedChange = { checked ->
                                    exportSelectedIds = if (checked) exportSelectedIds + candidate.id
                                    else exportSelectedIds - candidate.id
                                    exportError = null
                                },
                                enabled = !busy,
                            )
                            Text(
                                sanitizeDisplayName(candidate.name).ifBlank { "Unnamed server" },
                                fontSize = 12.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    OutlinedTextField(
                        value = exportNote,
                        onValueChange = { exportNote = it.take(512); exportError = null },
                        label = { Text("Note (optional)") },
                        enabled = !busy,
                        maxLines = 2,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = exportPassword,
                        onValueChange = {
                            exportPassword = it
                            exportError = null
                        },
                        label = { Text("Password (optional)") },
                        singleLine = true,
                        enabled = !busy,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = exportConfirm,
                        onValueChange = {
                            exportConfirm = it
                            exportError = null
                        },
                        label = { Text("Confirm password") },
                        singleLine = true,
                        enabled = !busy,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    exportError?.let {
                        Text(it, color = MaterialTheme.colorScheme.error, fontSize = 11.sp)
                    }
                    Text(
                        if (exportPassword.isEmpty()) {
                            "PLAINTEXT WARNING: no password set. Profiles and credentials are only compressed/encoded, not encrypted. Store the file privately."
                        } else {
                            "Password lock: Argon2id derives a fresh AES-256-GCM key. The password is never stored."
                        },
                        color = if (exportPassword.isEmpty()) MaterialTheme.colorScheme.error else NetRustMuted,
                        fontSize = 11.sp,
                    )
                }
            },
            confirmButton = {
                Row {
                    TextButton(onClick = { shareExport() }, enabled = !busy && exportSelectedIds.isNotEmpty()) {
                        Text("Share .nr")
                    }
                    TextButton(onClick = { startExport() }, enabled = !busy && exportSelectedIds.isNotEmpty()) {
                        Text(if (busy) "Exporting…" else "Save .nr")
                    }
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        if (!busy) {
                            showExport = false
                            exportPassword = ""
                            exportConfirm = ""
                            exportError = null
                            exportNote = ""
                        }
                    },
                    enabled = !busy,
                ) { Text("Cancel") }
            },
        )
    }
    if (showImport) {
        val preview = importPreview
        val locked = importLockedBytes != null
        fun dismissImport() {
            if (importBusy) return
            showImport = false
            importPreview = null
            importLockedBytes = null
            importPassword = ""
            importError = null
        }
        AlertDialog(
            onDismissRequest = { dismissImport() },
            title = {
                Text(
                    when {
                        preview != null -> "Import ${preview.count} ${if (preview.count == 1) "profile" else "profiles"}?"
                        locked -> "Unlock profile archive"
                        else -> "Could not import"
                    },
                )
            },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (preview != null) {
                        Text(
                            ltr(
                                "${preview.source} · " +
                                    (if (preview.encrypted) "password-protected" else "unlocked") +
                                    if (preview.appVersion.isNotBlank()) " · exported by ${preview.appVersion}" else "",
                            ),
                            fontSize = 11.sp,
                            color = NetRustMuted,
                        )
                    } else if (locked) {
                        Text(
                            ltr("${importSource.ifBlank { "This archive" }} is password-protected. " +
                                "The password is used only to decrypt it in memory."),
                            fontSize = 12.sp,
                        )
                    }
                    preview?.items?.forEach { item ->
                        Column {
                            Text(
                                sanitizeDisplayName(item.name),
                                fontSize = 13.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                ltr("${item.protocol} · ${item.endpoint}"),
                                fontSize = 11.sp,
                                color = NetRustMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    if (preview != null && preview.count > preview.items.size) {
                        Text(
                            "+ ${preview.count - preview.items.size} more profiles",
                            fontSize = 11.sp,
                            color = NetRustMuted,
                        )
                    }
                    if (locked) {
                        OutlinedTextField(
                            value = importPassword,
                            onValueChange = {
                                importPassword = it
                                importError = null
                            },
                            label = { Text("Archive password") },
                            singleLine = true,
                            enabled = !importBusy,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    importError?.let {
                        Text(it, color = MaterialTheme.colorScheme.error, fontSize = 11.sp)
                    }
                    if (preview != null) {
                        Text(
                            "Preview only: nothing connects or changes in the active tunnel. " +
                                "Importing keeps existing profiles and assigns new IDs.",
                            fontSize = 11.sp,
                            color = NetRustMuted,
                        )
                    }
                }
            },
            confirmButton = {
                when {
                    preview != null -> TextButton(
                        onClick = { confirmImport() },
                        enabled = !importBusy,
                    ) { Text(if (importBusy) "Importing…" else "Import ${preview.count}") }
                    locked -> TextButton(
                        onClick = { unlockPreview() },
                        enabled = !importBusy,
                    ) { Text(if (importBusy) "Unlocking…" else "Unlock") }
                    else -> TextButton(
                        onClick = { dismissImport() },
                        enabled = !importBusy,
                    ) { Text("Close") }
                }
            },
            dismissButton = {
                if (locked || preview != null) {
                    TextButton(onClick = { dismissImport() }, enabled = !importBusy) { Text("Cancel") }
                }
            },
        )
    }
    qrProfile?.let { profile ->
        ProfileQrDialog(
            profile = profile,
            onDismiss = { qrProfile = null },
            onShare = { matrix ->
                scope.launch {
                    try {
                        val uri = withContext(Dispatchers.IO) {
                            QrCodec.writePng(context.applicationContext, matrix)
                        }
                        val send = Intent(Intent.ACTION_SEND).apply {
                            type = "image/png"
                            putExtra(Intent.EXTRA_STREAM, uri)
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        context.startActivity(Intent.createChooser(send, "Share profile QR"))
                    } catch (error: Throwable) {
                        report("Could not share QR image: ${describeThrowable(error)}", true)
                    }
                }
            },
        )
    }
}

private data class RenderedProfileQr(
    val uri: String,
    val matrix: QrCodec.Matrix?,
    val bitmap: android.graphics.Bitmap?,
    val encodeError: String?,
)

@Composable
@SuppressLint("ProduceStateDoesNotAssignValue")
private fun ProfileQrDialog(
    profile: SavedProfile,
    onDismiss: () -> Unit,
    onShare: (QrCodec.Matrix) -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    val displayName = sanitizeDisplayName(profile.name)
    var copied by remember(profile.id) { mutableStateOf(false) }
    val encoded by produceState<Result<RenderedProfileQr>?>(
        initialValue = null,
        key1 = profile.id,
        key2 = profile.json,
    ) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                val uri = exportProfileUri(profile.json)
                val matrixResult = runCatching { QrCodec.encode(uri) }
                val matrix = matrixResult.getOrNull()
                RenderedProfileQr(
                    uri = uri,
                    matrix = matrix,
                    bitmap = matrix?.let { QrCodec.renderBitmap(it) },
                    encodeError = matrixResult.exceptionOrNull()?.let { describeThrowable(it) },
                )
            }
        }
    }
    val rendered = encoded?.getOrNull()
    val matrix = rendered?.matrix
    val qrBitmap = rendered?.bitmap
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("QR · $displayName", maxLines = 1, overflow = TextOverflow.Ellipsis) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                when {
                    qrBitmap != null -> {
                        Image(
                            bitmap = qrBitmap.asImageBitmap(),
                            contentDescription = "QR code for $displayName",
                            modifier = Modifier
                                .fillMaxWidth()
                                .aspectRatio(1f)
                                .background(Color.White)
                                .padding(12.dp),
                            contentScale = ContentScale.Fit,
                            filterQuality = FilterQuality.None,
                        )
                    }
                    encoded == null -> Text("Generating QR…", fontSize = 12.sp, color = NetRustMuted)
                    rendered != null -> Text(
                        "QR unavailable: ${rendered.encodeError ?: "unknown error"}. " +
                            "Use Copy URI instead; the profile data is complete.",
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.error,
                    )
                    else -> Text(
                        "Could not create QR: ${describeThrowable(encoded!!.exceptionOrNull() ?: IllegalStateException())}",
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                if (rendered != null) {
                    Text(
                        ltr("Scan from NetRust → Profiles → Scan QR. Treat this code like a password: " +
                            "it contains connection credentials."),
                        fontSize = 11.sp,
                        color = NetRustMuted,
                    )
                }
            }
        },
        confirmButton = {
            if (rendered != null) {
                Row {
                    TextButton(onClick = {
                        clipboard.setText(AnnotatedString(rendered.uri))
                        copied = true
                    }) { Text(if (copied) "Copied" else "Copy URI") }
                    if (matrix != null) {
                        TextButton(onClick = { onShare(matrix) }) {
                            Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Share PNG")
                        }
                    }
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        },
    )
}

/** Base64 subscriptions are decoded transparently; ordinary links pass through. */
private fun decodeSubscription(raw: String): String {
    val text = raw.trim()
    if (PROFILE_SCHEMES.any { text.contains(it, ignoreCase = true) }) return text
    val compact = text.filterNot { it.isWhitespace() }
    val decoded = runCatching {
        String(Base64.decode(compact, Base64.DEFAULT), Charsets.UTF_8)
    }.recoverCatching {
        String(Base64.decode(compact, Base64.URL_SAFE), Charsets.UTF_8)
    }.getOrNull()
    return if (decoded != null && decoded.contains("://")) decoded else text
}

private enum class EditorProtocol(
    val label: String,
    val json: String,
    val defaultPort: Int,
    val credentialLabel: String,
    val ssh: Boolean = false,
) {
    Vless("VLESS", "Vless", 443, "UUID / ID"),
    Vmess("VMess", "Vmess", 443, "UUID / ID"),
    Trojan("Trojan", "Trojan", 443, "Password"),
    Shadowsocks("Shadowsocks", "Shadowsocks", 443, "Password"),
    Ssh("SSH", "Ssh", 22, "Password", ssh = true),
    Socks5("SOCKS5", "Socks5", 1080, "Password"),
    Http("HTTP", "Http", 8080, "Password"),
}

private val EDITOR_PROTOCOLS = EditorProtocol.entries.toList()

/**
 * Recognize every protocol spelling a saved profile may carry.
 *
 * Rust serializes `Protocol` as `Vless` / `Vmess` / ...; folding
 * non-alphanumerics keeps hand-edited and older spellings on the right form
 * instead of silently falling back to VLESS.
 */
private fun parseEditorProtocol(raw: String): EditorProtocol {
    val key = raw.trim().lowercase().filter(Char::isLetterOrDigit)
    return EDITOR_PROTOCOLS.firstOrNull {
        it.json.lowercase().filter(Char::isLetterOrDigit) == key
    } ?: EditorProtocol.Vless
}

private val SHADOWSOCKS_METHODS = listOf(
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
)

private data class TransportOption(val label: String, val json: String)

private val TRANSPORT_OPTIONS = listOf(
    TransportOption("TCP", "Tcp"),
    TransportOption("WS", "Ws"),
    TransportOption("gRPC", "Grpc"),
    TransportOption("HTTP/2", "Http2"),
    TransportOption("XHTTP", "Xhttp"),
)

private data class SecurityOption(val label: String, val json: String)

// REALITY needs a public key, short id, and fingerprint that this compact
// form does not collect; advanced profiles can still be created by importing
// their JSON or by editing an existing profile's raw JSON.
private val SECURITY_OPTIONS = listOf(
    SecurityOption("None", "None"),
    SecurityOption("TLS", "Tls"),
)

@Composable
private fun ChoicePicker(
    label: String,
    selected: String,
    options: List<String>,
    enabled: Boolean = true,
    onSelected: (String) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    Box(modifier = Modifier.fillMaxWidth()) {
        OutlinedButton(
            onClick = { expanded = true },
            enabled = enabled,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = "$label: $selected",
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            options.forEach { option ->
                DropdownMenuItem(
                    text = { Text(option) },
                    onClick = {
                        expanded = false
                        onSelected(option)
                    },
                )
            }
        }
    }
}

@Composable
private fun ToggleRow(
    title: String,
    detail: String,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, fontSize = 13.sp)
            Text(detail, fontSize = 11.sp, color = NetRustMuted)
        }
        Switch(checked = checked, enabled = enabled, onCheckedChange = onCheckedChange)
    }
}

private val XHTTP_MODE_OPTIONS = listOf("auto", "packet-up", "stream-one", "stream-up")

private fun normalizeXhttpMode(raw: String): String =
    XHTTP_MODE_OPTIONS.firstOrNull { it.equals(raw.trim(), ignoreCase = true) } ?: "auto"

private fun JSONObject.stringValue(key: String): String =
    if (isNull(key)) "" else optString(key)

private fun JSONObject.stringArray(key: String): List<String> {
    val array = optJSONArray(key) ?: return emptyList()
    return (0 until array.length()).mapNotNull { index ->
        array.optString(index).takeIf { it.isNotBlank() }
    }
}

/**
 * One editable profile draft shared by Create profile and Edit profile.
 *
 * The state owns every field that a protocol can expose. [buildJson] applies
 * only the fields that belong to the selected protocol to a copy of the source
 * JSON, so unknown/advanced properties survive an edit even when the form does
 * not render them.
 */
private class ProfileFormState(
    source: JSONObject? = null,
    private val fallbackName: String = "",
    private val fallbackGroup: String = "",
) {
    val original: JSONObject? = source?.let { JSONObject(it.toString()) }
    private var sourceProtocol by mutableStateOf<EditorProtocol?>(null)

    var protocol by mutableStateOf(EditorProtocol.Vless)
    var name by mutableStateOf("")
    var group by mutableStateOf("")
    var address by mutableStateOf("")
    var port by mutableStateOf(EditorProtocol.Vless.defaultPort.toString())
    var credential by mutableStateOf("")
    var proxyUsername by mutableStateOf("")
    var sshUsername by mutableStateOf("")
    var sshPassword by mutableStateOf("")
    var sshKeyPath by mutableStateOf("")
    var sshKeyPassphrase by mutableStateOf("")
    var transport by mutableStateOf(TRANSPORT_OPTIONS[0])
    var security by mutableStateOf(SECURITY_OPTIONS[0])
    var securityOptions by mutableStateOf(SECURITY_OPTIONS)
    var sni by mutableStateOf("")
    var host by mutableStateOf("")
    var path by mutableStateOf("")
    var wsEarlyData by mutableStateOf("0")
    var tlsClientHelloFragment by mutableStateOf(false)
    var muxEnabled by mutableStateOf(false)
    var muxConcurrency by mutableStateOf("8")
    var xhttpMode by mutableStateOf("auto")
    var xhttpExtra by mutableStateOf("")
    var allowInsecure by mutableStateOf(true)
    var ssMethod by mutableStateOf(SHADOWSOCKS_METHODS[1])
    var error by mutableStateOf<String?>(null)

    init {
        original?.let { hydrate(it) }
    }

    /** Load a saved profile (or a raw-JSON draft) into the shared fields. */
    fun hydrate(root: JSONObject) {
        val rawProtocol = root.stringValue("protocol")
        protocol = parseEditorProtocol(rawProtocol)
        sourceProtocol = protocol
        name = root.stringValue("name").ifBlank { fallbackName }
        group = root.stringValue("group").ifBlank { fallbackGroup }
        address = root.stringValue("address")
        val portValue = root.optInt("port", 0)
        port = portValue.takeIf { it in 1..65535 }?.toString()
            ?: protocol.defaultPort.toString()
        credential = root.stringValue("credential")
        proxyUsername = root.stringValue("username")
        sshUsername = root.stringValue("ssh_username")
        // Both SSH variants can carry the login name in the legacy column.
        if (protocol.ssh && sshUsername.isBlank()) {
            sshUsername = root.stringValue("username")
        }
        sshPassword = root.stringValue("ssh_password")
        if (protocol == EditorProtocol.Ssh && sshPassword.isBlank()) {
            sshPassword = root.stringValue("credential")
        }
        sshKeyPath = root.stringValue("ssh_private_key_path")
        sshKeyPassphrase = root.stringValue("ssh_key_passphrase")

        val rawTransport = root.stringValue("transport")
        val knownTransport = TRANSPORT_OPTIONS.firstOrNull {
            it.json.equals(rawTransport, ignoreCase = true)
        }
        transport = knownTransport ?: TRANSPORT_OPTIONS[0]

        val rawSecurity = root.stringValue("security")
        val knownSecurity = SECURITY_OPTIONS.firstOrNull {
            it.json.equals(rawSecurity, ignoreCase = true)
        }
        // Preserve REALITY or another imported security value even though this
        // compact form only offers None/TLS. The raw JSON tab remains the place
        // to edit its dedicated key/short-id fields.
        securityOptions = if (knownSecurity == null && rawSecurity.isNotBlank()) {
            SECURITY_OPTIONS + SecurityOption(rawSecurity, rawSecurity)
        } else {
            SECURITY_OPTIONS
        }
        security = securityOptions.firstOrNull {
            it.json.equals(rawSecurity, ignoreCase = true)
        } ?: SECURITY_OPTIONS[0]

        sni = root.stringValue("sni")
        host = root.stringValue("host")
        path = root.stringValue("path")
        wsEarlyData = root.optInt("ws_early_data", 0).coerceIn(0, 4096).toString()
        tlsClientHelloFragment = root.optBoolean("tls_client_hello_fragment", false)
        muxEnabled = root.optBoolean("mux_enabled", false)
        muxConcurrency = root.optInt("mux_concurrency", 8).coerceIn(1, 128).toString()
        xhttpMode = normalizeXhttpMode(root.stringValue("xhttp_mode"))
        xhttpExtra = root.stringValue("xhttp_extra")
        allowInsecure = ProfileSecurityDefaults.resolveAllowInsecure(
            if (root.has("allow_insecure")) root.optBoolean("allow_insecure", true) else null,
        )

        if (protocol == EditorProtocol.Shadowsocks) {
            val method = root.stringValue("username")
            ssMethod = SHADOWSOCKS_METHODS.firstOrNull {
                it.equals(method, ignoreCase = true)
            } ?: method.ifBlank { SHADOWSOCKS_METHODS[1] }
        }
        error = null
    }

    fun selectProtocol(next: EditorProtocol) {
        if (next == protocol) return
        if (port.isBlank() || port == protocol.defaultPort.toString()) {
            port = next.defaultPort.toString()
        }
        if (next == EditorProtocol.Trojan &&
            transport.json != "Tcp" && transport.json != "Ws" && transport.json != "Xhttp"
        ) {
            transport = TRANSPORT_OPTIONS[0]
        }
        // Switching protocols keeps only shared identity/endpoint fields. Do
        // not carry credentials, SNI, paths or transport settings from the
        // previous protocol into the new profile.
        credential = ""
        proxyUsername = ""
        sshUsername = ""
        sshPassword = ""
        sshKeyPath = ""
        sshKeyPassphrase = ""
        sni = ""
        host = ""
        path = ""
        wsEarlyData = "0"
        tlsClientHelloFragment = false
        muxEnabled = false
        muxConcurrency = "8"
        xhttpMode = "auto"
        xhttpExtra = ""
        allowInsecure = true
        if (next == EditorProtocol.Trojan) {
            security = SECURITY_OPTIONS[1]
            if (transport.json != "Tcp" && transport.json != "Ws" &&
                transport.json != "Xhttp"
            ) {
                transport = TRANSPORT_OPTIONS[0]
            }
        } else if (next == EditorProtocol.Shadowsocks ||
            next == EditorProtocol.Socks5 || next == EditorProtocol.Http || next.ssh
        ) {
            transport = TRANSPORT_OPTIONS[0]
            security = SECURITY_OPTIONS[0]
        } else {
            transport = TRANSPORT_OPTIONS[0]
            security = SECURITY_OPTIONS[0]
        }
        protocol = next
        error = null
    }

    fun transportChoices(): List<TransportOption> =
        AdaptiveTransportPolicy.transportChoices(protocol.json).mapNotNull { json ->
            TRANSPORT_OPTIONS.firstOrNull { it.json == json }
        }

    fun effectiveTransport(): String = when {
        protocol.ssh || protocol == EditorProtocol.Shadowsocks -> "Tcp"
        protocol == EditorProtocol.Socks5 || protocol == EditorProtocol.Http -> "Tcp"
        protocol == EditorProtocol.Trojan ->
            AdaptiveTransportPolicy.effectiveTransport(protocol.json, transport.json)
        else -> transport.json
    }

    fun effectiveSecurity(): String = when {
        protocol.ssh || protocol == EditorProtocol.Shadowsocks ||
            protocol == EditorProtocol.Socks5 || protocol == EditorProtocol.Http -> "None"
        protocol == EditorProtocol.Trojan ->
            AdaptiveTransportPolicy.effectiveSecurity(
                protocol.json,
                transport.json,
                security.json,
            )
        else -> security.json
    }

    fun showsTransportSecurity(): Boolean =
        !protocol.ssh &&
            protocol != EditorProtocol.Shadowsocks &&
            protocol != EditorProtocol.Socks5 &&
            protocol != EditorProtocol.Http

    fun showsTlsFields(): Boolean =
        showsTransportSecurity() && effectiveSecurity() != "None"

    private fun validationError(): String? {
        val endpoint = address.trim()
        if (endpoint.isEmpty()) return "Server address is required."
        val portValue = port.toIntOrNull()
        if (portValue == null || portValue !in 1..65535) {
            return "Port must be between 1 and 65535."
        }
        if (protocol == EditorProtocol.Vless || protocol == EditorProtocol.Vmess) {
            if (credential.trim().isEmpty()) {
                return "${protocol.credentialLabel} is required."
            }
        }
        if (protocol == EditorProtocol.Trojan && credential.trim().isEmpty()) {
            return "Trojan password is required."
        }
        if (protocol == EditorProtocol.Shadowsocks) {
            if (credential.isEmpty()) return "Shadowsocks password is required."
            if (SHADOWSOCKS_METHODS.none { it == ssMethod }) {
                return "Choose a supported Shadowsocks AEAD cipher."
            }
        }
        if (protocol.ssh) {
            if (sshUsername.trim().isEmpty()) return "SSH username is required."
            if (sshPassword.isEmpty() && sshKeyPath.trim().isEmpty()) {
                return "SSH password or private key path is required."
            }
        }
        if (effectiveTransport() == "Xhttp") {
            if (xhttpMode !in XHTTP_MODE_OPTIONS) {
                return "XHTTP mode must be auto, packet-up, stream-one, or stream-up."
            }
            if (xhttpExtra.isNotBlank()) {
                val parsed = runCatching { JSONObject(xhttpExtra) }.getOrNull()
                if (parsed == null) return "XHTTP extra must be a JSON object."
            }
        }
        return null
    }

    /**
     * Build the profile JSON. [base] keeps unknown fields when editing; pass
     * null to start from the full default schema when creating.
     *
     * [validate] is false only for the Fields -> Raw JSON hand-off, so an
     * incomplete draft can still be inspected and repaired in the raw editor.
     */
    fun buildJson(base: JSONObject? = original, validate: Boolean = true): String? {
        error = null
        if (validate) {
            validationError()?.let {
                error = it
                return null
            }
        }
        val endpoint = address.trim()
        val portValue = port.toIntOrNull()?.takeIf { it in 1..65535 }
        val root = base?.let { JSONObject(it.toString()) } ?: newProfileJson()
        applyTo(root, endpoint, portValue)
        return root.toString()
    }

    private fun applyTo(root: JSONObject, endpoint: String, portValue: Int?) {
        // A protocol switch must produce a clean object: remove every field
        // owned by the previous protocol so stale VMess/Trojan/WS secrets can
        // never survive in the saved JSON.
        if (original != null && sourceProtocol != null && protocol != sourceProtocol) {
            for (field in listOf(
                "credential", "username", "ssh_username", "ssh_password",
                "ssh_private_key_path", "ssh_key_passphrase", "transport", "security",
                "allow_insecure", "sni", "fingerprint", "reality_public_key",
                "reality_short_id", "reality_spider_x", "path", "host", "xhttp_mode",
                "xhttp_extra", "grpc_authority", "grpc_mode", "flow", "alpn",
                "custom_payload", "mux_enabled", "mux_concurrency",
                "ws_early_data", "tls_client_hello_fragment",
            )) {
                root.remove(field)
            }
        }
        val normalizedGroup = normalizeGroupName(group)
        val resolvedName = name.trim().ifEmpty {
            fallbackName.ifBlank { "${protocol.label} | $endpoint" }
        }
        root.put("name", resolvedName)
        root.put(
            "group",
            if (normalizedGroup == DEFAULT_PROFILE_GROUP) JSONObject.NULL else normalizedGroup,
        )
        root.put("protocol", protocol.json)
        root.put("address", endpoint)
        portValue?.let { root.put("port", it) }
        val effectiveTransport = effectiveTransport()
        val effectiveSecurity = effectiveSecurity()
        root.put("transport", effectiveTransport)
        root.put("security", effectiveSecurity)
        root.put(
            "credential",
            if (protocol == EditorProtocol.Ssh) sshPassword else credential,
        )
        // Only the protocols that own the legacy username column rewrite it;
        // everything else keeps whatever the raw JSON carried.
        when {
            protocol == EditorProtocol.Shadowsocks -> root.put("username", ssMethod)
            protocol == EditorProtocol.Socks5 || protocol == EditorProtocol.Http ->
                root.put("username", proxyUsername.trim())
            protocol == EditorProtocol.Ssh -> root.put("username", sshUsername.trim())
        }
        if (protocol.ssh) {
            root.put("ssh_username", sshUsername.trim())
            root.put("ssh_password", sshPassword)
            root.put("ssh_private_key_path", sshKeyPath.trim())
            root.put("ssh_key_passphrase", sshKeyPassphrase)
        } else if (root.has("ssh_username") || root.has("ssh_password") ||
            root.has("ssh_private_key_path") || root.has("ssh_key_passphrase")
        ) {
            // Do not persist SSH-only secrets after a protocol change.
            root.put("ssh_username", "")
            root.put("ssh_password", "")
            root.put("ssh_private_key_path", "")
            root.put("ssh_key_passphrase", "")
        }
        if (showsTransportSecurity()) {
            root.put("sni", if (effectiveSecurity == "Tls") sni.trim() else "")
            if (effectiveSecurity == "Tls") {
                root.put("allow_insecure", allowInsecure)
            } else {
                root.remove("allow_insecure")
            }
            val wsFields = AdaptiveTransportPolicy.wsFieldsFor(effectiveTransport, host, path)
            root.put(
                "host",
                when (effectiveTransport) {
                    "Ws" -> wsFields.host
                    "Xhttp" -> host.trim()
                    else -> ""
                },
            )
            root.put(
                "path",
                when (effectiveTransport) {
                    "Ws" -> wsFields.path
                    else -> if (effectiveTransport in listOf("Xhttp", "Grpc", "Http2")) {
                        path.trim()
                    } else {
                        ""
                    }
                },
            )
            if (effectiveTransport == "Ws") {
                root.put("ws_early_data", wsEarlyData.toIntOrNull()?.coerceIn(0, 4096) ?: 0)
            } else {
                root.remove("ws_early_data")
            }
            root.put(
                "tls_client_hello_fragment",
                effectiveSecurity != "None" && tlsClientHelloFragment,
            )
        } else {
            root.put("sni", "")
            root.put("host", "")
            root.put("path", "")
            root.remove("ws_early_data")
            root.put("tls_client_hello_fragment", false)
            root.remove("allow_insecure")
        }
        root.put("mux_enabled", muxEnabled)
        root.put("mux_concurrency", muxConcurrency.toIntOrNull()?.coerceIn(1, 128) ?: 8)
        if (effectiveTransport == "Xhttp") {
            root.put("xhttp_mode", normalizeXhttpMode(xhttpMode))
            root.put("xhttp_extra", xhttpExtra.trim())
        } else {
            root.remove("xhttp_mode")
            root.remove("xhttp_extra")
        }
    }

    private fun newProfileJson(): JSONObject = JSONObject()
        .put("id", 0L)
        .put("name", "")
        .put("group", JSONObject.NULL)
        .put("protocol", EditorProtocol.Vless.json)
        .put("address", "")
        .put("port", EditorProtocol.Vless.defaultPort)
        .put("credential", "")
        .put("username", "")
        .put("ssh_username", "")
        .put("ssh_password", "")
        .put("ssh_private_key_path", "")
        .put("ssh_key_passphrase", "")
        .put("transport", "Tcp")
        .put("security", "None")
        .put("allow_insecure", true)
        .put("sni", "")
        .put("fingerprint", "")
        .put("reality_public_key", "")
        .put("reality_short_id", "")
        .put("reality_spider_x", "")
        .put("path", "")
        .put("host", "")
        .put("xhttp_mode", "auto")
        .put("xhttp_extra", "")
        .put("grpc_authority", "")
        .put("grpc_mode", "")
        .put("flow", "")
        .put("alpn", "")
        .put("custom_payload", "")
        .put("ws_early_data", 0)
        .put("tls_client_hello_fragment", false)
        .put("mux_enabled", false)
        .put("mux_concurrency", 8)
}

@Composable
private fun SecretField(
    label: String,
    value: String,
    show: Boolean,
    onToggle: () -> Unit,
    onValueChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        visualTransformation = if (show) {
            VisualTransformation.None
        } else {
            PasswordVisualTransformation()
        },
        trailingIcon = {
            TextButton(onClick = onToggle) {
                Text(if (show) "Hide" else "Show", fontSize = 11.sp)
            }
        },
        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
        modifier = Modifier.fillMaxWidth(),
    )
}

/** The protocol-aware field body shared by Create profile and Edit profile. */
@Composable
private fun ProfileFormFields(
    form: ProfileFormState,
    groups: List<String>,
) {
    var showSecrets by remember { mutableStateOf(false) }
    var showGroupMenu by remember { mutableStateOf(false) }

    ChoicePicker(
        label = "Protocol",
        selected = form.protocol.label,
        options = EDITOR_PROTOCOLS.map { it.label },
    ) { selected ->
        EDITOR_PROTOCOLS.firstOrNull { it.label == selected }?.let { form.selectProtocol(it) }
    }
    OutlinedTextField(
        value = form.name,
        onValueChange = { form.name = it },
        label = { Text("Profile name") },
        placeholder = { Text("${form.protocol.label} | address") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    Row(verticalAlignment = Alignment.CenterVertically) {
        OutlinedTextField(
            value = form.group,
            onValueChange = { form.group = it },
            label = { Text("Group") },
            placeholder = { Text(DEFAULT_PROFILE_GROUP) },
            singleLine = true,
            modifier = Modifier.weight(1f),
        )
        Spacer(Modifier.width(6.dp))
        Box {
            OutlinedButton(onClick = { showGroupMenu = true }) { Text("Groups") }
            DropdownMenu(
                expanded = showGroupMenu,
                onDismissRequest = { showGroupMenu = false },
            ) {
                groups.forEach { option ->
                    DropdownMenuItem(
                        text = { Text(option) },
                        onClick = {
                            form.group = option
                            showGroupMenu = false
                        },
                    )
                }
            }
        }
    }
    Text(
        "Blank group means ${DEFAULT_PROFILE_GROUP}. A new name creates that group.",
        fontSize = 11.sp,
        color = NetRustMuted,
    )
    OutlinedTextField(
        value = form.address,
        onValueChange = { form.address = it },
        label = { Text("Server address") },
        singleLine = true,
        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        value = form.port,
        onValueChange = { form.port = it.filter(Char::isDigit).take(5) },
        label = { Text("Port") },
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        modifier = Modifier.fillMaxWidth(),
    )

    when {
        form.protocol == EditorProtocol.Shadowsocks -> {
            ChoicePicker(
                label = "Cipher",
                selected = form.ssMethod,
                options = SHADOWSOCKS_METHODS,
            ) { form.ssMethod = it }
            SecretField(
                label = "Password",
                value = form.credential,
                show = showSecrets,
                onToggle = { showSecrets = !showSecrets },
                onValueChange = { form.credential = it },
            )
        }
        form.protocol == EditorProtocol.Socks5 || form.protocol == EditorProtocol.Http -> {
            OutlinedTextField(
                value = form.proxyUsername,
                onValueChange = { form.proxyUsername = it },
                label = { Text("Username (optional)") },
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                modifier = Modifier.fillMaxWidth(),
            )
            SecretField(
                label = "Password (optional)",
                value = form.credential,
                show = showSecrets,
                onToggle = { showSecrets = !showSecrets },
                onValueChange = { form.credential = it },
            )
        }
        form.protocol.ssh -> {
            Text("SSH", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = NetRustMuted)
            OutlinedTextField(
                value = form.sshUsername,
                onValueChange = { form.sshUsername = it },
                label = { Text("SSH username") },
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                modifier = Modifier.fillMaxWidth(),
            )
            SecretField(
                label = "SSH password",
                value = form.sshPassword,
                show = showSecrets,
                onToggle = { showSecrets = !showSecrets },
                onValueChange = { form.sshPassword = it },
            )
            OutlinedTextField(
                value = form.sshKeyPath,
                onValueChange = { form.sshKeyPath = it },
                label = { Text("Private key path (optional)") },
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                modifier = Modifier.fillMaxWidth(),
            )
            SecretField(
                label = "Key passphrase (optional)",
                value = form.sshKeyPassphrase,
                show = showSecrets,
                onToggle = { showSecrets = !showSecrets },
                onValueChange = { form.sshKeyPassphrase = it },
            )
        }
        else -> {
            SecretField(
                label = form.protocol.credentialLabel,
                value = form.credential,
                show = showSecrets,
                onToggle = { showSecrets = !showSecrets },
                onValueChange = { form.credential = it },
            )
        }
    }

    if (form.showsTransportSecurity()) {
        val transportChoices = form.transportChoices()
        ChoicePicker(
            label = "Transport",
            selected = form.transport.label,
            options = transportChoices.map { it.label },
        ) { selected ->
            transportChoices.firstOrNull { it.label == selected }?.let { next ->
                if (AdaptiveTransportPolicy.shouldClearWsFields(
                        form.transport.json,
                        next.json,
                    )
                ) {
                    form.host = ""
                    form.path = ""
                }
                form.transport = next
            }
        }
        if (form.protocol != EditorProtocol.Trojan ||
            form.transport.json == "Xhttp" || form.transport.json == "Ws"
        ) {
            ChoicePicker(
                label = "Security",
                selected = form.security.label,
                options = form.securityOptions.map { it.label },
            ) { selected ->
                form.securityOptions.firstOrNull { it.label == selected }?.let {
                    form.security = it
                }
            }
        }
        val transport = form.effectiveTransport()
        if (transport == "Ws" || transport == "Xhttp") {
            OutlinedTextField(
                value = form.host,
                onValueChange = { form.host = it },
                label = {
                    Text(if (transport == "Ws") "WS Host header (optional)" else "Host header (optional)")
                },
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                modifier = Modifier.fillMaxWidth(),
            )
        }
        if (transport in listOf("Ws", "Xhttp", "Grpc", "Http2")) {
            OutlinedTextField(
                value = form.path,
                onValueChange = { form.path = it },
                label = {
                    Text(
                        when (transport) {
                            "Grpc" -> "gRPC service path"
                            "Ws" -> "WS Path (optional)"
                            else -> "Path (optional)"
                        },
                    )
                },
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                modifier = Modifier.fillMaxWidth(),
            )
        }
        if (transport == "Ws") {
            OutlinedTextField(
                value = form.wsEarlyData,
                onValueChange = { form.wsEarlyData = it.filter(Char::isDigit).take(4) },
                label = { Text("WS early data bytes (0 = off)") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                supportingText = {
                    Text(
                        "Parsed from ?ed= in share links; clamped to 0–4096. Some CDNs reject early data.",
                        fontSize = 10.sp,
                    )
                },
                textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                modifier = Modifier.fillMaxWidth(),
            )
        }
        if (transport == "Xhttp") {
            ChoicePicker(
                label = "XHTTP mode",
                selected = form.xhttpMode,
                options = XHTTP_MODE_OPTIONS,
            ) { form.xhttpMode = it }
            OutlinedTextField(
                value = form.xhttpExtra,
                onValueChange = { form.xhttpExtra = it },
                label = { Text("XHTTP extra JSON (optional)") },
                placeholder = { Text("{\"xPaddingBytes\":\"100-1000\"}") },
                minLines = 2,
                textStyle = MaterialTheme.typography.bodySmall.copy(textDirection = TextDirection.Ltr),
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (form.showsTlsFields()) {
        OutlinedTextField(
            value = form.sni,
            onValueChange = { form.sni = it },
            label = { Text("SNI (optional)") },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
            modifier = Modifier.fillMaxWidth(),
        )
        if (ProfileSecurityDefaults.supportsInsecure(true, form.effectiveSecurity())) {
            ToggleRow(
                title = "Insecure TLS",
                detail = "Skip TLS certificate & hostname verification",
                checked = form.allowInsecure,
                onCheckedChange = { form.allowInsecure = it },
            )
        }
        ToggleRow(
            title = "Fragment TLS ClientHello",
            detail = "Opt-in anti-DPI: split only the first TLS handshake write; certificate checks stay unchanged",
            checked = form.tlsClientHelloFragment,
            onCheckedChange = { form.tlsClientHelloFragment = it },
        )
    }
    ToggleRow(
        title = "Enable Mux (sing-mux / h2mux)",
        detail = "Opt-in. VLESS, VMess, Trojan, and Shadowsocks over TCP/WS share one mux session that can also carry UDP flows, lowering game-flow setup latency when the server supports Mux. gRPC/HTTP2/XHTTP already multiplex and skip this layer.",
        checked = form.muxEnabled,
        onCheckedChange = { form.muxEnabled = it },
    )
    if (form.muxEnabled) {
        OutlinedTextField(
            value = form.muxConcurrency,
            onValueChange = { form.muxConcurrency = it.filter(Char::isDigit).take(3) },
            label = { Text("Mux max concurrent streams (1–128)") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
            modifier = Modifier.fillMaxWidth(),
        )
    }
    form.error?.let {
        Text(it, color = MaterialTheme.colorScheme.error, fontSize = 12.sp)
    }
}

@Composable
private fun CreateProfileDialog(
    initialGroup: String,
    groups: List<String>,
    busy: Boolean,
    onDismiss: () -> Unit,
    onCreate: (String, String) -> Unit,
) {
    val form = remember { ProfileFormState().also { it.group = initialGroup } }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Create profile") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()).imePadding().padding(top = 4.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                ProfileFormFields(form, groups)
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val json = form.buildJson() ?: return@TextButton
                    onCreate(normalizeGroupName(form.group), json)
                },
                enabled = !busy,
            ) { Text("Create") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

@Composable
private fun BatchImportDialog(
    initialText: String,
    busy: Boolean,
    onDismiss: () -> Unit,
    onImport: (String) -> Unit,
    onPasteClipboard: () -> Unit = {},
) {
    var text by remember { mutableStateOf(initialText) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Import URI / batch") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()).imePadding()) {
                Text(
                    "Paste share links (one per line) or a Base64 subscription. Invalid lines are skipped.",
                    fontSize = 12.sp,
                    color = NetRustMuted,
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it },
                    modifier = Modifier.fillMaxWidth().height(180.dp),
                    textStyle = MaterialTheme.typography.bodySmall.copy(textDirection = TextDirection.Ltr),
                    placeholder = { Text(ltr("vless://…\nss://…")) },
                )
                TextButton(onClick = onPasteClipboard, enabled = !busy) {
                    Icon(Icons.Default.ContentPaste, contentDescription = null, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Paste from clipboard", fontSize = 11.sp)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onImport(text) }, enabled = !busy && text.isNotBlank()) {
                Text("Import")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

@Composable
private fun GroupDropdownChip(
    groups: List<String>,
    activeGroup: String,
    busy: Boolean,
    onSelect: (String) -> Unit,
    onNewGroup: () -> Unit,
    onRename: () -> Unit,
    onDelete: () -> Unit,
    onExportGroup: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var expanded by remember { mutableStateOf(false) }
    Box(modifier = modifier) {
        OutlinedButton(
            onClick = { expanded = true },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            colors = ButtonDefaults.outlinedButtonColors(
                containerColor = NetRustSurface,
                contentColor = MaterialTheme.colorScheme.onSurface,
            ),
            border = BorderStroke(1.dp, NetRustMuted.copy(alpha = 0.35f)),
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
        ) {
            Text(
                text = groupChipLabel(activeGroup),
                fontSize = 12.sp,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
                textAlign = TextAlign.Start,
                modifier = Modifier.weight(1f, fill = false),
            )
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            groups.forEach { group ->
                val selected = group.equals(activeGroup, ignoreCase = true)
                DropdownMenuItem(
                    text = { Text(group, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    leadingIcon = {
                        if (selected) {
                            Icon(Icons.Default.Check, contentDescription = null, tint = NetRustBlue)
                        }
                    },
                    onClick = {
                        expanded = false
                        onSelect(group)
                    },
                )
            }
            HorizontalDivider(color = NetRustMuted.copy(alpha = 0.2f))
            DropdownMenuItem(
                text = { Text("New group", fontSize = 13.sp) },
                leadingIcon = {
                    Icon(Icons.Default.CreateNewFolder, contentDescription = null, modifier = Modifier.size(18.dp))
                },
                enabled = !busy,
                onClick = {
                    expanded = false
                    onNewGroup()
                },
            )
            DropdownMenuItem(
                text = { Text("Export group .nr", fontSize = 13.sp) },
                leadingIcon = {
                    Icon(Icons.Default.FileDownload, contentDescription = null, modifier = Modifier.size(18.dp))
                },
                enabled = !busy,
                onClick = {
                    expanded = false
                    onExportGroup(activeGroup)
                },
            )
            if (!activeGroup.equals(DEFAULT_PROFILE_GROUP, ignoreCase = true)) {
                DropdownMenuItem(
                    text = { Text("Rename group", fontSize = 13.sp) },
                    leadingIcon = {
                        Icon(Icons.Default.Edit, contentDescription = null, modifier = Modifier.size(18.dp))
                    },
                    enabled = !busy,
                    onClick = {
                        expanded = false
                        onRename()
                    },
                )
                DropdownMenuItem(
                    text = {
                        Text("Delete group", fontSize = 13.sp, color = MaterialTheme.colorScheme.error)
                    },
                    leadingIcon = {
                        Icon(
                            Icons.Default.Delete,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(18.dp),
                        )
                    },
                    enabled = !busy,
                    onClick = {
                        expanded = false
                        onDelete()
                    },
                )
            }
        }
    }
}

@Composable
private fun GroupNameDialog(
    title: String,
    initial: String,
    confirmLabel: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var name by remember(title) { mutableStateOf(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text("Group name") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        },
        confirmButton = {
            TextButton(
                onClick = { onConfirm(normalizeGroupName(name)) },
                enabled = name.isNotBlank(),
            ) { Text(confirmLabel) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

@Composable
private fun EmptyProfiles(group: String) {
    Surface(
        color = NetRustSurface,
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                if (group == DEFAULT_PROFILE_GROUP) "No profiles yet" else "No profiles in $group",
                fontSize = 16.sp,
                fontWeight = FontWeight.Medium,
            )
            Text(
                text = "Create a profile manually or paste a share link into this group.",
                fontSize = 12.sp,
                color = NetRustMuted,
            )
        }
    }
}

@Composable
private fun ProfileCard(
    profile: SavedProfile,
    selected: Boolean,
    busy: Boolean,
    connected: Boolean,
    active: Boolean,
    switching: Boolean,
    onSelect: () -> Unit,
    onPing: () -> Unit,
    onSwitch: () -> Unit,
    onQr: () -> Unit,
    onExport: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    val context = LocalContext.current
    val displayName = sanitizeDisplayName(profile.name)
    val motion = motionDurationMs(context, 160)
    var menuOpen by remember { mutableStateOf(false) }
    val meta = remember(profile.json) {
        runCatching {
            val json = JSONObject(profile.json)
            Pair(
                listOfNotNull(
                    profileProtocolPill(json.optString("protocol")),
                    profileTransportPill(json.optString("transport")),
                    profileSecurityPill(json.optString("security")),
                ),
                sanitizeProfileEndpoint(json.optString("address"), json.optInt("port", 0)),
            )
        }.getOrDefault(emptyList<String>() to "")
    }
    val containerColor by animateColorAsState(
        targetValue = if (selected) NetRustBlue.copy(alpha = 0.10f) else NetRustSurface,
        animationSpec = tween(durationMillis = motion, easing = FastOutSlowInEasing),
        label = "profileCardFill",
    )
    val borderColor by animateColorAsState(
        targetValue = if (selected) NetRustBlue.copy(alpha = 0.7f) else NetRustSurfaceHigh,
        animationSpec = tween(durationMillis = motion, easing = FastOutSlowInEasing),
        label = "profileCardBorder",
    )
    Surface(
        color = containerColor,
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, borderColor),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onSelect),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (selected) {
                    Surface(
                        color = NetRustBlue,
                        shape = CircleShape,
                        modifier = Modifier.size(18.dp),
                    ) {
                        Icon(
                            Icons.Default.Check,
                            contentDescription = "Active profile",
                            tint = Color.White,
                            modifier = Modifier.padding(2.dp),
                        )
                    }
                    Spacer(Modifier.width(6.dp))
                }
                val flag = countryFlagEmoji(profile.countryCode)
                Text(
                    text = if (flag.isEmpty()) displayName else "$flag $displayName",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(6.dp))
                Box(
                    modifier = Modifier
                        .heightIn(min = 44.dp)
                        .widthIn(min = 52.dp)
                        .clickable(enabled = !busy, onClick = onPing),
                    contentAlignment = Alignment.CenterEnd,
                ) {
                    LatencyBadge(profile.latencyMs)
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                meta.first.forEach { pill ->
                    MetaPill(pill)
                    Spacer(Modifier.width(4.dp))
                }
                if (meta.second.isNotBlank()) {
                    Spacer(Modifier.width(2.dp))
                    Text(
                        text = ltr(meta.second),
                        fontSize = 11.sp,
                        color = NetRustMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                } else {
                    Spacer(Modifier.weight(1f))
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TextButton(
                    onClick = onPing,
                    enabled = !busy,
                    modifier = Modifier.heightIn(min = 44.dp),
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                ) {
                    Icon(Icons.Default.Refresh, contentDescription = null, tint = NetRustBlue, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Ping", fontSize = 11.sp, color = NetRustAccentLight, maxLines = 1)
                }
                Spacer(Modifier.weight(1f))
                val switchState = profileSwitchRowState(connected, active, switching)
                if (switchState != ProfileSwitchRowState.Hidden) {
                    OutlinedButton(
                        onClick = onSwitch,
                        enabled = switchState == ProfileSwitchRowState.Enabled && !busy,
                        modifier = Modifier.heightIn(min = 44.dp),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    ) {
                        Text(
                            profileSwitchLabel(switching),
                            fontSize = 11.sp,
                            maxLines = 1,
                            softWrap = false,
                        )
                    }
                    Spacer(Modifier.width(4.dp))
                }
                Box {
                    IconButton(
                        onClick = { menuOpen = true },
                        enabled = !busy,
                        modifier = Modifier.size(48.dp),
                    ) {
                        Icon(Icons.Default.MoreVert, contentDescription = "Actions for $displayName", tint = NetRustMuted)
                    }
                    DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                        DropdownMenuItem(
                            text = { Text(ProfileCardAction.ShowQr.label, fontSize = 13.sp) },
                            leadingIcon = {
                                Icon(Icons.Default.QrCode2, contentDescription = null, modifier = Modifier.size(18.dp))
                            },
                            onClick = {
                                menuOpen = false
                                onQr()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(ProfileCardAction.ExportNr.label, fontSize = 13.sp) },
                            leadingIcon = {
                                Icon(Icons.Default.FileDownload, contentDescription = null, modifier = Modifier.size(18.dp))
                            },
                            onClick = {
                                menuOpen = false
                                onExport()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(ProfileCardAction.Edit.label, fontSize = 13.sp) },
                            leadingIcon = {
                                Icon(Icons.Default.Edit, contentDescription = null, modifier = Modifier.size(18.dp))
                            },
                            onClick = {
                                menuOpen = false
                                onEdit()
                            },
                        )
                        HorizontalDivider(color = NetRustMuted.copy(alpha = 0.2f))
                        DropdownMenuItem(
                            text = {
                                Text(
                                    ProfileCardAction.Delete.label,
                                    fontSize = 13.sp,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            },
                            leadingIcon = {
                                Icon(
                                    Icons.Default.Delete,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.error,
                                    modifier = Modifier.size(18.dp),
                                )
                            },
                            onClick = {
                                menuOpen = false
                                onDelete()
                            },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun MetaPill(text: String) {
    Surface(
        color = NetRustPillBlue,
        shape = RoundedCornerShape(5.dp),
    ) {
        Text(
            text = text,
            fontSize = 9.sp,
            fontWeight = FontWeight.SemiBold,
            color = NetRustAccentLight,
            maxLines = 1,
            softWrap = false,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
        )
    }
}

@Composable
private fun ProfileEditDialog(
    profile: SavedProfile,
    groups: List<String>,
    onDismiss: () -> Unit,
    onSave: (String, String) -> Unit,
) {
    val original = remember(profile.id) {
        runCatching { JSONObject(profile.json) }.getOrElse { JSONObject() }
    }
    val form = remember(profile.id) {
        ProfileFormState(original, sanitizeDisplayName(profile.name), profile.group)
    }
    // One JSON draft backs both tabs: Fields rebuilds it from the form, and
    // Raw JSON rehydrates the form when switching back, so neither direction
    // drops protocol-specific or advanced fields.
    var baseJson by remember(profile.id) { mutableStateOf(JSONObject(original.toString())) }
    var rawMode by remember(profile.id) { mutableStateOf(false) }
    var raw by remember(profile.id) { mutableStateOf(prettyJson(original)) }

    fun showRaw() {
        val json = form.buildJson(baseJson, validate = false) ?: return
        baseJson = JSONObject(json)
        raw = prettyJson(baseJson)
        rawMode = true
    }

    fun showFields() {
        val parsed = runCatching { JSONObject(raw) }
        val value = parsed.getOrNull()
        if (value == null) {
            form.error = "Raw JSON is not valid: " +
                (parsed.exceptionOrNull()?.message ?: "expected an object")
            return
        }
        baseJson = value
        form.hydrate(value)
        rawMode = false
    }

    fun save() {
        if (rawMode) {
            val parsed = runCatching { JSONObject(raw) }
            val value = parsed.getOrNull()
            if (value == null) {
                form.error = "Raw JSON is not valid: " +
                    (parsed.exceptionOrNull()?.message ?: "expected an object")
                return
            }
            baseJson = value
            val savedName = value.stringValue("name").trim().ifEmpty { form.name }
            onSave(savedName, value.toString())
        } else {
            val json = form.buildJson(baseJson, validate = true) ?: return
            onSave(form.name, json)
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Edit profile") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()).imePadding().padding(top = 6.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton(onClick = { if (rawMode) showFields() }) { Text("Fields") }
                    TextButton(onClick = { if (!rawMode) showRaw() }) { Text("Raw JSON") }
                }
                if (rawMode) {
                    OutlinedTextField(
                        value = raw,
                        onValueChange = { raw = it },
                        modifier = Modifier.fillMaxWidth().height(240.dp),
                        textStyle = MaterialTheme.typography.bodySmall.copy(textDirection = TextDirection.Ltr),
                    )
                    form.error?.let {
                        Text(it, color = MaterialTheme.colorScheme.error, fontSize = 12.sp)
                    }
                } else {
                    ProfileFormFields(form, groups)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { save() }) { Text("Save") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

private fun prettyJson(value: JSONObject): String = runCatching { value.toString(2) }.getOrDefault(value.toString())

@Composable
private fun LatencyBadge(latencyMs: Int?) {
    val tint = when {
        latencyMs == null -> NetRustMuted
        latencyMs < 120 -> NetRustBlue
        latencyMs < 300 -> NetRustOrange
        else -> MaterialTheme.colorScheme.error
    }
    Surface(color = tint.copy(alpha = 0.14f), shape = RoundedCornerShape(50)) {
        Text(
            text = ltr(profileLatencyLabel(latencyMs)),
            fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold,
            color = tint,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
        )
    }
}
