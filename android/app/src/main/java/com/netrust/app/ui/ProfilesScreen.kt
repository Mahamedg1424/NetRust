package com.netrust.app.ui

import android.util.Base64
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

private val PROFILE_SCHEMES = listOf(
    "vless://", "vmess://", "trojan://", "ss://", "socks5://", "slipstream://",
)

/** Profiles tab: batch import, select, ping, edit, and delete. */
@Composable
fun ProfilesScreen() {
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

    suspend fun refresh() {
        val loaded = withContext(Dispatchers.IO) {
            val all = ProfileStore.all(context)
            all to ProfileStore.selected(context)?.id
        }
        profiles = loaded.first
        selectedId = loaded.second
    }

    LaunchedEffect(Unit) {
        refresh()
    }

    fun report(text: String, error: Boolean) {
        message = text
        messageIsError = error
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
                val lines = decoded.split(Regex("\\r?\\n"))
                    .map { it.trim() }
                    .filter { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith("//") }
                val invalid = mutableListOf<String>()
                val parsed = withContext(Dispatchers.IO) {
                    val engine = EngineHolder.engine()
                    val result = mutableListOf<String>()
                    for ((index, line) in lines.withIndex()) {
                        if (line.startsWith("meow://", ignoreCase = true)) {
                            invalid += "line ${index + 1}: meow:// is the transport library, not a profile URI"
                        } else if (PROFILE_SCHEMES.none { line.startsWith(it, ignoreCase = true) } &&
                            !line.startsWith("{")
                        ) {
                            invalid += "line ${index + 1}: unsupported scheme"
                        } else {
                            try {
                                result += engine.parseProfileUri(line)
                            } catch (error: Throwable) {
                                invalid += error.message ?: "invalid profile"
                            }
                        }
                    }
                    result
                }
                val added = withContext(Dispatchers.IO) {
                    ProfileStore.addAll(context, parsed)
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
        report("Testing ${profile.name}…", false)
        scope.launch {
            try {
                val latency = withContext(Dispatchers.IO) {
                    EngineHolder.engine().testProfilePing(profile.json)
                }
                withContext(Dispatchers.IO) {
                    ProfileStore.setLatency(context, profile.id, latency.toInt())
                }
                refresh()
                report("${profile.name}: $latency ms.", false)
            } catch (error: Throwable) {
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
                val normalized = withContext(Dispatchers.IO) {
                    EngineHolder.engine().parseProfileUri(json)
                }
                withContext(Dispatchers.IO) {
                    ProfileStore.update(
                        context,
                        profile.id,
                        name.trim().ifEmpty { profile.name },
                        normalized,
                    )
                }
                refresh()
                report("Updated ${name.trim().ifEmpty { profile.name }}.", false)
            } catch (error: Throwable) {
                report("Could not update profile: ${describeThrowable(error)}", true)
            } finally {
                busy = false
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp),
    ) {
        Spacer(Modifier.height(16.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Profiles", fontSize = 26.sp, fontWeight = FontWeight.Bold)
                Text("Batch import and edit on device", fontSize = 12.sp, color = NetRustMuted)
            }
            OutlinedButton(onClick = { showBatch = true }, enabled = !busy) {
                Text("Paste")
            }
            Spacer(Modifier.width(8.dp))
            Button(
                onClick = { importFromClipboard() },
                enabled = !busy,
                colors = ButtonDefaults.buttonColors(containerColor = NetRustBlue),
            ) {
                Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text("Import")
            }
        }
        Text(
            text = "Clipboard or Base64 subscription: ${ltr(PROFILE_SCHEMES.joinToString(" "))}",
            fontSize = 11.sp,
            color = NetRustMuted,
            modifier = Modifier.padding(top = 8.dp),
        )

        message?.let {
            Surface(
                color = if (messageIsError) MaterialTheme.colorScheme.error.copy(alpha = 0.12f)
                else NetRustBlue.copy(alpha = 0.12f),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
            ) {
                Text(
                    text = it,
                    fontSize = 12.sp,
                    color = if (messageIsError) MaterialTheme.colorScheme.error else NetRustBlue,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }

        Spacer(Modifier.height(14.dp))
        if (profiles.isEmpty()) {
            EmptyProfiles()
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(profiles, key = { it.id }) { profile ->
                    ProfileCard(
                        profile = profile,
                        selected = profile.id == selectedId,
                        busy = busy,
                        onSelect = {
                            scope.launch {
                                withContext(Dispatchers.IO) {
                                    ProfileStore.select(context, profile.id)
                                }
                                refresh()
                            }
                        },
                        onPing = { testLatency(profile) },
                        onEdit = { editing = profile },
                        onDelete = {
                            scope.launch {
                                withContext(Dispatchers.IO) {
                                    ProfileStore.remove(context, profile.id)
                                }
                                refresh()
                                report("Removed ${profile.name}.", false)
                            }
                        },
                    )
                }
            }
        }
        Spacer(Modifier.height(12.dp))
    }

    if (showBatch) {
        BatchImportDialog(
            initialText = "",
            busy = busy,
            onDismiss = { showBatch = false },
            onImport = { importText(it) },
        )
    }
    editing?.let { profile ->
        ProfileEditDialog(
            profile = profile,
            onDismiss = { editing = null },
            onSave = { name, json -> saveEdit(profile, name, json) },
        )
    }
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

@Composable
private fun BatchImportDialog(
    initialText: String,
    busy: Boolean,
    onDismiss: () -> Unit,
    onImport: (String) -> Unit,
) {
    var text by remember { mutableStateOf(initialText) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Paste / Batch Import") },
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
private fun EmptyProfiles() {
    Surface(
        color = NetRustSurface,
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("No profiles yet", fontSize = 16.sp, fontWeight = FontWeight.Medium)
            Text(
                text = "Copy a share link or paste a batch, then import.",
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
    onSelect: () -> Unit,
    onPing: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    Surface(
        color = if (selected) NetRustBlue.copy(alpha = 0.10f) else NetRustSurface,
        shape = RoundedCornerShape(18.dp),
        border = if (selected) BorderStroke(1.dp, NetRustBlue.copy(alpha = 0.65f)) else null,
        modifier = Modifier.fillMaxWidth().clickable(onClick = onSelect),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            // Identity row: the name keeps the remaining width so the ACTIVE
            // pill stays on one line, and the subtitle sits directly below it.
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = profile.name,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                if (selected) {
                    Spacer(Modifier.width(8.dp))
                    Surface(color = NetRustBlue, shape = RoundedCornerShape(50)) {
                        Text(
                            text = "ACTIVE",
                            fontSize = 8.sp,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onPrimary,
                            softWrap = false,
                            maxLines = 1,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                }
            }
            Text(
                text = ltr(profileSubtitle(profile)),
                fontSize = 11.sp,
                color = NetRustMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            // Actions row: latency on the left, management icons on the right.
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                LatencyBadge(profile.latencyMs)
                Spacer(Modifier.weight(1f))
                IconButton(onClick = onPing, enabled = !busy) {
                    Icon(Icons.Default.Refresh, contentDescription = "Test latency", tint = NetRustMuted)
                }
                IconButton(onClick = onEdit, enabled = !busy) {
                    Icon(Icons.Default.Edit, contentDescription = "Edit ${profile.name}", tint = NetRustMuted)
                }
                IconButton(onClick = onDelete, enabled = !busy) {
                    Icon(
                        Icons.Default.Delete,
                        contentDescription = "Delete ${profile.name}",
                        tint = NetRustMuted,
                    )
                }
            }
        }
    }
}

@Composable
private fun ProfileEditDialog(
    profile: SavedProfile,
    onDismiss: () -> Unit,
    onSave: (String, String) -> Unit,
) {
    val original = remember(profile.id) { runCatching { JSONObject(profile.json) }.getOrElse { JSONObject() } }
    var name by remember { mutableStateOf(profile.name) }
    var address by remember { mutableStateOf(original.optString("address")) }
    var port by remember { mutableStateOf(original.optInt("port", 0).takeIf { it > 0 }?.toString().orEmpty()) }
    var credential by remember { mutableStateOf(original.optString("credential")) }
    var sni by remember { mutableStateOf(original.optString("sni")) }
    var host by remember { mutableStateOf(original.optString("host")) }
    var path by remember { mutableStateOf(original.optString("path")) }
    var rawMode by remember { mutableStateOf(false) }
    var raw by remember { mutableStateOf(prettyJson(original)) }
    var localError by remember { mutableStateOf<String?>(null) }
    var showCredential by remember { mutableStateOf(false) }

    fun buildJson(): String? {
        if (rawMode) {
            runCatching { JSONObject(raw) }.onFailure {
                localError = "Raw JSON is not valid: ${it.message}"
                return null
            }
            return raw
        }
        val portValue = port.toIntOrNull()
        if (address.isNotBlank() && (portValue == null || portValue !in 1..65535)) {
            localError = "Port must be between 1 and 65535."
            return null
        }
        val edited = JSONObject(original.toString())
            .put("name", name.trim().ifEmpty { profile.name })
        if (address.isNotBlank()) edited.put("address", address.trim())
        if (portValue != null) edited.put("port", portValue)
        edited.put("credential", credential.trim())
        if (sni.isNotBlank()) edited.put("sni", sni.trim())
        if (host.isNotBlank()) edited.put("host", host.trim())
        if (path.isNotBlank()) edited.put("path", path.trim())
        localError = null
        return edited.toString()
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
                    TextButton(onClick = { rawMode = false }) { Text("Fields") }
                    TextButton(onClick = { rawMode = true }) { Text("Raw JSON") }
                }
                if (rawMode) {
                    OutlinedTextField(
                        value = raw,
                        onValueChange = { raw = it },
                        modifier = Modifier.fillMaxWidth().height(240.dp),
                        textStyle = MaterialTheme.typography.bodySmall.copy(textDirection = TextDirection.Ltr),
                    )
                } else {
                    OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("Name") }, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(
                        value = address,
                        onValueChange = { address = it },
                        label = { Text("Address") },
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = port,
                        onValueChange = { port = it.filter(Char::isDigit).take(5) },
                        label = { Text("Port") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = credential,
                        onValueChange = { credential = it },
                        label = { Text("UUID / Password") },
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        visualTransformation = if (showCredential) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        trailingIcon = {
                            TextButton(onClick = { showCredential = !showCredential }) {
                                Text(if (showCredential) "Hide" else "Show", fontSize = 11.sp)
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = sni,
                        onValueChange = { sni = it },
                        label = { Text("SNI") },
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = host,
                        onValueChange = { host = it },
                        label = { Text("Host / WS host") },
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = path,
                        onValueChange = { path = it },
                        label = { Text("Path") },
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                localError?.let { Text(it, color = MaterialTheme.colorScheme.error, fontSize = 12.sp) }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                val json = buildJson() ?: return@TextButton
                onSave(name, json)
            }) { Text("Save") }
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
            text = ltr(latencyMs?.let { "$it ms" } ?: "—"),
            fontSize = 10.sp,
            fontWeight = FontWeight.Medium,
            color = tint,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
        )
    }
}

/** Best-effort "protocol address:port" line; credentials are never shown. */
private fun profileSubtitle(profile: SavedProfile): String = runCatching {
    val json = JSONObject(profile.json)
    val protocol = json.optString("protocol")
    val address = json.optString("address")
    val port = json.optInt("port", 0)
    val endpoint = if (port > 0) "$address:$port" else address
    listOf(protocol.uppercase(), endpoint).filter { it.isNotBlank() }.joinToString("  ")
}.getOrDefault("")
