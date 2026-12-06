package com.netrust.app.ui

import android.util.Base64
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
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
import org.json.JSONArray
import org.json.JSONObject

private val PROFILE_SCHEMES = listOf(
    "vless://", "vmess://", "trojan://", "ss://", "socks5://", "slipstream+ssh://",
    "slipstream://",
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
    var creating by remember { mutableStateOf(false) }
    var groups by remember { mutableStateOf(listOf(DEFAULT_PROFILE_GROUP)) }
    var activeGroup by remember { mutableStateOf(DEFAULT_PROFILE_GROUP) }
    var showNewGroup by remember { mutableStateOf(false) }
    var showRenameGroup by remember { mutableStateOf(false) }
    var showDeleteGroup by remember { mutableStateOf(false) }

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

    fun createProfile(groupName: String, json: String) {
        if (busy) return
        busy = true
        creating = false
        scope.launch {
            try {
                val normalized = withContext(Dispatchers.IO) {
                    EngineHolder.engine().parseProfileUri(json)
                }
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
                report("Created ${saved.name} in ${saved.group}.", false)
            } catch (error: Throwable) {
                report("Could not create profile: ${describeThrowable(error)}", true)
            } finally {
                busy = false
            }
        }
    }

    val visibleProfiles = profiles.filter { it.group.equals(activeGroup, ignoreCase = true) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp),
    ) {
        Spacer(Modifier.height(16.dp))
        Text("Profiles", fontSize = 26.sp, fontWeight = FontWeight.Bold)
        Text(
            "Create, import, and organize profiles by group",
            fontSize = 12.sp,
            color = NetRustMuted,
        )

        Spacer(Modifier.height(12.dp))
        GroupSelector(
            groups = groups,
            activeGroup = activeGroup,
            busy = busy,
            onSelect = { activeGroup = it },
            onNewGroup = { showNewGroup = true },
            onRename = { showRenameGroup = true },
            onDelete = { showDeleteGroup = true },
        )

        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = { creating = true },
                enabled = !busy,
                modifier = Modifier.weight(1f),
                colors = ButtonDefaults.buttonColors(containerColor = NetRustBlue),
            ) {
                Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text("Create Profile", maxLines = 1)
            }
            OutlinedButton(
                onClick = { importFromClipboard() },
                enabled = !busy,
                modifier = Modifier.weight(1f),
            ) {
                Icon(Icons.Default.ContentPaste, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text("Paste Link", maxLines = 1)
            }
        }
        TextButton(onClick = { showBatch = true }, enabled = !busy) {
            Icon(Icons.Default.Link, contentDescription = null, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(4.dp))
            Text("Import URI / batch subscription", fontSize = 12.sp)
        }
        Text(
            text = "Supported links: ${ltr(PROFILE_SCHEMES.joinToString(" "))}",
            fontSize = 11.sp,
            color = NetRustMuted,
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
        if (visibleProfiles.isEmpty()) {
            EmptyProfiles(activeGroup)
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(visibleProfiles, key = { it.id }) { profile ->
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
    val slipstream: Boolean = false,
    val ssh: Boolean = false,
) {
    Vless("VLESS", "Vless", 443, "UUID / ID"),
    Vmess("VMess", "Vmess", 443, "UUID / ID"),
    Trojan("Trojan", "Trojan", 443, "Password"),
    Shadowsocks("Shadowsocks", "Shadowsocks", 443, "Password"),
    Ssh("SSH", "Ssh", 22, "Password", ssh = true),
    Socks5("SOCKS5", "Socks5", 1080, "Password"),
    Http("HTTP", "Http", 8080, "Password"),
    Slipstream("Slipstream", "Slipstream", 53, "Auth token", slipstream = true),
    SlipstreamSsh("Slipstream + SSH", "SlipstreamSsh", 53, "SSH password", slipstream = true, ssh = true),
}

private val EDITOR_PROTOCOLS = EditorProtocol.entries.toList()

/**
 * Recognize every protocol spelling a saved profile may carry.
 *
 * Rust serializes `Protocol` as `Slipstream` / `SlipstreamSsh`, while imports,
 * hand-edited raw JSON, and older builds may use `slipstream`, `Slipstream+SSH`,
 * or `slipstream_ssh`. Folding non-alphanumerics keeps every spelling on the
 * dedicated form instead of silently falling back to VLESS.
 */
private fun parseEditorProtocol(raw: String): EditorProtocol {
    val key = raw.trim().lowercase().filter(Char::isLetterOrDigit)
    return EDITOR_PROTOCOLS.firstOrNull {
        it.json.lowercase().filter(Char::isLetterOrDigit) == key
    } ?: when (key) {
        "slipstream", "slipstreamquic", "quicslipstream" -> EditorProtocol.Slipstream
        "slipstreamssh", "slipstreamandssh" -> EditorProtocol.SlipstreamSsh
        else -> EditorProtocol.Vless
    }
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
private val QUIC_TRANSPORT = TransportOption("QUIC", "quic")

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

private fun validateTunnelDomain(value: String): String? {
    val domain = value.trim().trimEnd('.')
    if (domain.isEmpty()) return "Tunnel domain is required."
    if (domain.length > 253) return "Tunnel domain is too long."
    if (domain.split('.').any { label ->
            label.isEmpty() || label.length > 63 ||
                !label.all { it.code < 128 && (it.isLetterOrDigit() || it == '-' || it == '_') }
        }
    ) {
        return "Tunnel domain must contain DNS labels made of letters, digits, - or _."
    }
    return null
}

private fun isIpv4Literal(host: String): Boolean {
    val parts = host.split('.')
    if (parts.size != 4) return false
    return parts.all { part ->
        part.isNotEmpty() && part.length <= 3 && part.all(Char::isDigit) &&
            (part.toIntOrNull() ?: -1) in 0..255
    }
}

private fun isIpv6Literal(host: String): Boolean {
    if (host.isEmpty()) return false
    if (host.any { it != ':' && it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) {
        return false
    }
    if (host.contains(":::")) return false
    val doubleColon = host.indexOf("::")
    if (doubleColon >= 0 && doubleColon != host.lastIndexOf("::")) return false
    val groups = host.split(':')
    if (groups.any { it.length > 4 }) return false
    return if (doubleColon >= 0) {
        groups.count { it.isNotEmpty() } <= 7
    } else {
        groups.size == 8 && groups.none { it.isEmpty() }
    }
}

private fun resolverDraft(value: String): List<String> =
    value.split(Regex("[,\\s;]+")).filter { it.isNotBlank() }

private fun parseResolverDraft(value: String): Pair<List<String>, String?> {
    val resolvers = resolverDraft(value)
    for (resolver in resolvers) {
        if (resolver.contains("://") || resolver.contains('/')) {
            return emptyList<String>() to "DNS resolvers must be ip:port entries, not URLs."
        }
        if (!resolver.matches(Regex("[0-9A-Fa-f:.\\[\\]]+"))) {
            return emptyList<String>() to "Invalid DNS resolver $resolver; expected ip:port."
        }
        val host: String
        val portText: String?
        if (resolver.startsWith("[")) {
            val close = resolver.indexOf(']')
            if (close <= 1 || resolver.indexOf('[', 1) >= 0) {
                return emptyList<String>() to "Invalid DNS resolver $resolver; expected ip:port."
            }
            host = resolver.substring(1, close)
            val rest = resolver.substring(close + 1)
            if (rest.isEmpty()) {
                return emptyList<String>() to "Bracketed IPv6 resolvers need a port, e.g. [::1]:53."
            }
            if (!rest.startsWith(":")) {
                return emptyList<String>() to "Invalid DNS resolver $resolver; expected ip:port."
            }
            portText = rest.drop(1)
        } else {
            if (resolver.contains(']')) {
                return emptyList<String>() to "Invalid DNS resolver $resolver; expected ip:port."
            }
            if (resolver.count { it == ':' } == 1) {
                host = resolver.substringBeforeLast(':')
                portText = resolver.substringAfterLast(':')
            } else {
                host = resolver
                portText = null
            }
        }
        if (!isIpv4Literal(host) && !isIpv6Literal(host)) {
            return emptyList<String>() to "Invalid DNS resolver $resolver; expected an IP address."
        }
        if (portText != null) {
            val port = portText.toIntOrNull()
            if (port == null || port !in 1..65535) {
                return emptyList<String>() to
                    "Invalid DNS resolver $resolver; expected a port in 1..65535."
            }
        }
    }
    return resolvers to null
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
    var xhttpMode by mutableStateOf("auto")
    var xhttpExtra by mutableStateOf("")
    var allowInsecure by mutableStateOf(false)
    var slipDomain by mutableStateOf("")
    var slipResolvers by mutableStateOf("")
    var slipCongestion by mutableStateOf("bbr")
    var slipKeepAlive by mutableStateOf("50")
    var slipMtuAuto by mutableStateOf(true)
    var slipMtu by mutableStateOf("1200")
    var slipDisableGso by mutableStateOf(true)
    var slipAuthoritative by mutableStateOf(false)
    var slipCertPin by mutableStateOf("")
    var slipSocksUsername by mutableStateOf("")
    var slipSocksPassword by mutableStateOf("")
    var ssMethod by mutableStateOf(SHADOWSOCKS_METHODS[1])
    var error by mutableStateOf<String?>(null)

    init {
        original?.let { hydrate(it) }
    }

    /** Load a saved profile (or a raw-JSON draft) into the shared fields. */
    fun hydrate(root: JSONObject) {
        val rawProtocol = root.stringValue("protocol")
        protocol = parseEditorProtocol(rawProtocol)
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
        transport = when {
            rawTransport.equals(QUIC_TRANSPORT.json, ignoreCase = true) && protocol.slipstream ->
                QUIC_TRANSPORT
            knownTransport != null -> knownTransport
            else -> TRANSPORT_OPTIONS[0]
        }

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
        xhttpMode = normalizeXhttpMode(root.stringValue("xhttp_mode"))
        xhttpExtra = root.stringValue("xhttp_extra")
        allowInsecure = root.optBoolean("allow_insecure", false)

        slipDomain = root.stringValue("slipstream_domain")
        slipResolvers = root.stringArray("slipstream_resolvers").joinToString(", ")
        slipCongestion = root.stringValue("slipstream_congestion").lowercase().ifBlank { "bbr" }
        slipKeepAlive = root.optLong("slipstream_keep_alive_ms", 50L).toString()
        slipMtuAuto = !root.has("mtu") || root.isNull("mtu")
        slipMtu = if (slipMtuAuto) "1200" else root.optInt("mtu", 1200).toString()
        slipDisableGso = root.optBoolean("slipstream_disable_gso", true)
        slipAuthoritative = root.optBoolean("slipstream_authoritative", false)
        slipCertPin = root.stringValue("slipstream_cert_pin")
        slipSocksUsername = root.stringValue("slipstream_socks_username")
        slipSocksPassword = root.stringValue("slipstream_socks_password")

        if (protocol == EditorProtocol.Shadowsocks) {
            val method = root.stringValue("username")
            ssMethod = SHADOWSOCKS_METHODS.firstOrNull {
                it.equals(method, ignoreCase = true)
            } ?: method.ifBlank { SHADOWSOCKS_METHODS[1] }
        }
        if (protocol.slipstream) {
            transport = QUIC_TRANSPORT
            security = SECURITY_OPTIONS[0]
            allowInsecure = true
        }
        error = null
    }

    fun selectProtocol(next: EditorProtocol) {
        if (next == protocol) return
        val previous = protocol
        if (port.isBlank() || port == protocol.defaultPort.toString()) {
            port = next.defaultPort.toString()
        }
        if (next.slipstream) {
            transport = QUIC_TRANSPORT
            security = SECURITY_OPTIONS[0]
            allowInsecure = true
        } else {
            if (previous.slipstream) allowInsecure = false
            if (transport.json == QUIC_TRANSPORT.json) transport = TRANSPORT_OPTIONS[0]
            if (next == EditorProtocol.Trojan &&
                transport.json != "Tcp" && transport.json != "Xhttp"
            ) {
                transport = TRANSPORT_OPTIONS[0]
            }
            if (next == EditorProtocol.Trojan) security = SECURITY_OPTIONS[1]
            if (next == EditorProtocol.Shadowsocks) security = SECURITY_OPTIONS[0]
        }
        protocol = next
        error = null
    }

    fun transportChoices(): List<TransportOption> =
        if (protocol == EditorProtocol.Trojan) {
            TRANSPORT_OPTIONS.filter { it.json == "Tcp" || it.json == "Xhttp" }
        } else {
            TRANSPORT_OPTIONS
        }

    fun effectiveTransport(): String = when {
        protocol.slipstream -> QUIC_TRANSPORT.json
        protocol.ssh || protocol == EditorProtocol.Shadowsocks -> "Tcp"
        protocol == EditorProtocol.Socks5 || protocol == EditorProtocol.Http -> "Tcp"
        protocol == EditorProtocol.Trojan ->
            if (transport.json == "Xhttp") "Xhttp" else "Tcp"
        else -> transport.json
    }

    fun effectiveSecurity(): String = when {
        protocol.slipstream || protocol.ssh || protocol == EditorProtocol.Shadowsocks ||
            protocol == EditorProtocol.Socks5 || protocol == EditorProtocol.Http -> "None"
        protocol == EditorProtocol.Trojan ->
            if (transport.json == "Xhttp") security.json else "Tls"
        else -> security.json
    }

    fun showsTransportSecurity(): Boolean =
        !protocol.slipstream && !protocol.ssh &&
            protocol != EditorProtocol.Shadowsocks &&
            protocol != EditorProtocol.Socks5 &&
            protocol != EditorProtocol.Http

    fun showsTlsFields(): Boolean =
        !protocol.slipstream && !protocol.ssh &&
            protocol != EditorProtocol.Shadowsocks &&
            protocol != EditorProtocol.Socks5 &&
            protocol != EditorProtocol.Http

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
        if (protocol.slipstream) {
            validateTunnelDomain(slipDomain)?.let { return it }
            parseResolverDraft(slipResolvers).second?.let { return it }
            val keepAlive = slipKeepAlive.toLongOrNull() ?: 0L
            if (keepAlive !in 10L..10_000L) {
                return "Keep-alive must be between 10 and 10000 ms."
            }
            if (!slipMtuAuto) {
                val mtu = slipMtu.toIntOrNull()
                if (mtu == null || mtu !in 512..1400) {
                    return "MTU must be between 512 and 1400, or enable Auto."
                }
            }
            if (slipSocksUsername.trim().isEmpty() && slipSocksPassword.isNotEmpty()) {
                return "SOCKS5 password needs a username."
            }
            if (slipCongestion !in listOf("bbr", "cubic", "dcubic")) {
                return "Congestion control must be BBR, Cubic, or DCubic."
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
        root.put("transport", effectiveTransport())
        root.put("security", effectiveSecurity())
        root.put(
            "allow_insecure",
            when {
                protocol.slipstream -> true
                showsTlsFields() -> allowInsecure
                else -> root.optBoolean("allow_insecure", false)
            },
        )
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
        if (showsTlsFields()) {
            root.put("sni", sni.trim())
            root.put("host", host.trim())
            root.put("path", path.trim())
        }
        if (effectiveTransport() == "Xhttp") {
            root.put("xhttp_mode", normalizeXhttpMode(xhttpMode))
            root.put("xhttp_extra", xhttpExtra.trim())
        }
        if (protocol.slipstream) {
            // The QUIC handshake uses this name when it is set; blank means
            // the tunnel domain. Keep it beside the other Slipstream fields.
            root.put("sni", sni.trim())
            val resolverList = resolverDraft(slipResolvers)
            val keepAlive = slipKeepAlive.toLongOrNull() ?: 50L
            val mtu = if (slipMtuAuto) {
                JSONObject.NULL
            } else {
                slipMtu.toIntOrNull() ?: 1200
            }
            root.put("slipstream_domain", slipDomain.trim().trimEnd('.'))
            root.put(
                "slipstream_resolvers",
                JSONArray().apply { resolverList.forEach { put(it) } },
            )
            root.put("slipstream_congestion", slipCongestion)
            root.put("slipstream_keep_alive_ms", keepAlive)
            root.put("slipstream_authoritative", slipAuthoritative)
            root.put("slipstream_cert_pin", slipCertPin.trim())
            root.put("slipstream_socks_username", slipSocksUsername.trim())
            root.put("slipstream_socks_password", slipSocksPassword)
            root.put("slipstream_disable_gso", slipDisableGso)
            root.put("mtu", mtu)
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
        .put("allow_insecure", false)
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
        .put("mux_enabled", false)
        .put("mux_concurrency", 8)
        .put("slipstream_domain", "")
        .put("slipstream_resolvers", JSONArray())
        .put("slipstream_congestion", "bbr")
        .put("slipstream_keep_alive_ms", 50L)
        .put("slipstream_authoritative", false)
        .put("slipstream_cert_pin", "")
        .put("slipstream_socks_username", "")
        .put("slipstream_socks_password", "")
        .put("slipstream_disable_gso", true)
        .put("mtu", JSONObject.NULL)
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
            if (form.protocol == EditorProtocol.SlipstreamSsh) {
                SecretField(
                    label = "Outer auth token (optional)",
                    value = form.credential,
                    show = showSecrets,
                    onToggle = { showSecrets = !showSecrets },
                    onValueChange = { form.credential = it },
                )
            }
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

    if (form.protocol.slipstream) {
        Text(
            "SLIPSTREAM",
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            color = NetRustMuted,
        )
        Text(
            "QUIC transport and TLS are fixed; the QUIC handshake owns the tunnel.",
            fontSize = 11.sp,
            color = NetRustMuted,
        )
        OutlinedTextField(
            value = form.slipDomain,
            onValueChange = { form.slipDomain = it },
            label = { Text("Tunnel domain") },
            placeholder = { Text("t.example.com") },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = form.sni,
            onValueChange = { form.sni = it },
            label = { Text("SNI / QUIC server name (optional)") },
            placeholder = { Text("tunnel.example.com") },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = form.slipResolvers,
            onValueChange = { form.slipResolvers = it },
            label = { Text("DNS resolvers") },
            placeholder = { Text("1.1.1.1:53, 8.8.8.8:53") },
            minLines = 2,
            textStyle = MaterialTheme.typography.bodySmall.copy(textDirection = TextDirection.Ltr),
            modifier = Modifier.fillMaxWidth(),
        )
        ChoicePicker(
            label = "Congestion",
            selected = form.slipCongestion.uppercase(),
            options = listOf("BBR", "Cubic", "DCubic"),
        ) { form.slipCongestion = it.lowercase() }
        OutlinedTextField(
            value = form.slipKeepAlive,
            onValueChange = { form.slipKeepAlive = it.filter(Char::isDigit).take(5) },
            label = { Text("Keep-alive (ms)") },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        ToggleRow(
            title = "MTU",
            detail = if (form.slipMtuAuto) {
                "Auto (1200, capped by the tunnel domain)"
            } else {
                "Manual 512–1400"
            },
            checked = form.slipMtuAuto,
            onCheckedChange = { form.slipMtuAuto = it },
        )
        if (!form.slipMtuAuto) {
            OutlinedTextField(
                value = form.slipMtu,
                onValueChange = { form.slipMtu = it.filter(Char::isDigit).take(4) },
                label = { Text("MTU value") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        ToggleRow(
            title = "Disable UDP GSO",
            detail = "Useful when the resolver or device mishandles GSO",
            checked = form.slipDisableGso,
            onCheckedChange = { form.slipDisableGso = it },
        )
        ToggleRow(
            title = "Authoritative tunnel",
            detail = "Send DNS-framed packets straight to the server",
            checked = form.slipAuthoritative,
            onCheckedChange = { form.slipAuthoritative = it },
        )
        OutlinedTextField(
            value = form.slipCertPin,
            onValueChange = { form.slipCertPin = it },
            label = { Text("Certificate / SPKI pin (optional)") },
            placeholder = { Text("sha256:<hex or base64 digest>") },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = form.slipSocksUsername,
            onValueChange = { form.slipSocksUsername = it },
            label = { Text("SOCKS5 username (optional)") },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
            modifier = Modifier.fillMaxWidth(),
        )
        SecretField(
            label = "SOCKS5 password",
            value = form.slipSocksPassword,
            show = showSecrets,
            onToggle = { showSecrets = !showSecrets },
            onValueChange = { form.slipSocksPassword = it },
        )
    }

    if (form.showsTransportSecurity()) {
        val transportChoices = form.transportChoices()
        ChoicePicker(
            label = "Transport",
            selected = form.transport.label,
            options = transportChoices.map { it.label },
        ) { selected ->
            transportChoices.firstOrNull { it.label == selected }?.let { form.transport = it }
        }
        if (form.protocol != EditorProtocol.Trojan || form.transport.json == "Xhttp") {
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
        OutlinedTextField(
            value = form.host,
            onValueChange = { form.host = it },
            label = { Text("Host / WS host (optional)") },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = form.path,
            onValueChange = { form.path = it },
            label = { Text("Path (optional)") },
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
            modifier = Modifier.fillMaxWidth(),
        )
        if (form.effectiveTransport() == "Xhttp") {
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
        ToggleRow(
            title = "Allow insecure TLS",
            detail = "Skip certificate and hostname verification",
            checked = form.allowInsecure,
            onCheckedChange = { form.allowInsecure = it },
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
private fun GroupSelector(
    groups: List<String>,
    activeGroup: String,
    busy: Boolean,
    onSelect: (String) -> Unit,
    onNewGroup: () -> Unit,
    onRename: () -> Unit,
    onDelete: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            groups.forEach { group ->
                val selected = group.equals(activeGroup, ignoreCase = true)
                Surface(
                    color = if (selected) NetRustBlue else NetRustSurface,
                    shape = RoundedCornerShape(50),
                    border = if (selected) null else BorderStroke(1.dp, NetRustMuted.copy(alpha = 0.35f)),
                    modifier = Modifier.clickable(enabled = !busy) { onSelect(group) },
                ) {
                    Text(
                        text = ltr(group),
                        fontSize = 11.sp,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                        color = if (selected) MaterialTheme.colorScheme.onPrimary else NetRustMuted,
                        maxLines = 1,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    )
                }
            }
            OutlinedButton(onClick = onNewGroup, enabled = !busy) {
                Icon(Icons.Default.CreateNewFolder, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("New Group", maxLines = 1)
            }
        }
        if (!activeGroup.equals(DEFAULT_PROFILE_GROUP, ignoreCase = true)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Group actions", fontSize = 10.sp, color = NetRustMuted)
                TextButton(onClick = onRename, enabled = !busy) {
                    Icon(Icons.Default.Edit, contentDescription = null, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(2.dp))
                    Text("Rename", fontSize = 11.sp)
                }
                TextButton(onClick = onDelete, enabled = !busy) {
                    Icon(Icons.Default.Delete, contentDescription = null, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(2.dp))
                    Text("Delete", fontSize = 11.sp)
                }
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
                val flag = countryFlagEmoji(profile.countryCode)
                Text(
                    text = if (flag.isEmpty()) profile.name else "$flag ${profile.name}",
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
    groups: List<String>,
    onDismiss: () -> Unit,
    onSave: (String, String) -> Unit,
) {
    val original = remember(profile.id) {
        runCatching { JSONObject(profile.json) }.getOrElse { JSONObject() }
    }
    val form = remember(profile.id) {
        ProfileFormState(original, profile.name, profile.group)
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
    val protocol = parseEditorProtocol(json.optString("protocol")).label.uppercase()
    val transport = when (json.optString("transport")) {
        "Tcp" -> "TCP"
        "Ws" -> "WS"
        "Grpc" -> "gRPC"
        "Http2" -> "HTTP/2"
        "Xhttp" -> "XHTTP"
        "quic" -> "QUIC"
        else -> ""
    }
    val address = json.optString("address")
    val port = json.optInt("port", 0)
    val endpoint = if (port > 0) "$address:$port" else address
    listOf(protocol, transport, endpoint)
        .filter { it.isNotBlank() }
        .joinToString("  ")
}.getOrDefault("")
