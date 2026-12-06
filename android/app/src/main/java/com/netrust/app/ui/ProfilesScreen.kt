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
        ProfileEditDialog(
            profile = profile,
            onDismiss = { editing = null },
            onSave = { name, json -> saveEdit(profile, name, json) },
        )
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

private fun parseResolverDraft(value: String): Pair<List<String>, String?> {
    val resolvers = value.split(Regex("[,\\s;]+")).filter { it.isNotBlank() }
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

@Composable
private fun CreateProfileDialog(
    initialGroup: String,
    groups: List<String>,
    busy: Boolean,
    onDismiss: () -> Unit,
    onCreate: (String, String) -> Unit,
) {
    var protocol by remember { mutableStateOf(EditorProtocol.Vless) }
    var name by remember { mutableStateOf("") }
    var group by remember { mutableStateOf(initialGroup) }
    var address by remember { mutableStateOf("") }
    var port by remember { mutableStateOf(EditorProtocol.Vless.defaultPort.toString()) }
    var credential by remember { mutableStateOf("") }
    var proxyUsername by remember { mutableStateOf("") }
    var sshUsername by remember { mutableStateOf("") }
    var sshPassword by remember { mutableStateOf("") }
    var sshKeyPath by remember { mutableStateOf("") }
    var sshKeyPassphrase by remember { mutableStateOf("") }
    var transport by remember { mutableStateOf(TRANSPORT_OPTIONS[0]) }
    var security by remember { mutableStateOf(SECURITY_OPTIONS[0]) }
    var sni by remember { mutableStateOf("") }
    var host by remember { mutableStateOf("") }
    var path by remember { mutableStateOf("") }
    var xhttpMode by remember { mutableStateOf("auto") }
    var xhttpExtra by remember { mutableStateOf("") }
    var allowInsecure by remember { mutableStateOf(false) }
    var slipDomain by remember { mutableStateOf("") }
    var slipResolvers by remember { mutableStateOf("") }
    var slipCongestion by remember { mutableStateOf("bbr") }
    var slipKeepAlive by remember { mutableStateOf("50") }
    var slipMtuAuto by remember { mutableStateOf(true) }
    var slipMtu by remember { mutableStateOf("1200") }
    var slipDisableGso by remember { mutableStateOf(true) }
    var slipAuthoritative by remember { mutableStateOf(false) }
    var slipSocksUsername by remember { mutableStateOf("") }
    var slipSocksPassword by remember { mutableStateOf("") }
    var ssMethod by remember { mutableStateOf(SHADOWSOCKS_METHODS[1]) }
    var showSecrets by remember { mutableStateOf(false) }
    var showGroupMenu by remember { mutableStateOf(false) }
    var localError by remember { mutableStateOf<String?>(null) }

    fun selectProtocol(next: EditorProtocol) {
        if (port.isBlank() || port == protocol.defaultPort.toString()) {
            port = next.defaultPort.toString()
        }
        if (next.slipstream) {
            transport = QUIC_TRANSPORT
            security = SECURITY_OPTIONS[0]
            allowInsecure = true
        } else {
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
    }

    fun buildJson(): String? {
        localError = null
        val endpoint = address.trim()
        val portValue = port.toIntOrNull()
        if (endpoint.isEmpty()) {
            localError = "Server address is required."
            return null
        }
        if (portValue == null || portValue !in 1..65535) {
            localError = "Port must be between 1 and 65535."
            return null
        }
        val normalizedGroup = normalizeGroupName(group)
        val resolvedName = name.trim().ifEmpty { "${protocol.label} | $endpoint" }
        val isSlip = protocol.slipstream
        val isSsh = protocol.ssh
        var resolverList = emptyList<String>()
        var keepAlive = 50L
        var mtuValue: Any = JSONObject.NULL

        if (protocol == EditorProtocol.Vless || protocol == EditorProtocol.Vmess) {
            if (credential.trim().isEmpty()) {
                localError = "${protocol.credentialLabel} is required."
                return null
            }
        }
        if (protocol == EditorProtocol.Trojan && credential.trim().isEmpty()) {
            localError = "Trojan password is required."
            return null
        }
        if (protocol == EditorProtocol.Shadowsocks) {
            if (credential.isEmpty()) {
                localError = "Shadowsocks password is required."
                return null
            }
            if (SHADOWSOCKS_METHODS.none { it == ssMethod }) {
                localError = "Choose a supported Shadowsocks AEAD cipher."
                return null
            }
        }
        if (isSsh) {
            if (sshUsername.trim().isEmpty()) {
                localError = "SSH username is required."
                return null
            }
            if (sshPassword.isEmpty() && sshKeyPath.trim().isEmpty()) {
                localError = "SSH password or private key path is required."
                return null
            }
        }
        if (isSlip) {
            validateTunnelDomain(slipDomain)?.let {
                localError = it
                return null
            }
            val parsedResolvers = parseResolverDraft(slipResolvers)
            parsedResolvers.second?.let {
                localError = it
                return null
            }
            resolverList = parsedResolvers.first
            keepAlive = slipKeepAlive.toLongOrNull() ?: 0L
            if (keepAlive !in 10L..10_000L) {
                localError = "Keep-alive must be between 10 and 10000 ms."
                return null
            }
            if (!slipMtuAuto) {
                val mtu = slipMtu.toIntOrNull()
                if (mtu == null || mtu !in 512..1400) {
                    localError = "MTU must be between 512 and 1400, or enable Auto."
                    return null
                }
                mtuValue = mtu
            }
            if (slipSocksUsername.trim().isEmpty() && slipSocksPassword.isNotEmpty()) {
                localError = "SOCKS5 password needs a username."
                return null
            }
            if (slipCongestion !in listOf("bbr", "cubic", "dcubic")) {
                localError = "Congestion control must be BBR, Cubic, or DCubic."
                return null
            }
        }

        val effectiveTransport = when {
            isSlip -> QUIC_TRANSPORT.json
            isSsh || protocol == EditorProtocol.Shadowsocks -> "Tcp"
            protocol == EditorProtocol.Socks5 || protocol == EditorProtocol.Http -> "Tcp"
            protocol == EditorProtocol.Trojan ->
                if (transport.json == "Xhttp") "Xhttp" else "Tcp"
            else -> transport.json
        }
        val effectiveSecurity = when {
            isSlip || isSsh || protocol == EditorProtocol.Shadowsocks ||
                protocol == EditorProtocol.Socks5 || protocol == EditorProtocol.Http -> "None"
            protocol == EditorProtocol.Trojan ->
                if (transport.json == "Xhttp") security.json else "Tls"
            else -> security.json
        }
        if (effectiveTransport == "Xhttp") {
            if (xhttpMode !in listOf("auto", "packet-up", "stream-one", "stream-up")) {
                localError = "XHTTP mode must be auto, packet-up, stream-one, or stream-up."
                return null
            }
            if (xhttpExtra.isNotBlank()) {
                val parsed = runCatching { JSONObject(xhttpExtra) }.getOrNull()
                if (parsed == null) {
                    localError = "XHTTP extra must be a JSON object."
                    return null
                }
            }
        }
        val sshToken = if (isSsh) sshPassword else ""
        val sshUser = if (isSsh) sshUsername.trim() else ""
        val legacyUser = when {
            protocol == EditorProtocol.Shadowsocks -> ssMethod
            protocol == EditorProtocol.Socks5 || protocol == EditorProtocol.Http -> proxyUsername.trim()
            else -> sshUser
        }
        val legacyCredential = when {
            protocol == EditorProtocol.Shadowsocks ||
                protocol == EditorProtocol.Vless ||
                protocol == EditorProtocol.Vmess ||
                protocol == EditorProtocol.Trojan -> credential
            isSsh -> sshToken
            else -> credential
        }

        val root = JSONObject()
            .put("id", 0L)
            .put("name", resolvedName)
            .put("group", if (normalizedGroup == DEFAULT_PROFILE_GROUP) JSONObject.NULL else normalizedGroup)
            .put("protocol", protocol.json)
            .put("address", endpoint)
            .put("port", portValue)
            .put("credential", legacyCredential)
            .put("username", legacyUser)
            .put("ssh_username", sshUser)
            .put("ssh_password", sshToken)
            .put("ssh_private_key_path", if (isSsh) sshKeyPath.trim() else "")
            .put("ssh_key_passphrase", if (isSsh) sshKeyPassphrase else "")
            .put("transport", effectiveTransport)
            .put("security", effectiveSecurity)
            .put("allow_insecure", if (isSlip) true else allowInsecure)
            .put("sni", sni.trim())
            .put("fingerprint", "")
            .put("reality_public_key", "")
            .put("reality_short_id", "")
            .put("reality_spider_x", "")
            .put("path", path.trim())
            .put("host", host.trim())
            .put("xhttp_mode", if (effectiveTransport == "Xhttp") xhttpMode else "auto")
            .put("xhttp_extra", if (effectiveTransport == "Xhttp") xhttpExtra.trim() else "")
            .put("grpc_authority", "")
            .put("grpc_mode", "")
            .put("flow", "")
            .put("alpn", "")
            .put("custom_payload", "")
            .put("mux_enabled", false)
            .put("mux_concurrency", 8)
            .put("slipstream_domain", if (isSlip) slipDomain.trim().trimEnd('.') else "")
            .put("slipstream_resolvers", JSONArray().apply { resolverList.forEach { put(it) } })
            .put("slipstream_congestion", if (isSlip) slipCongestion else "bbr")
            .put("slipstream_keep_alive_ms", if (isSlip) keepAlive else 50L)
            .put("slipstream_authoritative", if (isSlip) slipAuthoritative else false)
            .put("slipstream_cert_pin", "")
            .put("slipstream_socks_username", if (isSlip) slipSocksUsername.trim() else "")
            .put("slipstream_socks_password", if (isSlip) slipSocksPassword else "")
            .put("slipstream_disable_gso", if (isSlip) slipDisableGso else true)
            .put("mtu", mtuValue)
        return root.toString()
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Create profile") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()).imePadding().padding(top = 4.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                ChoicePicker(
                    label = "Protocol",
                    selected = protocol.label,
                    options = EDITOR_PROTOCOLS.map { it.label },
                ) { selected ->
                    EDITOR_PROTOCOLS.firstOrNull { it.label == selected }?.let(::selectProtocol)
                }
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Profile name") },
                    placeholder = { Text("${protocol.label} | address") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = group,
                        onValueChange = { group = it },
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
                                        group = option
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
                    value = address,
                    onValueChange = { address = it },
                    label = { Text("Server address") },
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = port,
                    onValueChange = { port = it.filter(Char::isDigit).take(5) },
                    label = { Text("Port") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth(),
                )

                if (protocol == EditorProtocol.Shadowsocks) {
                    ChoicePicker(
                        label = "Cipher",
                        selected = ssMethod,
                        options = SHADOWSOCKS_METHODS,
                    ) { ssMethod = it }
                    OutlinedTextField(
                        value = credential,
                        onValueChange = { credential = it },
                        label = { Text("Password") },
                        singleLine = true,
                        visualTransformation = if (showSecrets) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            TextButton(onClick = { showSecrets = !showSecrets }) {
                                Text(if (showSecrets) "Hide" else "Show", fontSize = 11.sp)
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                } else if (protocol == EditorProtocol.Socks5 || protocol == EditorProtocol.Http) {
                    OutlinedTextField(
                        value = proxyUsername,
                        onValueChange = { proxyUsername = it },
                        label = { Text("Username (optional)") },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = credential,
                        onValueChange = { credential = it },
                        label = { Text("Password (optional)") },
                        singleLine = true,
                        visualTransformation = if (showSecrets) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            TextButton(onClick = { showSecrets = !showSecrets }) {
                                Text(if (showSecrets) "Hide" else "Show", fontSize = 11.sp)
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                } else if (!protocol.ssh) {
                    OutlinedTextField(
                        value = credential,
                        onValueChange = { credential = it },
                        label = { Text(protocol.credentialLabel) },
                        singleLine = true,
                        visualTransformation = if (showSecrets) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            TextButton(onClick = { showSecrets = !showSecrets }) {
                                Text(if (showSecrets) "Hide" else "Show", fontSize = 11.sp)
                            }
                        },
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                if (protocol.ssh) {
                    Text("SSH", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = NetRustMuted)
                    OutlinedTextField(
                        value = sshUsername,
                        onValueChange = { sshUsername = it },
                        label = { Text("SSH username") },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = sshPassword,
                        onValueChange = { sshPassword = it },
                        label = { Text("SSH password") },
                        singleLine = true,
                        visualTransformation = if (showSecrets) VisualTransformation.None else PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = sshKeyPath,
                        onValueChange = { sshKeyPath = it },
                        label = { Text("Private key path (optional)") },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = sshKeyPassphrase,
                        onValueChange = { sshKeyPassphrase = it },
                        label = { Text("Key passphrase (optional)") },
                        singleLine = true,
                        visualTransformation = if (showSecrets) VisualTransformation.None else PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                if (protocol.slipstream) {
                    Text(
                        "SLIPSTREAM",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color = NetRustMuted,
                    )
                    OutlinedTextField(
                        value = slipDomain,
                        onValueChange = { slipDomain = it },
                        label = { Text("Tunnel domain") },
                        placeholder = { Text("t.example.com") },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = slipResolvers,
                        onValueChange = { slipResolvers = it },
                        label = { Text("DNS resolvers") },
                        placeholder = { Text("1.1.1.1:53, 8.8.8.8:53") },
                        minLines = 2,
                        textStyle = MaterialTheme.typography.bodySmall.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    ChoicePicker(
                        label = "Congestion",
                        selected = slipCongestion.uppercase(),
                        options = listOf("BBR", "Cubic", "DCubic"),
                    ) { slipCongestion = it.lowercase() }
                    OutlinedTextField(
                        value = slipKeepAlive,
                        onValueChange = { slipKeepAlive = it.filter(Char::isDigit).take(5) },
                        label = { Text("Keep-alive (ms)") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    ToggleRow(
                        title = "MTU",
                        detail = if (slipMtuAuto) "Auto (1200, capped by the tunnel domain)" else "Manual 512–1400",
                        checked = slipMtuAuto,
                        onCheckedChange = { slipMtuAuto = it },
                    )
                    if (!slipMtuAuto) {
                        OutlinedTextField(
                            value = slipMtu,
                            onValueChange = { slipMtu = it.filter(Char::isDigit).take(4) },
                            label = { Text("MTU value") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    ToggleRow(
                        title = "Disable UDP GSO",
                        detail = "Useful when the resolver or device mishandles GSO",
                        checked = slipDisableGso,
                        onCheckedChange = { slipDisableGso = it },
                    )
                    ToggleRow(
                        title = "Authoritative tunnel",
                        detail = "Send DNS-framed packets straight to the server",
                        checked = slipAuthoritative,
                        onCheckedChange = { slipAuthoritative = it },
                    )
                    OutlinedTextField(
                        value = slipSocksUsername,
                        onValueChange = { slipSocksUsername = it },
                        label = { Text("SOCKS5 username (optional)") },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = slipSocksPassword,
                        onValueChange = { slipSocksPassword = it },
                        label = { Text("SOCKS5 password") },
                        singleLine = true,
                        visualTransformation = if (showSecrets) VisualTransformation.None else PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                if (!protocol.slipstream && !protocol.ssh &&
                    protocol != EditorProtocol.Shadowsocks
                ) {
                    if (protocol != EditorProtocol.Socks5 &&
                        protocol != EditorProtocol.Http
                    ) {
                        val transportChoices = if (protocol == EditorProtocol.Trojan) {
                            TRANSPORT_OPTIONS.filter { it.json == "Tcp" || it.json == "Xhttp" }
                        } else {
                            TRANSPORT_OPTIONS
                        }
                        ChoicePicker(
                            label = "Transport",
                            selected = transport.label,
                            options = transportChoices.map { it.label },
                        ) { selected ->
                            transportChoices.firstOrNull { it.label == selected }?.let { transport = it }
                        }
                        if (protocol != EditorProtocol.Trojan || transport.json == "Xhttp") {
                            ChoicePicker(
                                label = "Security",
                                selected = security.label,
                                options = SECURITY_OPTIONS.map { it.label },
                            ) { selected ->
                                SECURITY_OPTIONS.firstOrNull { it.label == selected }?.let { security = it }
                            }
                        }
                    }
                    OutlinedTextField(
                        value = sni,
                        onValueChange = { sni = it },
                        label = { Text("SNI (optional)") },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = host,
                        onValueChange = { host = it },
                        label = { Text("Host / WS host (optional)") },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = path,
                        onValueChange = { path = it },
                        label = { Text("Path (optional)") },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (transport.json == "Xhttp") {
                        ChoicePicker(
                            label = "XHTTP mode",
                            selected = xhttpMode,
                            options = listOf("auto", "packet-up", "stream-one", "stream-up"),
                        ) { selected -> xhttpMode = selected }
                        OutlinedTextField(
                            value = xhttpExtra,
                            onValueChange = { xhttpExtra = it },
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
                        checked = allowInsecure,
                        onCheckedChange = { allowInsecure = it },
                    )
                }
                localError?.let { Text(it, color = MaterialTheme.colorScheme.error, fontSize = 12.sp) }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val json = buildJson() ?: return@TextButton
                    onCreate(normalizeGroupName(group), json)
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
    onDismiss: () -> Unit,
    onSave: (String, String) -> Unit,
) {
    val original = remember(profile.id) { runCatching { JSONObject(profile.json) }.getOrElse { JSONObject() } }
    var name by remember { mutableStateOf(profile.name) }
    var group by remember { mutableStateOf(profile.group) }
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
        val normalizedGroup = normalizeGroupName(group)
        val edited = JSONObject(original.toString())
            .put("name", name.trim().ifEmpty { profile.name })
            .put(
                "group",
                if (normalizedGroup == DEFAULT_PROFILE_GROUP) JSONObject.NULL else normalizedGroup,
            )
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
                        value = group,
                        onValueChange = { group = it },
                        label = { Text("Group") },
                        placeholder = { Text(DEFAULT_PROFILE_GROUP) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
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
    listOf(protocol.uppercase(), transport, endpoint)
        .filter { it.isNotBlank() }
        .joinToString("  ")
}.getOrDefault("")
