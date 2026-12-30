package com.netrust.app.ui

import com.netrust.app.sanitizeDisplayName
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import uniffi.netrust_ffi.SecondaryProxyStatusInfo

private val OUTBOUND_ACTIONS = listOf(
    "proxy_auto",
    "proxy_ipv4_only",
    "proxy_ipv6_only",
    "direct",
    "block",
)

/** Must mirror `PRIVATE_DIRECT_PRESET_CIDRS` in netrust-core. */
private val PRIVATE_CIDRS = listOf(
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

/** Routing tab: default outbound, one-click presets, toggles, rule list. */
@Composable
fun RoutingScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val writeLock = remember { Mutex() }
    val snapshot by NetRustState.snapshot.collectAsState()
    val owner = LocalLifecycleOwner.current
    var resumed by remember { mutableStateOf(false) }
    DisposableEffect(owner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> resumed = true
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP -> resumed = false
                else -> Unit
            }
        }
        owner.lifecycle.addObserver(observer)
        resumed = owner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
        onDispose { owner.lifecycle.removeObserver(observer) }
    }
    // Defaults render immediately; the persisted policy is parsed off the main
    // thread and swapped in once ready.
    var settings by remember { mutableStateOf(RoutingSettings()) }
    var loaded by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var defaultExpanded by remember { mutableStateOf(false) }
    var editingRule by remember { mutableStateOf<RouteRule?>(null) }
    var profiles by remember { mutableStateOf<List<SavedProfile>>(emptyList()) }
    var secondaryStatus by remember { mutableStateOf<SecondaryProxyStatusInfo?>(null) }
    var secondaryBusy by remember { mutableStateOf(false) }
    var secondaryProfileMenu by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current

    LaunchedEffect(Unit) {
        settings = withContext(Dispatchers.IO) {
            RoutingStore.load(context).let { stored ->
                // Pick the last selected profile once, then remember it.
                if (stored.secondaryProfileId == null) {
                    stored.copy(secondaryProfileId = ProfileStore.all(context).firstOrNull()?.id)
                } else {
                    stored
                }
            }
        }
        profiles = withContext(Dispatchers.IO) { ProfileStore.all(context) }
        secondaryStatus = runEngineIo { it.getSecondaryProxyStatus() }?.getOrNull()
        loaded = true
    }

    // Poll only while a tunnel is active and the screen is resumed; idle and
    // backgrounded UIs must schedule no continuous work.
    LaunchedEffect(snapshot.active, resumed) {
        if (!snapshot.active || !resumed) return@LaunchedEffect
        while (true) {
            delay(1500)
            secondaryStatus = runEngineIo { it.getSecondaryProxyStatus() }?.getOrNull()
        }
    }

    fun persist(next: RoutingSettings) {
        // Ignore edits until the persisted policy arrived; otherwise the
        // in-memory defaults would overwrite the stored rules.
        if (!loaded) return
        settings = next
        // Serialize writes so two quick toggles cannot land on disk in reverse
        // order; the caller keeps its instant UI update.
        scope.launch {
            writeLock.withLock {
                withContext(Dispatchers.IO) { RoutingStore.save(context, next) }
            }
        }
    }

    fun startSecondary() {
        val profile = profiles.firstOrNull { it.id == settings.secondaryProfileId }
            ?: profiles.firstOrNull()
        if (profile == null) {
            message = "Import or create a profile first."
            return
        }
        if (settings.secondaryProfileId != profile.id) {
            persist(settings.copy(secondaryProfileId = profile.id))
        }
        val port = settings.secondaryPort
        secondaryBusy = true
        scope.launch {
            val result = runEngineIo { it.startSecondaryProxy(profile.json, port.toUShort()) }
                ?: Result.failure(IllegalStateException("The secondary proxy did not respond."))
            val status = runEngineIo { it.getSecondaryProxyStatus() }?.getOrNull()
            withContext(Dispatchers.Main) {
                secondaryBusy = false
                secondaryStatus = status
                message = result.fold(
                    onSuccess = { "Secondary proxy active on 127.0.0.1:$port" },
                    onFailure = { describeThrowable(it) },
                )
            }
        }
    }

    fun stopSecondary() {
        secondaryBusy = true
        scope.launch {
            runEngineIo { it.stopSecondaryProxy() }
            val status = runEngineIo { it.getSecondaryProxyStatus() }?.getOrNull()
            withContext(Dispatchers.Main) {
                secondaryBusy = false
                secondaryStatus = status
                message = "Secondary proxy stopped"
            }
        }
    }

    fun addGeminiPreset() {
        scope.launch {
            val array = try {
                withContext(Dispatchers.IO) {
                    JSONArray(
                        runEngineIo { it.defaultGeminiIpv4RulesJson() }?.getOrThrow()
                            ?: error("The engine did not respond."),
                    )
                }
            } catch (error: Throwable) {
                message = describeThrowable(error)
                return@launch
            }
            val policy = settings.policy
            val existing = policy.rules.map { it.pattern }.toSet()
            var nextId = policy.nextRuleId()
            val additions = buildList {
                for (index in 0 until array.length()) {
                    val item = array.getJSONObject(index)
                    val pattern = item.optString("pattern")
                    if (pattern.isNotBlank() && pattern !in existing) {
                        add(
                            RouteRule(
                                id = nextId++,
                                enabled = true,
                                name = item.optString("name", pattern),
                                matchType = item.optString("match_type", "domain_suffix"),
                                pattern = pattern,
                                action = item.optString("action", "proxy_ipv4_only"),
                            ),
                        )
                    }
                }
            }
            if (additions.isEmpty()) {
                message = "Gemini / Google IPv4 rules are already present."
                return@launch
            }
            persist(
                settings.copy(
                    policy = policy.copy(
                        defaultAction = "proxy_auto",
                        rules = policy.rules + additions,
                    ),
                ),
            )
            message = "Added ${additions.size} Gemini / Google rules (Force IPv4)."
        }
    }

    fun addPrivatePreset() {
        val policy = settings.policy
        val existing = policy.rules.map { it.pattern }.toSet()
        var nextId = policy.nextRuleId()
        val additions = PRIVATE_CIDRS.filter { it !in existing }.map { cidr ->
            RouteRule(
                id = nextId++,
                enabled = true,
                name = "Private $cidr",
                matchType = "ip_cidr",
                pattern = cidr,
                action = "direct",
            )
        }
        if (additions.isEmpty()) {
            message = "Private-range bypass rules are already present."
            return
        }
        persist(settings.copy(policy = policy.copy(rules = policy.rules + additions)))
        message = "Added ${additions.size} private-range rules (Direct)."
    }

    fun updateRule(rule: RouteRule) {
        persist(
            settings.copy(
                policy = settings.policy.copy(
                    rules = settings.policy.rules.map { if (it.id == rule.id) rule else it },
                ),
            ),
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Column {
                Spacer(Modifier.height(16.dp))
                Text("Routing", fontSize = 26.sp, fontWeight = FontWeight.Bold)
                Text(
                    "Decide which traffic uses the tunnel",
                    fontSize = 12.sp,
                    color = NetRustMuted,
                )
            }
        }

        message?.let { text ->
            item {
                Surface(
                    color = NetRustBlue.copy(alpha = 0.12f),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = text,
                        fontSize = 12.sp,
                        color = NetRustBlue,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }
        }

        item {
            val active = secondaryStatus?.active == true
            val port = secondaryStatus?.takeIf { it.active }?.port?.toInt() ?: settings.secondaryPort
            val endpoint = "127.0.0.1:$port"
            Surface(
                color = NetRustSurface,
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(Modifier.padding(16.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                "SECONDARY PROXY OUTBOUND",
                                fontSize = 10.sp,
                                letterSpacing = 1.2.sp,
                                color = NetRustMuted,
                            )
                            Text(
                                "Parallel exit (SOCKS5 / HTTP)",
                                fontSize = 16.sp,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                        Surface(
                            color = (if (active) NetRustGreen else NetRustMuted).copy(alpha = 0.16f),
                            shape = RoundedCornerShape(8.dp),
                        ) {
                            Text(
                                if (active) "ACTIVE" else "STANDBY",
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                fontSize = 9.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = if (active) NetRustGreen else NetRustMuted,
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Box {
                        OutlinedButton(
                            onClick = { secondaryProfileMenu = true },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                profiles.firstOrNull { it.id == settings.secondaryProfileId }
                                    ?.let { sanitizeDisplayName(it.name) }
                                    ?: profiles.firstOrNull()?.let { sanitizeDisplayName(it.name) }
                                    ?: "Select a profile",
                                fontSize = 11.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        DropdownMenu(
                            expanded = secondaryProfileMenu,
                            onDismissRequest = { secondaryProfileMenu = false },
                        ) {
                            profiles.forEach { profile ->
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            sanitizeDisplayName(profile.name),
                                            fontSize = 12.sp,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    },
                                    onClick = {
                                        secondaryProfileMenu = false
                                        persist(settings.copy(secondaryProfileId = profile.id))
                                        if (active) startSecondary()
                                    },
                                )
                            }
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Surface(
                            color = NetRustSurfaceHigh,
                            shape = RoundedCornerShape(8.dp),
                        ) {
                            Text(
                                "$endpoint  ·  SOCKS5 / HTTP",
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
                                fontSize = 10.sp,
                                color = if (active) NetRustGreen else NetRustMuted,
                            )
                        }
                        Spacer(Modifier.weight(1f))
                        TextButton(
                            onClick = {
                                clipboard.setText(AnnotatedString(endpoint))
                                message = "Secondary proxy address copied."
                            },
                        ) {
                            Text("Copy", fontSize = 11.sp)
                        }
                    }
                    secondaryStatus?.error?.let {
                        Text(it, color = NetRustOrange, fontSize = 10.sp)
                    }
                    Spacer(Modifier.height(6.dp))
                    if (active) {
                        OutlinedButton(
                            onClick = { stopSecondary() },
                            enabled = !secondaryBusy,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(if (secondaryBusy) "Stopping..." else "Stop Secondary", fontSize = 11.sp)
                        }
                    } else {
                        Button(
                            onClick = { startSecondary() },
                            enabled = !secondaryBusy && profiles.isNotEmpty(),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(if (secondaryBusy) "Starting..." else "Start Secondary", fontSize = 11.sp)
                        }
                    }
                }
            }
        }

        item {
            Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("DEFAULT OUTBOUND", fontSize = 10.sp, letterSpacing = 1.2.sp, color = NetRustMuted)
                        Text(
                            actionLabel(settings.policy.defaultAction),
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                    Box {
                        OutlinedButton(onClick = { defaultExpanded = true }) {
                            Text("Change")
                            Spacer(Modifier.width(2.dp))
                            Icon(
                                Icons.Default.KeyboardArrowDown,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                        DropdownMenu(
                            expanded = defaultExpanded,
                            onDismissRequest = { defaultExpanded = false },
                        ) {
                            OUTBOUND_ACTIONS.forEach { action ->
                                DropdownMenuItem(
                                    text = { Text(actionLabel(action)) },
                                    onClick = {
                                        defaultExpanded = false
                                        persist(
                                            settings.copy(
                                                policy = settings.policy.copy(defaultAction = action),
                                            ),
                                        )
                                    },
                                )
                            }
                        }
                    }
                }
            }
        }

        item {
            Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp)) {
                    Text("ONE-CLICK PRESETS", fontSize = 10.sp, letterSpacing = 1.2.sp, color = NetRustMuted)
                    Spacer(Modifier.height(10.dp))
                    OutlinedButton(onClick = { addGeminiPreset() }, modifier = Modifier.fillMaxWidth()) {
                        Text("Fix Gemini / Google (Force IPv4)")
                    }
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(onClick = { addPrivatePreset() }, modifier = Modifier.fillMaxWidth()) {
                        Text("Bypass Private IPs (Direct)")
                    }
                    Text(
                        text = "Gemini and Google AI domains are pinned to IPv4 tunnels; private ranges stay direct.",
                        fontSize = 11.sp,
                        color = NetRustMuted,
                        modifier = Modifier.padding(top = 10.dp),
                    )
                }
            }
        }

        item {
            Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(horizontal = 16.dp, vertical = 6.dp)) {
                    ToggleRow(
                        title = "Block IPv6 in TUN",
                        subtitle = "Blackhole ::/0 so dual-stack apps cannot leak",
                        checked = settings.blockIpv6,
                        onCheckedChange = { enabled ->
                            persist(settings.copy(blockIpv6 = enabled))
                        },
                    )
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.5f))
                    ToggleRow(
                        title = "Block QUIC (UDP 443)",
                        subtitle = "Force HTTP/3 clients back to TCP; leave off for WebRTC or cloud gaming on UDP 443",
                        checked = settings.blockQuic,
                        onCheckedChange = { enabled ->
                            persist(settings.copy(blockQuic = enabled))
                        },
                    )
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth().padding(top = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text("RULES", fontSize = 10.sp, letterSpacing = 1.2.sp, color = NetRustMuted)
                    Text(
                        text = "First matching rule wins · ${settings.policy.rules.size} total",
                        fontSize = 11.sp,
                        color = NetRustMuted,
                    )
                }
                TextButton(
                    onClick = {
                        editingRule = RouteRule(
                            id = settings.policy.nextRuleId(),
                            enabled = true,
                            name = "",
                            matchType = "domain_suffix",
                            pattern = "",
                            action = "proxy_auto",
                        )
                    },
                ) {
                    Text("Add rule")
                }
                TextButton(
                    onClick = {
                        if (settings.policy.rules.isNotEmpty()) {
                            persist(
                                settings.copy(
                                    policy = settings.policy.copy(rules = emptyList()),
                                ),
                            )
                            message = "All routing rules removed."
                        }
                    },
                    enabled = settings.policy.rules.isNotEmpty(),
                ) {
                    Text("Clear all")
                }
            }
        }

        if (settings.policy.rules.isEmpty()) {
            item {
                Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "No rules. All traffic follows the default outbound strategy.",
                        fontSize = 12.sp,
                        color = NetRustMuted,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
        }

        items(settings.policy.rules, key = { it.id }) { rule ->
            RuleCard(
                rule = rule,
                onToggle = { enabled -> updateRule(rule.copy(enabled = enabled)) },
                onEdit = { editingRule = rule },
                onDelete = {
                    persist(
                        settings.copy(
                            policy = settings.policy.copy(
                                rules = settings.policy.rules.filterNot { it.id == rule.id },
                            ),
                        ),
                    )
                },
            )
        }

        item { Spacer(Modifier.height(12.dp)) }
    }

    editingRule?.let { rule ->
        RuleEditorDialog(
            rule = rule,
            onDismiss = { editingRule = null },
            onSave = { edited ->
                updateRule(edited)
                editingRule = null
                message = "Saved rule ${edited.name.ifBlank { edited.pattern }}."
            },
        )
    }
}

@Composable
private fun ToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, fontSize = 14.sp)
            Text(subtitle, fontSize = 11.sp, color = NetRustMuted)
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                checkedTrackColor = NetRustBlue,
                uncheckedTrackColor = NetRustSurfaceHigh,
                uncheckedBorderColor = MaterialTheme.colorScheme.outline,
            ),
        )
    }
}

@Composable
private fun RuleCard(
    rule: RouteRule,
    onToggle: (Boolean) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    val accent = when (rule.action) {
        "proxy_ipv4_only", "proxy_ipv6_only" -> NetRustOrange
        "direct" -> NetRustMuted
        "block" -> MaterialTheme.colorScheme.error
        else -> NetRustBlue
    }
    Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.padding(start = 6.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Switch(
                checked = rule.enabled,
                onCheckedChange = onToggle,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                    checkedTrackColor = NetRustBlue,
                    uncheckedTrackColor = NetRustSurfaceHigh,
                    uncheckedBorderColor = MaterialTheme.colorScheme.outline,
                ),
            )
            Spacer(Modifier.width(6.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = rule.name.ifBlank { rule.pattern },
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                )
                Text(
                    text = ltr(rule.pattern),
                    fontSize = 12.sp,
                    color = NetRustBlue,
                    maxLines = 2,
                )
                Text(
                    text = matchLabel(rule.matchType),
                    fontSize = 10.sp,
                    color = NetRustMuted,
                )
            }
            Surface(color = accent.copy(alpha = 0.14f), shape = RoundedCornerShape(50)) {
                Text(
                    text = actionLabel(rule.action),
                    fontSize = 9.sp,
                    fontWeight = FontWeight.Medium,
                    color = accent,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                )
            }
            IconButton(onClick = onEdit) {
                Icon(Icons.Default.Edit, contentDescription = "Edit rule", tint = NetRustMuted)
            }
            IconButton(onClick = onDelete) {
                Icon(Icons.Default.Delete, contentDescription = "Delete rule", tint = NetRustMuted)
            }
        }
    }
}


@Composable
private fun RuleEditorDialog(
    rule: RouteRule,
    onDismiss: () -> Unit,
    onSave: (RouteRule) -> Unit,
) {
    var name by remember { mutableStateOf(rule.name) }
    var matchType by remember { mutableStateOf(rule.matchType) }
    var pattern by remember { mutableStateOf(rule.pattern) }
    var action by remember { mutableStateOf(rule.action) }
    var matchExpanded by remember { mutableStateOf(false) }
    var actionExpanded by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (rule.name.isBlank() && rule.pattern.isBlank()) "Add routing rule" else "Edit routing rule") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()).imePadding(),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Name") },
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.weight(1f)) {
                        OutlinedButton(onClick = { matchExpanded = true }, modifier = Modifier.fillMaxWidth()) {
                            Text(matchLabel(matchType))
                        }
                        DropdownMenu(expanded = matchExpanded, onDismissRequest = { matchExpanded = false }) {
                            listOf("domain_suffix", "domain_exact", "domain_keyword", "ip_cidr").forEach { type ->
                                DropdownMenuItem(
                                    text = { Text(matchLabel(type)) },
                                    onClick = {
                                        matchType = type
                                        matchExpanded = false
                                    },
                                )
                            }
                        }
                    }
                    Spacer(Modifier.width(8.dp))
                    Box(Modifier.weight(1f)) {
                        OutlinedButton(onClick = { actionExpanded = true }, modifier = Modifier.fillMaxWidth()) {
                            Text(actionLabel(action))
                        }
                        DropdownMenu(expanded = actionExpanded, onDismissRequest = { actionExpanded = false }) {
                            OUTBOUND_ACTIONS.forEach { candidate ->
                                DropdownMenuItem(
                                    text = { Text(actionLabel(candidate)) },
                                    onClick = {
                                        action = candidate
                                        actionExpanded = false
                                    },
                                )
                            }
                        }
                    }
                }
                OutlinedTextField(
                    value = pattern,
                    onValueChange = { pattern = it },
                    label = { Text(if (matchType == "ip_cidr") "IP / CIDR" else "Pattern") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                )
                error?.let { Text(it, color = MaterialTheme.colorScheme.error, fontSize = 12.sp) }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                if (pattern.isBlank()) {
                    error = "A pattern is required."
                    return@TextButton
                }
                onSave(rule.copy(name = name.trim(), matchType = matchType, pattern = pattern.trim(), action = action))
            }) { Text("Save") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}
