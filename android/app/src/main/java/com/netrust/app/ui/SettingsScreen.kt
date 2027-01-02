package com.netrust.app.ui

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.netrust.app.BuildConfig
import com.netrust.app.sanitizeDisplayName
import com.netrust.app.BootMode
import com.netrust.app.BootNotifications
import com.netrust.app.BootPreferences
import com.netrust.app.BootSystemSettings
import com.netrust.app.NetRustVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku
import java.util.Locale

private val LOG_LEVELS = listOf("debug", "info", "warn", "error")

/** Request code for the Shizuku runtime permission dialog. */
private const val SHIZUKU_PERMISSION_REQUEST = 4001

/** Settings tab: TUN parameters, split tunneling, logging, reconnect. */
@Composable
fun SettingsScreen() {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    // Defaults render instantly; the persisted values replace them from a
    // background read so the tab never blocks the UI thread on SharedPreferences.
    var loaded by remember { mutableStateOf(false) }
    var primaryDns by remember { mutableStateOf(SettingsStore.DEFAULT_DNS) }
    var secondaryDns by remember { mutableStateOf(SettingsStore.DEFAULT_DNS_SECONDARY) }
    var mtu by remember { mutableStateOf(SettingsStore.DEFAULT_MTU.toString()) }
    var bypass by remember { mutableStateOf<Set<String>>(emptySet()) }
    var logLevel by remember { mutableStateOf("info") }
    var autoReconnect by remember { mutableStateOf(true) }
    var autoBoot by remember { mutableStateOf(false) }
    var allowLan by remember { mutableStateOf(false) }
    var lanPort by remember { mutableStateOf(SettingsStore.DEFAULT_LAN_PORT.toString()) }
    var lanUsername by remember { mutableStateOf("") }
    var lanPassword by remember { mutableStateOf("") }
    var latencyMode by remember { mutableStateOf("balanced") }
    var autoFailover by remember { mutableStateOf(false) }
    var autoFailoverIds by remember { mutableStateOf<List<Long>>(emptyList()) }
    var splitDnsRules by remember { mutableStateOf<List<SplitDnsRule>>(emptyList()) }
    var blockQuic by remember { mutableStateOf(false) }
    var allProfiles by remember { mutableStateOf<List<SavedProfile>>(emptyList()) }
    var lanAddresses by remember { mutableStateOf<List<LanAddress>>(emptyList()) }
    var lanRefresh by remember { mutableStateOf(0) }
    var lanSyncJob by remember { mutableStateOf<Job?>(null) }
    var hotspotEnabled by remember { mutableStateOf(false) }
    var shizukuStatus by remember { mutableStateOf(ShizukuHotspotStatus.RequiresAndroid11) }
    var shizukuManagerPackage by remember { mutableStateOf<String?>(null) }
    var hotspotNote by remember { mutableStateOf<String?>(null) }
    var hotspotRequestPending by remember { mutableStateOf(false) }
    var logExpanded by remember { mutableStateOf(false) }
    var showApps by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val updateState by UpdateManager.state.collectAsState()
    val vpnConsentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { }

    LaunchedEffect(Unit) {
        val initial = withContext(Dispatchers.IO) { SettingsStore.load(context) }
        autoBoot = withContext(Dispatchers.IO) { BootPreferences.enabled(context) }
        primaryDns = initial.primaryDns
        secondaryDns = initial.secondaryDns
        mtu = initial.mtu.toString()
        bypass = initial.bypassPackages
        logLevel = initial.logLevel
        autoReconnect = initial.autoReconnect
        allowLan = initial.allowLan
        lanPort = initial.lanPort.toString()
        lanUsername = initial.lanUsername
        lanPassword = initial.lanPassword
        latencyMode = initial.latencyMode
        autoFailover = initial.autoFailover
        autoFailoverIds = initial.autoFailoverIds
        splitDnsRules = initial.splitDnsRules
        blockQuic = withContext(Dispatchers.IO) { RoutingStore.load(context).blockQuic }
        allProfiles = withContext(Dispatchers.IO) { ProfileStore.all(context) }
        val hotspot = withContext(Dispatchers.IO) {
            val availability = detectShizukuHotspotAvailability(context)
            Triple(
                HotspotStore.enabled(context),
                availability.status,
                availability.managerPackage,
            )
        }
        // A persisted ON switch is only honoured while Shizuku is actually
        // authorized; an unavailable service must never leave the UI claiming
        // the bridge can run.
        hotspotEnabled = hotspot.first &&
            hotspot.second == ShizukuHotspotStatus.Authorized
        if (hotspot.first && !hotspotEnabled) {
            HotspotStore.setEnabled(context, false)
        }
        shizukuStatus = hotspot.second
        shizukuManagerPackage = hotspot.third
        loaded = true
    }

    suspend fun refreshShizukuStatus(): ShizukuHotspotStatus {
        // PackageManager enumeration and binder probes can block on disk/IPC;
        // always run them off the main thread and publish state on resume.
        val availability = withContext(Dispatchers.IO) {
            detectShizukuHotspotAvailability(context)
        }
        shizukuStatus = availability.status
        shizukuManagerPackage = availability.managerPackage
        return availability.status
    }

    // Shizuku's binder comes and goes with the service process; keep the card
    // honest without requiring the user to leave and re-enter Settings.
    DisposableEffect(Unit) {
        val binderReceived = Shizuku.OnBinderReceivedListener {
            scope.launch { refreshShizukuStatus() }
        }
        val binderDead = Shizuku.OnBinderDeadListener {
            hotspotRequestPending = false
            scope.launch { refreshShizukuStatus() }
        }
        val permissionResult =
            Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
                if (requestCode == SHIZUKU_PERMISSION_REQUEST) {
                    hotspotRequestPending = false
                    if (grantResult == PackageManager.PERMISSION_GRANTED) {
                        shizukuStatus = ShizukuHotspotStatus.Authorized
                        HotspotStore.setEnabled(context, true)
                        hotspotEnabled = true
                        hotspotNote = null
                        if (NetRustState.snapshot.value.connected) {
                            runCatching {
                                context.startService(NetRustVpnService.hotspotSyncIntent(context))
                            }
                        }
                    } else {
                        hotspotEnabled = false
                        hotspotNote = "Grant Shizuku Permission"
                    }
                }
            }
        val registered = runCatching {
            Shizuku.addBinderReceivedListenerSticky(binderReceived)
            Shizuku.addBinderDeadListener(binderDead)
            Shizuku.addRequestPermissionResultListener(permissionResult)
            true
        }.getOrDefault(false)
        onDispose {
            if (registered) {
                runCatching { Shizuku.removeBinderReceivedListener(binderReceived) }
                runCatching { Shizuku.removeBinderDeadListener(binderDead) }
                runCatching { Shizuku.removeRequestPermissionResultListener(permissionResult) }
            }
        }
    }

    /** Ask a live VPN service to start or stop only the hotspot bridge. */
    fun syncHotspotBridge() {
        if (NetRustState.snapshot.value.connected) {
            runCatching {
                context.startService(NetRustVpnService.hotspotSyncIntent(context))
            }
        }
    }

    /**
     * Persist the LAN card on every edit, not only on Save.
     *
     * The tab is rebuilt from `SettingsStore` whenever the user returns from
     * Home or Profiles; without an immediate write the switch came back as the
     * default OFF. A live session is asked to rebind after a short quiet period
     * so typing a port does not restart the tunnel on every keystroke.
     */
    fun persistLan(
        nextAllowLan: Boolean = allowLan,
        nextPort: String = lanPort,
        nextUsername: String = lanUsername,
        nextPassword: String = lanPassword,
        syncNow: Boolean = false,
    ) {
        val typedPort = nextPort.toIntOrNull()
        val username = nextUsername.trim()
        // A half-entered credential pair makes the engine reject the next
        // start, so persist it but leave the running tunnel alone.
        val authValid = username.isEmpty() == nextPassword.isEmpty()
        // Write synchronously: `apply()` updates the in-memory preferences
        // before returning, so a tab switch can never observe the old value.
        val current = SettingsStore.load(context)
        SettingsStore.save(
            context,
            current.copy(
                allowLan = nextAllowLan,
                lanPort = typedPort
                    ?.coerceIn(SettingsStore.MIN_LAN_PORT, SettingsStore.MAX_LAN_PORT)
                    ?: current.lanPort,
                lanUsername = username,
                lanPassword = nextPassword,
            ),
        )
        val snapshot = NetRustState.snapshot.value
        val live = snapshot.connected || snapshot.state == "connecting"
        if (!live || !authValid) return
        if (syncNow) {
            runCatching {
                context.startService(NetRustVpnService.lanSyncIntent(context))
            }
        } else {
            lanSyncJob?.cancel()
            lanSyncJob = scope.launch {
                delay(700L)
                runCatching {
                    context.startService(NetRustVpnService.lanSyncIntent(context))
                }
            }
        }
    }

    /** Toggle ON path: validate Shizuku, request permission, persist, start. */
    fun enableHotspot() {
        scope.launch {
            when (refreshShizukuStatus()) {
                ShizukuHotspotStatus.RequiresAndroid11 -> {
                    hotspotEnabled = false
                    hotspotNote = "Requires Android 11+"
                }
                ShizukuHotspotStatus.ServiceStopped -> {
                    hotspotEnabled = false
                    hotspotNote = "Start Shizuku / Nightzuku, then turn this on again."
                }
                ShizukuHotspotStatus.PermissionRequired -> {
                    hotspotEnabled = false
                    hotspotRequestPending = true
                    hotspotNote = "Grant Shizuku permission to bridge the hotspot."
                    runCatching {
                        Shizuku.requestPermission(SHIZUKU_PERMISSION_REQUEST)
                    }.onFailure {
                        hotspotRequestPending = false
                        hotspotNote = "Grant Shizuku Permission"
                    }
                }
                ShizukuHotspotStatus.Authorized -> {
                    hotspotRequestPending = false
                    hotspotNote = null
                    HotspotStore.setEnabled(context, true)
                    hotspotEnabled = true
                    syncHotspotBridge()
                }
            }
        }
    }

    fun disableHotspot() {
        hotspotRequestPending = false
        hotspotNote = null
        HotspotStore.setEnabled(context, false)
        hotspotEnabled = false
        syncHotspotBridge()
    }

    LaunchedEffect(allowLan, lanRefresh) {
        lanAddresses = if (allowLan) {
            withContext(Dispatchers.IO) { detectLanIpv4Addresses() }
        } else {
            emptyList()
        }
    }

    fun saveDns() {
        val primary = primaryDns.trim()
        val secondary = secondaryDns.trim()
        if (!isDnsLiteral(primary)) {
            error = "Primary DNS must be an IPv4 or IPv6 address, for example 1.1.1.1."
            return
        }
        if (!isDnsLiteral(secondary)) {
            error = "Secondary DNS must be an IPv4 or IPv6 address, for example 1.0.0.1."
            return
        }
        error = null
        scope.launch {
            withContext(Dispatchers.IO) {
                val current = SettingsStore.load(context)
                SettingsStore.save(
                    context,
                    current.copy(primaryDns = primary, secondaryDns = secondary),
                )
            }
            primaryDns = primary
            secondaryDns = secondary
            message = "DNS saved. Reconnect the tunnel to apply it."
        }
    }

    fun save() {
        val mtuValue = mtu.toIntOrNull()
        if (mtuValue == null || mtuValue !in SettingsStore.MIN_MTU..SettingsStore.MAX_MTU) {
            error = "MTU must be between ${SettingsStore.MIN_MTU} and ${SettingsStore.MAX_MTU}."
            return
        }
        if (!isDnsLiteral(primaryDns.trim())) {
            error = "Primary DNS must be an IPv4 or IPv6 address, for example 1.1.1.1."
            return
        }
        if (!isDnsLiteral(secondaryDns.trim())) {
            error = "Secondary DNS must be an IPv4 or IPv6 address, for example 1.0.0.1."
            return
        }
        val portValue = lanPort.toIntOrNull()
        if (portValue == null || portValue !in SettingsStore.MIN_LAN_PORT..SettingsStore.MAX_LAN_PORT) {
            error = "LAN proxy port must be between ${SettingsStore.MIN_LAN_PORT} and ${SettingsStore.MAX_LAN_PORT}."
            return
        }
        val lanUser = lanUsername.trim()
        if (lanUser.isEmpty() != lanPassword.isEmpty()) {
            error = "Enter both a LAN username and password, or leave both empty."
            return
        }
        error = null
        val snapshot = AppSettings(
            primaryDns = primaryDns.trim(),
            secondaryDns = secondaryDns.trim(),
            mtu = mtuValue,
            bypassPackages = bypass,
            logLevel = logLevel,
            autoReconnect = autoReconnect,
            allowLan = allowLan,
            lanPort = portValue,
            lanUsername = lanUser,
            lanPassword = lanPassword,
            latencyMode = latencyMode,
            autoFailover = autoFailover,
            autoFailoverIds = autoFailoverIds,
            splitDnsRules = splitDnsRules,
        )
        scope.launch {
            withContext(Dispatchers.IO) {
                SettingsStore.save(context, snapshot)
                val routing = RoutingStore.load(context)
                RoutingStore.save(context, routing.copy(blockQuic = blockQuic))
            }
            message = "Saved. Restart the tunnel to apply MTU, DNS, bypass apps, and LAN sharing."
        }
    }

    fun updateAutoBoot(checked: Boolean) {
        autoBoot = checked
        scope.launch {
            withContext(Dispatchers.IO) { BootPreferences.setEnabled(context, checked) }
            if (!checked) return@launch
            val consent = withContext(Dispatchers.IO) {
                if (BootPreferences.lastMode(context) != BootMode.TUN) {
                    null
                } else {
                    runCatching { VpnService.prepare(context) }.getOrNull()
                }
            } ?: return@launch
            runCatching { vpnConsentLauncher.launch(consent) }
                .onFailure { BootNotifications.showVpnConsentNeeded(context) }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp)
            .verticalScroll(rememberScrollState())
            .imePadding(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Spacer(Modifier.height(8.dp))
        Text("Settings", fontSize = 26.sp, fontWeight = FontWeight.Bold)
        Text("Applied to the Android TUN interface and this app", fontSize = 12.sp, color = NetRustMuted)

        message?.let {
            Surface(color = NetRustBlue.copy(alpha = 0.12f), shape = RoundedCornerShape(12.dp)) {
                Text(it, fontSize = 12.sp, color = NetRustBlue, modifier = Modifier.padding(12.dp))
            }
        }
        error?.let {
            Surface(
                color = MaterialTheme.colorScheme.error.copy(alpha = 0.12f),
                shape = RoundedCornerShape(12.dp),
            ) {
                Text(it, fontSize = 12.sp, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(12.dp))
            }
        }

        Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("TUN INTERFACE", fontSize = 10.sp, letterSpacing = 1.2.sp, color = NetRustMuted)
                OutlinedTextField(
                    value = primaryDns,
                    onValueChange = { primaryDns = it },
                    label = { Text("Primary DNS") },
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                    supportingText = { Text("Default ${SettingsStore.DEFAULT_DNS}", fontSize = 10.sp) },
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = secondaryDns,
                    onValueChange = { secondaryDns = it },
                    label = { Text("Secondary DNS") },
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                    supportingText = {
                        Text(
                            "Default ${SettingsStore.DEFAULT_DNS_SECONDARY}; fallback when the primary fails",
                            fontSize = 10.sp,
                        )
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    DNS_PRESETS.forEach { preset ->
                        AssistChip(
                            onClick = {
                                primaryDns = preset.primary
                                secondaryDns = preset.secondary
                                saveDns()
                            },
                            label = { Text("${preset.name} · ${preset.primary}", fontSize = 11.sp) },
                        )
                    }
                }
                OutlinedButton(onClick = { saveDns() }) { Text("Apply DNS now") }
                SectionHeader("SPLIT DNS RULES")
                Text(
                    "Suffix rules are evaluated top to bottom before the default resolver pair. Up to 64 rules.",
                    fontSize = 10.sp,
                    color = NetRustMuted,
                )
                splitDnsRules.forEachIndexed { index, rule ->
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = rule.enabled,
                                onCheckedChange = { enabled ->
                                    splitDnsRules = splitDnsRules.mapIndexed { i, item ->
                                        if (i == index) item.copy(enabled = enabled) else item
                                    }
                                },
                            )
                            Text(
                                "Rule ${index + 1}",
                                fontSize = 12.sp,
                                color = NetRustMuted,
                                modifier = Modifier.weight(1f),
                            )
                            TextButton(
                                onClick = {
                                    splitDnsRules = splitDnsRules.filterIndexed { i, _ -> i != index }
                                },
                            ) { Text("Remove") }
                        }
                        OutlinedTextField(
                            value = rule.pattern,
                            onValueChange = { value ->
                                splitDnsRules = splitDnsRules.mapIndexed { i, item ->
                                    if (i == index) item.copy(pattern = value) else item
                                }
                            },
                            label = { Text("Domain suffix") },
                            placeholder = { Text("corp.example.com") },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = rule.server,
                            onValueChange = { value ->
                                splitDnsRules = splitDnsRules.mapIndexed { i, item ->
                                    if (i == index) item.copy(server = value) else item
                                }
                            },
                            label = { Text("Resolver IPv4 / IPv6") },
                            placeholder = { Text("203.0.113.53") },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
                if (splitDnsRules.size < 64) {
                    OutlinedButton(
                        onClick = { splitDnsRules = splitDnsRules + SplitDnsRule() },
                    ) { Text("Add Split DNS Rule") }
                }
                OutlinedTextField(
                    value = mtu,
                    onValueChange = { mtu = it.filter(Char::isDigit).take(4) },
                    label = { Text("MTU") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                    supportingText = {
                        Text(
                            "${SettingsStore.MIN_MTU}–${SettingsStore.MAX_MTU}; default 1380; presets below",
                            fontSize = 10.sp,
                        )
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    SettingsStore.MTU_PRESETS.forEach { preset ->
                        AssistChip(
                            onClick = { mtu = preset.toString() },
                            label = { Text(preset.toString(), fontSize = 11.sp) },
                        )
                    }
                }
            }
        }

        NetRustCard {
            SectionHeader("ROUTING & ANTI-DPI")
            Text(
                "Latency mode, ordered Auto-Failover, and QUIC policy apply to the next tunnel start.",
                fontSize = 11.sp,
                color = NetRustMuted,
            )
            Text("HTTP/2 LATENCY MODE", fontSize = 10.sp, color = NetRustMuted)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("balanced" to "Balanced", "low_latency" to "Low latency").forEach { (value, label) ->
                    val selected = latencyMode == value
                    AssistChip(
                        onClick = { latencyMode = value },
                        label = {
                            Text(
                                if (selected) "● $label" else label,
                                fontSize = 11.sp,
                                color = if (selected) NetRustBlueBright else NetRustMuted,
                            )
                        },
                    )
                }
            }
            Text(
                "Balanced keeps proxy-sized H2 windows; Low latency uses smaller windows for games and calls.",
                fontSize = 10.sp,
                color = NetRustMuted,
            )
            SettingToggleRow(
                title = "Ordered Auto-Failover",
                detail = "Rotate to the next selected profile after repeated health-probe failures or rebuild errors.",
                checked = autoFailover,
                onCheckedChange = { autoFailover = it },
            )
            if (autoFailover) {
                autoFailoverIds.forEachIndexed { index, id ->
                    val name = allProfiles.firstOrNull { it.id == id }?.let { sanitizeDisplayName(it.name) }
                        ?: "Profile $id"
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "${index + 1}. $name",
                            fontSize = 11.sp,
                            color = NetRustMuted,
                            modifier = Modifier.weight(1f),
                        )
                        if (index > 0) {
                            TextButton(onClick = {
                                val next = autoFailoverIds.toMutableList()
                                val previous = next[index - 1]
                                next[index - 1] = next[index]
                                next[index] = previous
                                autoFailoverIds = next
                            }) { Text("Up") }
                        }
                        if (index + 1 < autoFailoverIds.size) {
                            TextButton(onClick = {
                                val next = autoFailoverIds.toMutableList()
                                val following = next[index + 1]
                                next[index + 1] = next[index]
                                next[index] = following
                                autoFailoverIds = next
                            }) { Text("Down") }
                        }
                        TextButton(onClick = {
                            autoFailoverIds = autoFailoverIds.filterIndexed { i, _ -> i != index }
                        }) { Text("Remove") }
                    }
                }
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    allProfiles.filter { it.id !in autoFailoverIds }.forEach { profile ->
                        if (autoFailoverIds.size < 16) {
                            AssistChip(
                                onClick = { autoFailoverIds = autoFailoverIds + profile.id },
                                label = { Text("+ ${sanitizeDisplayName(profile.name)}", fontSize = 11.sp) },
                            )
                        }
                    }
                }
            }
            SettingToggleRow(
                title = "Block QUIC (UDP 443)",
                detail = "Force browsers onto TLS/TCP when the outbound cannot carry QUIC. Leave off for WebRTC and cloud-gaming UDP 443.",
                checked = blockQuic,
                onCheckedChange = { enabled ->
                    blockQuic = enabled
                    scope.launch {
                        withContext(Dispatchers.IO) {
                            val routing = RoutingStore.load(context)
                            RoutingStore.save(context, routing.copy(blockQuic = enabled))
                        }
                    }
                },
            )
            Text(
                "TLS Fragment, WS Early Data, and Mux are per-profile controls on Profiles → Edit → Advanced.",
                fontSize = 10.sp,
                color = NetRustMuted,
            )
        }

        Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("LAN & HOTSPOT SHARING", fontSize = 10.sp, letterSpacing = 1.2.sp, color = NetRustMuted)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Share VPN over Wi-Fi / Hotspot", fontSize = 14.sp)
                        Text(
                            "Binds the mixed SOCKS5 + HTTP proxy on 0.0.0.0. Other devices use this phone as their proxy; no root required.",
                            fontSize = 11.sp,
                            color = NetRustMuted,
                        )
                    }
                    Switch(
                        checked = allowLan,
                        onCheckedChange = { checked ->
                            allowLan = checked
                            // Rebind immediately: the listener's bind address is
                            // fixed for the lifetime of the engine session.
                            persistLan(nextAllowLan = checked, syncNow = true)
                        },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                            checkedTrackColor = NetRustBlue,
                            uncheckedTrackColor = NetRustSurfaceHigh,
                            uncheckedBorderColor = MaterialTheme.colorScheme.outline,
                        ),
                    )
                }
                OutlinedTextField(
                    value = lanPort,
                    onValueChange = { raw ->
                        val value = raw.filter(Char::isDigit).take(5)
                        lanPort = value
                        persistLan(nextPort = value)
                    },
                    label = { Text("Proxy port") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                    supportingText = { Text("${SettingsStore.MIN_LAN_PORT}–${SettingsStore.MAX_LAN_PORT}; default ${SettingsStore.DEFAULT_LAN_PORT}", fontSize = 10.sp) },
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = lanUsername,
                    onValueChange = { value ->
                        lanUsername = value
                        persistLan(nextUsername = value)
                    },
                    label = { Text("Proxy auth username (optional)") },
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = lanPassword,
                    onValueChange = { value ->
                        lanPassword = value
                        persistLan(nextPassword = value)
                    },
                    label = { Text("Proxy auth password (optional)") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                    supportingText = { Text("Authentication applies to other devices; this phone keeps using loopback.", fontSize = 10.sp) },
                    modifier = Modifier.fillMaxWidth(),
                )
                if (allowLan) {
                    Text("MANUAL PROXY ON CLIENT DEVICE", fontSize = 10.sp, letterSpacing = 1.0.sp, color = NetRustMuted)
                    val effectivePort = lanPort.toIntOrNull()
                        ?.coerceIn(SettingsStore.MIN_LAN_PORT, SettingsStore.MAX_LAN_PORT)
                        ?: SettingsStore.DEFAULT_LAN_PORT
                    if (lanAddresses.isEmpty()) {
                        Text(
                            "No active Wi-Fi or hotspot IPv4 address found. Connect to Wi-Fi or start the hotspot, then refresh.",
                            fontSize = 11.sp,
                            color = NetRustMuted,
                        )
                    } else {
                        lanAddresses.forEach { entry ->
                            val endpoint = "${entry.address}:$effectivePort"
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(entry.name, fontSize = 11.sp, color = NetRustMuted)
                                    Text(endpoint, fontSize = 15.sp, fontWeight = FontWeight.Medium)
                                }
                                TextButton(
                                    onClick = {
                                        clipboard.setText(AnnotatedString(endpoint))
                                        message = "Copied $endpoint"
                                    },
                                ) { Text("Copy IP:Port") }
                            }
                        }
                    }
                    val primaryAddress = lanAddresses.firstOrNull()?.address ?: "this phone"
                    Text(
                        "On the other device: Wi-Fi settings -> Proxy: Manual -> Hostname $primaryAddress and Port $effectivePort.",
                        fontSize = 10.sp,
                        color = NetRustMuted,
                    )
                    OutlinedButton(onClick = { lanRefresh++ }) { Text("Refresh addresses") }
                    Text(
                        "Applies on the next tunnel start. Android 13+ also keeps private LAN routes out of the VPN interface.",
                        fontSize = 10.sp,
                        color = NetRustMuted,
                    )
                }
            }
        }

        Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    "SHIZUKU HOTSPOT BRIDGE",
                    fontSize = 10.sp,
                    letterSpacing = 1.2.sp,
                    color = NetRustMuted,
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Route hotspot traffic through the VPN", fontSize = 14.sp)
                        Text(
                            "Android 11+. Creates a privileged test network through Shizuku; " +
                                "needs no root and works while the VPN is connected.",
                            fontSize = 11.sp,
                            color = NetRustMuted,
                        )
                    }
                    Switch(
                        checked = hotspotEnabled,
                        onCheckedChange = { enabled ->
                            if (enabled) enableHotspot() else disableHotspot()
                        },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                            checkedTrackColor = NetRustBlue,
                            uncheckedTrackColor = NetRustSurfaceHigh,
                            uncheckedBorderColor = MaterialTheme.colorScheme.outline,
                        ),
                    )
                }
                val statusText = when (shizukuStatus) {
                    ShizukuHotspotStatus.RequiresAndroid11 -> "Requires Android 11+"
                    ShizukuHotspotStatus.ServiceStopped ->
                        "Shizuku / Nightzuku Service Stopped " +
                            "(Start Shizuku/Nightzuku first)"
                    ShizukuHotspotStatus.PermissionRequired -> "Permission Required"
                    ShizukuHotspotStatus.Authorized -> "Shizuku / Nightzuku Ready"
                }
                Text(
                    statusText,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = if (shizukuStatus == ShizukuHotspotStatus.Authorized) {
                        NetRustGreen
                    } else {
                        NetRustOrange
                    },
                )
                hotspotNote?.let { note ->
                    Text(note, fontSize = 11.sp, color = NetRustMuted)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (shizukuStatus == ShizukuHotspotStatus.PermissionRequired) {
                        OutlinedButton(
                            onClick = {
                                hotspotRequestPending = true
                                hotspotNote = "Grant Shizuku Permission"
                                runCatching {
                                    Shizuku.requestPermission(SHIZUKU_PERMISSION_REQUEST)
                                }.onFailure {
                                    hotspotRequestPending = false
                                }
                            },
                            enabled = !hotspotRequestPending,
                        ) {
                            Text(
                                if (hotspotRequestPending) {
                                    "Waiting for Shizuku…"
                                } else {
                                    "Grant Shizuku Permission"
                                },
                            )
                        }
                    }
                    if (shizukuStatus == ShizukuHotspotStatus.ServiceStopped) {
                        OutlinedButton(onClick = { scope.launch { refreshShizukuStatus() } }) {
                            Text("Re-check")
                        }
                        val managerPackage = shizukuManagerPackage
                        if (managerPackage != null) {
                            OutlinedButton(
                                onClick = {
                                    val launch = context.packageManager
                                        .getLaunchIntentForPackage(managerPackage)
                                    if (launch != null) {
                                        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                        runCatching { context.startActivity(launch) }
                                    }
                                },
                            ) { Text("Open Manager") }
                        } else {
                            OutlinedButton(
                                onClick = {
                                    runCatching {
                                        context.startActivity(
                                            Intent(
                                                Intent.ACTION_VIEW,
                                                android.net.Uri.parse(
                                                    "https://shizuku.rikka.app/download/",
                                                ),
                                            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                                        )
                                    }
                                },
                            ) { Text("Get Shizuku") }
                        }
                    }
                    if (shizukuStatus == ShizukuHotspotStatus.RequiresAndroid11) {
                        Text(
                            "The test-network API used by the bridge does not exist " +
                                "before Android 11 (API 30).",
                            fontSize = 10.sp,
                            color = NetRustMuted,
                        )
                    }
                }
                Text(
                    "If you turn Wi-Fi off before enabling Hotspot, Wireless Debugging " +
                        "can pause unless Shizuku was started over USB ADB.",
                    fontSize = 10.sp,
                    color = NetRustMuted,
                )
            }
        }

        Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("BEHAVIOR", fontSize = 10.sp, letterSpacing = 1.2.sp, color = NetRustMuted)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Engine log level", fontSize = 14.sp)
                        Text("Minimum level shown in the Logs tab", fontSize = 11.sp, color = NetRustMuted)
                    }
                    Box {
                        OutlinedButton(onClick = { logExpanded = true }) {
                            Text(logLevel.uppercase(Locale.ROOT))
                        }
                        DropdownMenu(expanded = logExpanded, onDismissRequest = { logExpanded = false }) {
                            LOG_LEVELS.forEach { level ->
                                DropdownMenuItem(
                                    text = { Text(level.uppercase(Locale.ROOT)) },
                                    onClick = {
                                        logLevel = level
                                        logExpanded = false
                                    },
                                )
                            }
                        }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Auto-reconnect", fontSize = 14.sp)
                        Text("Re-establish the tunnel after an engine error", fontSize = 11.sp, color = NetRustMuted)
                    }
                    Switch(
                        checked = autoReconnect,
                        onCheckedChange = { autoReconnect = it },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                            checkedTrackColor = NetRustBlue,
                            uncheckedTrackColor = NetRustSurfaceHigh,
                            uncheckedBorderColor = MaterialTheme.colorScheme.outline,
                        ),
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Auto-connect on boot", fontSize = 14.sp)
                        Text(
                            "Reconnect to the last selected profile automatically after restarting this device",
                            fontSize = 11.sp,
                            color = NetRustMuted,
                        )
                        Text(
                            "Some device vendors also need NetRust allowed in Auto-start and set to Unrestricted battery.",
                            fontSize = 10.sp,
                            color = NetRustMuted,
                        )
                    }
                    Switch(
                        checked = autoBoot,
                        onCheckedChange = { updateAutoBoot(it) },
                        enabled = loaded,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                            checkedTrackColor = NetRustBlue,
                            uncheckedTrackColor = NetRustSurfaceHigh,
                            uncheckedBorderColor = MaterialTheme.colorScheme.outline,
                        ),
                    )
                }
                if (autoBoot) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                if (!BootSystemSettings.openAlwaysOnVpn(context)) {
                                    message = "Open Android Settings → Network & internet → VPN to enable Always-on VPN."
                                }
                            },
                            enabled = loaded,
                        ) { Text("Always-on VPN") }
                        OutlinedButton(
                            onClick = {
                                if (!BootSystemSettings.openBatteryOptimization(context)) {
                                    message = "Open Android Settings → Apps → NetRust → Battery and choose Unrestricted."
                                }
                            },
                            enabled = loaded,
                        ) { Text("Unrestricted battery") }
                    }
                    Text(
                        "Always-on VPN starts NetRust as soon as Android boots (faster than waiting for the boot-completed broadcast). On Samsung/One UI, also set NetRust to Unrestricted battery and add it to Never sleeping apps under Battery → Background usage limits.",
                        fontSize = 10.sp,
                        color = NetRustMuted,
                    )
                }
                Spacer(Modifier.height(6.dp))
                OutlinedButton(
                    onClick = {
                        if (!BootSystemSettings.openVpnSettings(context)) {
                            message = "Open Android Settings → Network & internet → VPN to enable Always-on VPN for NetRust."
                        }
                    },
                    enabled = loaded,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Open Android VPN settings (Always-on VPN)") }
                Text(
                    "Enable Always-on VPN in Android's VPN settings for the fastest reconnect after reboot — Android starts NetRust directly when the network is up, without waiting for the boot broadcast after first unlock.",
                    fontSize = 10.sp,
                    color = NetRustMuted,
                )
            }
        }

        Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp)) {
            Row(
                modifier = Modifier.padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text("Per-app split tunneling", fontSize = 14.sp)
                    Text(
                        "${bypass.size} app${if (bypass.size == 1) "" else "s"} bypass the VPN",
                        fontSize = 11.sp,
                        color = NetRustMuted,
                    )
                }
                OutlinedButton(
                    onClick = { showApps = true },
                    enabled = loaded,
                ) { Text("Choose apps") }
            }
        }

        Button(
            onClick = { save() },
            enabled = loaded,
            modifier = Modifier.fillMaxWidth(),
            colors = androidx.compose.material3.ButtonDefaults.buttonColors(containerColor = NetRustBlue),
        ) {
            Text("Save settings")
        }

        Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                val telegramUrl = remember { UpdateManager.telegramUrl() }
                Text("ABOUT & UPDATES", fontSize = 10.sp, letterSpacing = 1.2.sp, color = NetRustMuted)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("NetRust", fontSize = 18.sp, fontWeight = FontWeight.Bold)
                        Text(
                            "Version v" + BuildConfig.VERSION_NAME,
                            fontSize = 12.sp,
                            color = NetRustMuted,
                        )
                    }
                    if (telegramUrl.isNotBlank()) {
                        TextButton(
                            onClick = { UpdateManager.openExternal(context, telegramUrl) },
                        ) { Text("@net_rust") }
                    }
                }
                if (telegramUrl.isNotBlank()) {
                    Text(
                        "Official Telegram channel: @net_rust",
                        fontSize = 11.sp,
                        color = NetRustMuted,
                    )
                }
                if (BuildConfig.LEGACY_EDITION) {
                    Text(
                        UpdatePolicy.LEGACY_MANUAL_UPDATE_NOTE,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = NetRustMuted,
                    )
                    Text(
                        "Automatic update checks are disabled in the legacy edition. Download newer legacy APKs manually from GitHub Releases.",
                        fontSize = 11.sp,
                        color = NetRustMuted,
                    )
                    OutlinedButton(
                        onClick = {
                            UpdateManager.openExternal(context, UpdateManager.releasesUrl())
                        },
                    ) {
                        Text("Open Releases")
                    }
                } else {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            scope.launch { UpdateManager.check(context, manual = true) }
                        },
                        enabled = !updateState.checking && updateState.progress == null,
                    ) {
                        Text(if (updateState.checking) "Checking..." else "Check for Updates")
                    }
                }
                if (updateState.upToDate) {
                    val status = updateState.statusMessage.ifBlank {
                        "Up to date (v" + BuildConfig.VERSION_NAME + ")"
                    }
                    UpdateStatusBanner(
                        background = Color(0xFF163828),
                        accent = Color(0xFF4ADE80),
                        title = status,
                    )
                }
                if (updateState.available) {
                    UpdateStatusBanner(
                        background = Color(0xFF3A2E12),
                        accent = Color(0xFFFACC15),
                        title = "Update available: v" + updateState.latestVersion +
                            " — Please update to the latest release",
                    ) {
                        if (updateState.changelog.isNotEmpty()) {
                            Text(updateState.changelog, fontSize = 11.sp, color = NetRustMuted)
                        }
                        updateState.progress?.let { percent ->
                            LinearProgressIndicator(
                                progress = { percent / 100f },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(6.dp),
                            )
                            Text(
                                "Downloading update: $percent%",
                                fontSize = 11.sp,
                                color = Color(0xFFFACC15),
                            )
                        }
                        if (updateState.progress == null) {
                            val ready = updateState.readyPath
                            Button(
                                onClick = {
                                    if (ready != null) {
                                        UpdateManager.install(
                                            context,
                                            java.io.File(ready),
                                            updateState.sha256,
                                        )
                                    } else {
                                        scope.launch { UpdateManager.download(context) }
                                    }
                                },
                                colors = androidx.compose.material3.ButtonDefaults.buttonColors(
                                    containerColor = Color(0xFFFACC15),
                                    contentColor = Color(0xFF1B1608),
                                ),
                            ) {
                                Text(if (ready != null) "Install" else "Update Now")
                            }
                        }
                    }
                }
                updateState.error?.let { updateError ->
                    UpdateStatusBanner(
                        background = Color(0xFF3A1414),
                        accent = Color(0xFFFCA5A5),
                        title = "Update check failed",
                    ) {
                        Text(updateError, fontSize = 11.sp, color = Color(0xFFFCA5A5))
                    }
                }
                }
            }
        }
        Spacer(Modifier.height(12.dp))
    }

    if (showApps) {
        BypassAppsDialog(
            selected = bypass,
            onDismiss = { showApps = false },
            onApply = {
                bypass = it
                showApps = false
                message = "Bypass list updated; save to persist it."
            },
        )
    }
}

@Composable
private fun UpdateStatusBanner(
    background: Color,
    accent: Color,
    title: String,
    content: @Composable () -> Unit = {},
) {
    Surface(
        color = background,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, accent),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                title,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = accent,
            )
            content()
        }
    }
}

@Composable
private fun BypassAppsDialog(
    selected: Set<String>,
    onDismiss: () -> Unit,
    onApply: (Set<String>) -> Unit,
) {
    val context = LocalContext.current
    // Package-manager enumeration is disk-heavy and only needed once the user
    // opens this picker; never do it while the Settings tab first composes.
    var apps by remember { mutableStateOf<List<Pair<String, String>>?>(null) }
    var checked by remember { mutableStateOf(selected) }

    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) {
            val manager = context.packageManager
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            manager.queryIntentActivities(intent, PackageManager.MATCH_ALL)
                .mapNotNull { it.activityInfo?.applicationInfo }
                .filter { it.packageName != context.packageName }
                .distinctBy { it.packageName }
                .map { info ->
                    info.packageName to runCatching {
                        manager.getApplicationLabel(info).toString()
                    }.getOrDefault(info.packageName)
                }
                .sortedBy { it.second.lowercase() }
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Bypass apps") },
        text = {
            val installed = apps
            when {
                installed == null -> Text("Loading apps…", fontSize = 12.sp, color = NetRustMuted)
                installed.isEmpty() ->
                    Text("No launchable apps found.", fontSize = 12.sp, color = NetRustMuted)
                else -> {
                    LazyColumn(modifier = Modifier.heightIn(max = 360.dp)) {
                        items(installed, key = { it.first }) { (packageName, label) ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(
                                    checked = packageName in checked,
                                    onCheckedChange = { isChecked ->
                                        checked =
                                            if (isChecked) checked + packageName
                                            else checked - packageName
                                    },
                                )
                                Text(label, fontSize = 13.sp, modifier = Modifier.weight(1f))
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onApply(checked) }) { Text("Apply") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}
