package com.netrust.app.ui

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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import uniffi.netrust_ffi.FreeNodeInfo
import uniffi.netrust_ffi.FreeNodeSourceInfo
import uniffi.netrust_ffi.freeNodeCountries

private val PROTOCOL_FILTERS = listOf("All", "VLESS", "VMess", "Trojan", "Shadowsocks")

internal data class UiFreeNode(
    val id: String,
    val name: String,
    val address: String,
    val port: Int,
    val protocol: String,
    val transport: String,
    val security: String,
    val countryCode: String,
    val countryName: String,
    val sourceName: String,
    val profileJson: String,
)

/** One free-node directory state holder for the Free Nodes tab. */
internal class FreeNodesController {
    var nodes by mutableStateOf<List<UiFreeNode>>(emptyList())
        private set
    var countries by mutableStateOf<List<Pair<String, String>>>(listOf("ALL" to "All Countries"))
        private set
    var country by mutableStateOf("ALL")
    var protocol by mutableStateOf("All")
    var search by mutableStateOf("")
    var loading by mutableStateOf(false)
        private set
    var pinging by mutableStateOf(false)
        private set
    var error by mutableStateOf<String?>(null)
        private set
    var sourcesOpen by mutableStateOf(false)
        private set
    var sources by mutableStateOf<List<FreeNodeSourceInfo>>(emptyList())
        private set
    var sourcesError by mutableStateOf<String?>(null)
        private set
    private var latencies by mutableStateOf<Map<String, UInt>>(emptyMap())
    private var started = false
    private var pendingConnect = false
    private var queuedCountry: String? = null

    fun ensureStarted(scope: CoroutineScope, context: android.content.Context) {
        if (started) return
        started = true
        loadCountries()
        refresh(scope, context)
    }

    fun loadCountries() {
        runCatching {
            freeNodeCountries().map { it.code to it.name }
        }.onSuccess { list ->
            countries = listOf("ALL" to "All Countries") + list.map { it.first to it.second }
        }
    }

    fun selectCountry(scope: CoroutineScope, context: android.content.Context, code: String) {
        if (country == code) return
        country = code
        if (loading) {
            queuedCountry = code
            return
        }
        refresh(scope, context)
    }

    fun refresh(scope: CoroutineScope, context: android.content.Context) {
        if (loading) return
        loading = true
        error = null
        val requested = country
        scope.launch(Dispatchers.IO) {
            val result = runCatching {
                EngineHolder.engine().fetchFreeNodes(requested.takeIf { it != "ALL" })
            }
            withContext(Dispatchers.Main) {
                result.onSuccess { fetched ->
                    if (requested == country) {
                        nodes = fetched.mapNotNull(::toUiNode)
                        latencies = emptyMap()
                    }
                    loading = false
                    val queued = queuedCountry
                    queuedCountry = null
                    if (queued != null && queued != requested) {
                        refresh(scope, context)
                    }
                }.onFailure { failure ->
                    error = describeThrowable(failure)
                    loading = false
                    val queued = queuedCountry
                    queuedCountry = null
                    if (queued != null && queued != requested) {
                        refresh(scope, context)
                    }
                }
            }
        }
    }

    fun visibleNodes(): List<UiFreeNode> {
        val needle = search.trim().lowercase()
        return nodes
            .filter { node ->
                (protocol == "All" || node.protocol == protocol) &&
                    (needle.isEmpty() ||
                        node.name.lowercase().contains(needle) ||
                        node.address.lowercase().contains(needle) ||
                        node.port.toString().contains(needle) ||
                        node.countryName.lowercase().contains(needle))
            }
            .sortedWith(
                compareBy(
                    { latencies[it.id] ?: UInt.MAX_VALUE },
                    { it.name.lowercase() },
                ),
            )
    }

    fun latency(id: String): UInt? = latencies[id]

    fun pingVisible(scope: CoroutineScope, done: (UiFreeNode?) -> Unit = {}) {
        if (pinging) return
        val targets = visibleNodes()
        if (targets.isEmpty()) return
        pinging = true
        scope.launch(Dispatchers.IO) {
            val result = runCatching {
                val pings = EngineHolder.engine().pingFreeNodes(targets.map { it.id })
                pings.mapNotNull { ping -> ping.latencyMs?.let { ping.id to it } }.toMap()
            }
            withContext(Dispatchers.Main) {
                result.onSuccess { measured ->
                    latencies = latencies + measured
                    pinging = false
                    if (pendingConnect) {
                        pendingConnect = false
                        done(fastestVisible())
                    } else {
                        done(null)
                    }
                }.onFailure { failure ->
                    error = describeThrowable(failure)
                    pinging = false
                }
            }
        }
    }

    fun fastestVisible(): UiFreeNode? = visibleNodes()
        .filter { latencies[it.id] != null }
        .minByOrNull { latencies.getValue(it.id) }

    fun queueConnectFastest() {
        pendingConnect = true
    }

    fun openSources(scope: CoroutineScope) {
        sourcesOpen = true
        if (sources.isNotEmpty()) return
        scope.launch(Dispatchers.IO) {
            val result = runCatching { EngineHolder.engine().getFreeNodeSources() }
            withContext(Dispatchers.Main) {
                result.onSuccess { sources = it }
                    .onFailure { sourcesError = describeThrowable(it) }
            }
        }
    }

    fun closeSources() {
        sourcesOpen = false
        sourcesError = null
    }

    fun toggleSource(index: Int, enabled: Boolean) {
        sources = sources.mapIndexed { position, source ->
            if (position == index) source.copy(enabled = enabled) else source
        }
    }

    fun addSource(name: String, url: String) {
        val trimmed = url.trim()
        if (!trimmed.startsWith("https://")) {
            sourcesError = "A custom source URL must start with https://"
            return
        }
        sources = sources + FreeNodeSourceInfo(
            name = name.trim().ifEmpty { "Custom source" },
            url = trimmed,
            enabled = true,
        )
        sourcesError = null
    }

    fun removeSource(index: Int) {
        sources = sources.filterIndexed { position, _ -> position != index }
    }

    fun resetSources() {
        sources = defaultFreeNodeSources()
        sourcesError = null
    }

    fun saveSources(scope: CoroutineScope) {
        val snapshot = sources
        scope.launch(Dispatchers.IO) {
            val result = runCatching { EngineHolder.engine().saveFreeNodeSources(snapshot) }
            withContext(Dispatchers.Main) {
                result.onSuccess {
                    sourcesOpen = false
                    sourcesError = null
                }.onFailure { sourcesError = describeThrowable(it) }
            }
        }
    }
}

private fun defaultFreeNodeSources(): List<FreeNodeSourceInfo> = listOf(
    FreeNodeSourceInfo(
        name = "V2ray Configs",
        url = "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
        enabled = true,
    ),
    FreeNodeSourceInfo(
        name = "Epodonios Configs",
        url = "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
        enabled = true,
    ),
    FreeNodeSourceInfo(
        name = "mfuu V2ray",
        url = "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray.txt",
        enabled = true,
    ),
)

private fun toUiNode(info: FreeNodeInfo): UiFreeNode? = runCatching {
    val json = JSONObject(info.profileJson)
    UiFreeNode(
        id = info.id,
        name = json.optString("name").ifBlank { json.optString("address") },
        address = json.optString("address"),
        port = json.optInt("port", 0),
        protocol = when (json.optString("protocol")) {
            "Vless" -> "VLESS"
            "Vmess" -> "VMess"
            "Trojan" -> "Trojan"
            "Shadowsocks" -> "Shadowsocks"
            else -> json.optString("protocol")
        },
        transport = json.optString("transport"),
        security = json.optString("security"),
        countryCode = info.countryCode,
        countryName = info.countryName,
        sourceName = info.sourceName,
        profileJson = info.profileJson,
    )
}.getOrNull()

@Composable
fun FreeNodesScreen(active: Boolean, onConnect: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val controller = remember { FreeNodesController() }
    var countryMenu by remember { mutableStateOf(false) }
    var sourcesDialog by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) { controller.ensureStarted(scope, context) }

    fun saveNode(node: UiFreeNode) {
        scope.launch(Dispatchers.IO) {
            runCatching {
                ProfileStore.saveFreeNode(context, profileWithGroup(node.profileJson, FREE_NODES_GROUP))
            }.onFailure {
                NetRustState.log("error", "FREE_NODES", describeThrowable(it))
            }
        }
    }

    fun connectNode(node: UiFreeNode) {
        scope.launch(Dispatchers.IO) {
            runCatching {
                ProfileStore.saveFreeNode(context, profileWithGroup(node.profileJson, FREE_NODES_GROUP))
            }.onSuccess {
                withContext(Dispatchers.Main) { onConnect() }
            }.onFailure {
                NetRustState.log("error", "FREE_NODES", describeThrowable(it))
            }
        }
    }

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("Free Nodes", fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text(
            "Public exits by country, with latency measured from this device.",
            fontSize = 11.sp,
            color = NetRustMuted,
        )
        Spacer(Modifier.height(10.dp))

        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box {
                OutlinedButton(onClick = { countryMenu = true }) {
                    Text(controller.countries.firstOrNull { it.first == controller.country }?.second ?: "Countries")
                }
                DropdownMenu(expanded = countryMenu, onDismissRequest = { countryMenu = false }) {
                    controller.countries.forEach { (code, name) ->
                        DropdownMenuItem(
                            text = { Text(if (code == "ALL") name else "$code  $name") },
                            onClick = {
                                countryMenu = false
                                controller.selectCountry(scope, context, code)
                            },
                        )
                    }
                }
            }
            OutlinedButton(onClick = { controller.refresh(scope, context) }, enabled = !controller.loading) {
                Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("Refresh")
            }
            OutlinedButton(onClick = { controller.pingVisible(scope) }, enabled = !controller.pinging) {
                Text(if (controller.pinging) "Pinging..." else "Ping Visible")
            }
            Button(
                onClick = {
                    if (!active) {
                        val fastest = controller.fastestVisible()
                        if (fastest != null) {
                            connectNode(fastest)
                        } else {
                            controller.queueConnectFastest()
                            controller.pingVisible(scope) { node ->
                                if (node != null) connectNode(node)
                            }
                        }
                    }
                },
                enabled = !active,
            ) {
                Text("Connect Fastest")
            }
            OutlinedButton(onClick = {
                sourcesDialog = true
                controller.openSources(scope)
            }) {
                Text("Sources")
            }
        }

        Spacer(Modifier.height(8.dp))
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            PROTOCOL_FILTERS.forEach { filter ->
                FilterChip(
                    selected = controller.protocol == filter,
                    onClick = { controller.protocol = filter },
                    label = { Text(filter, fontSize = 11.sp) },
                )
            }
        }
        OutlinedTextField(
            value = controller.search,
            onValueChange = { controller.search = it },
            modifier = Modifier.fillMaxWidth(),
            placeholder = { Text("Search name, host, port...", fontSize = 12.sp) },
            singleLine = true,
            textStyle = androidx.compose.ui.text.TextStyle(fontSize = 12.sp),
        )

        controller.error?.let {
            Spacer(Modifier.height(8.dp))
            Text(it, color = NetRustOrange, fontSize = 11.sp, maxLines = 3, overflow = TextOverflow.Ellipsis)
        }
        if (controller.loading && controller.nodes.isEmpty()) {
            Spacer(Modifier.height(24.dp))
            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(modifier = Modifier.size(28.dp))
            }
        }

        Spacer(Modifier.height(8.dp))
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(controller.visibleNodes(), key = { it.id }) { node ->
                FreeNodeCard(
                    node = node,
                    latency = controller.latency(node.id),
                    canConnect = !active,
                    onSave = { saveNode(node) },
                    onConnect = { connectNode(node) },
                )
            }
        }
    }

    if (sourcesDialog) {
        FreeNodeSourcesDialog(
            controller = controller,
            scope = scope,
            onDismiss = {
                sourcesDialog = false
                controller.closeSources()
            },
            onSave = {
                controller.saveSources(scope)
                sourcesDialog = false
            },
        )
    }
}

@Composable
private fun FreeNodeCard(
    node: UiFreeNode,
    latency: UInt?,
    canConnect: Boolean,
    onSave: () -> Unit,
    onConnect: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = NetRustSurface,
        border = BorderStroke(1.dp, NetRustSurfaceHigh),
    ) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(countryFlagEmoji(node.countryCode), fontSize = 16.sp)
                Spacer(Modifier.width(6.dp))
                Text(node.countryName, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.width(6.dp))
                Badge(node.protocol, NetRustBlue)
                Spacer(Modifier.width(4.dp))
                Badge(node.transport.uppercase(), NetRustMuted)
                if (node.security != "None") {
                    Spacer(Modifier.width(4.dp))
                    Badge(node.security.uppercase(), NetRustOrange)
                }
                Spacer(Modifier.weight(1f))
                LatencyLabel(latency)
            }
            Spacer(Modifier.height(6.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        node.name,
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        "${node.address}:${node.port}",
                        fontSize = 10.sp,
                        color = NetRustMuted,
                    )
                }
                TextButton(onClick = onSave) { Text("Save", fontSize = 11.sp) }
                Button(
                    onClick = onConnect,
                    enabled = canConnect,
                    contentPadding = ButtonDefaults.ContentPadding,
                ) {
                    Text("Connect", fontSize = 11.sp)
                }
            }
        }
    }
}

@Composable
private fun Badge(text: String, color: Color) {
    Surface(
        shape = RoundedCornerShape(5.dp),
        color = color.copy(alpha = 0.16f),
    ) {
        Text(
            text,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
            fontSize = 9.sp,
            color = color,
            fontWeight = FontWeight.SemiBold,
        )
    }
}

@Composable
private fun LatencyLabel(latency: UInt?) {
    val (label, color) = when (val value = latency) {
        null -> "-- ms" to NetRustMuted
        else -> when {
            value < 120u -> "${value.toInt()} ms" to NetRustGreen
            value <= 250u -> "${value.toInt()} ms" to Color(0xFFFBC02D)
            else -> "${value.toInt()} ms" to Color(0xFFE53935)
        }
    }
    Text(label, fontSize = 11.sp, color = color, fontWeight = FontWeight.SemiBold)
}

@Composable
private fun FreeNodeSourcesDialog(
    controller: FreeNodesController,
    scope: CoroutineScope,
    onDismiss: () -> Unit,
    onSave: () -> Unit,
) {
    var name by remember { mutableStateOf("") }
    var url by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Free Node Sources", fontSize = 16.sp, fontWeight = FontWeight.Bold) },
        text = {
            Column {
                Text(
                    "V2Nodes is always queried first. These HTTPS fallback feeds are used when it is unreachable.",
                    fontSize = 11.sp,
                    color = NetRustMuted,
                )
                Spacer(Modifier.height(8.dp))
                controller.sources.forEachIndexed { index, source ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = source.enabled,
                            onCheckedChange = { controller.toggleSource(index, it) },
                        )
                        Column(Modifier.weight(1f)) {
                            Text(source.name, fontSize = 11.sp)
                            Text(
                                source.url,
                                fontSize = 9.sp,
                                color = NetRustMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        TextButton(onClick = { controller.removeSource(index) }) {
                            Text("Remove", fontSize = 9.sp, color = NetRustOrange)
                        }
                    }
                }
                controller.sourcesError?.let {
                    Text(it, color = NetRustOrange, fontSize = 10.sp)
                }
                Spacer(Modifier.height(6.dp))
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Name", fontSize = 10.sp) },
                    singleLine = true,
                    textStyle = androidx.compose.ui.text.TextStyle(fontSize = 11.sp),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    label = { Text("HTTPS feed URL", fontSize = 10.sp) },
                    singleLine = true,
                    textStyle = androidx.compose.ui.text.TextStyle(fontSize = 11.sp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Row {
                    TextButton(onClick = { controller.addSource(name, url); name = ""; url = "" }) {
                        Text("Add", fontSize = 11.sp)
                    }
                    TextButton(onClick = { controller.resetSources() }) {
                        Text("Reset defaults", fontSize = 11.sp)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onSave) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}
