package com.netrust.app.ui

import com.netrust.app.sanitizeDisplayName
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import uniffi.netrust_ffi.FreeNodeDetailsInfo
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
    var banner by mutableStateOf<String?>(null)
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
    private var queuedKey: String? = null
    private val cache = mutableMapOf<String, List<UiFreeNode>>()

    var savedIds by mutableStateOf<Set<String>>(emptySet())
        private set
    var detailsNode by mutableStateOf<UiFreeNode?>(null)
        private set
    var detailsInfo by mutableStateOf<FreeNodeDetailsInfo?>(null)
        private set
    var detailsLoading by mutableStateOf(false)
        private set
    var detailsError by mutableStateOf<String?>(null)
        private set

    fun ensureStarted(scope: CoroutineScope, context: android.content.Context) {
        if (started) return
        started = true
        loadCountries()
        loadSavedIds(scope, context)
        refresh(scope, context)
    }

    private fun loadSavedIds(scope: CoroutineScope, context: android.content.Context) {
        scope.launch {
            val profiles = withContext(Dispatchers.IO) {
                runCatching { ProfileStore.all(context) }.getOrDefault(emptyList())
            }.filter { it.group.equals(FREE_NODES_GROUP, ignoreCase = true) && it.json.isNotBlank() }
            val ids = if (profiles.isEmpty()) {
                emptySet()
            } else {
                runFfiIo(FREE_NODES_LOCAL_TIMEOUT_MS) {
                    val engine = EngineHolder.engine()
                    profiles
                        .mapNotNull { profile -> runCatching { engine.freeNodeId(profile.json) }.getOrNull() }
                        .toSet()
                }?.getOrNull().orEmpty()
            }
            savedIds = savedIds + ids
        }
    }

    fun markSaved(id: String) {
        savedIds = savedIds + id
    }

    fun unmarkSaved(id: String) {
        savedIds = savedIds - id
    }

    fun isSaved(id: String): Boolean = id in savedIds

    fun openDetails(scope: CoroutineScope, node: UiFreeNode) {
        detailsNode = node
        detailsInfo = null
        detailsLoading = true
        detailsError = null
        scope.launch {
            val result = runFfiIo(FREE_NODES_LOCAL_TIMEOUT_MS) {
                EngineHolder.engine().freeNodeDetails(node.profileJson)
            }.orTimeout("Timed out while loading node details.")
            if (detailsNode?.id != node.id) return@launch
            detailsLoading = false
            result.onSuccess { detailsInfo = it }
                .onFailure { detailsError = describeThrowable(it) }
        }
    }

    fun closeDetails() {
        detailsNode = null
        detailsInfo = null
        detailsLoading = false
        detailsError = null
    }

    fun loadCountries() {
        runCatching {
            freeNodeCountries().map { it.code to it.name }
        }.onSuccess { list ->
            countries = listOf("ALL" to "All Countries") + list.map { it.first to it.second }
        }
    }

    private fun cacheKey(): String = country

    fun selectCountry(scope: CoroutineScope, context: android.content.Context, code: String) {
        if (country == code) return
        country = code
        val key = cacheKey()
        if (loading) {
            queuedKey = key
            return
        }
        cache[key]?.let {
            nodes = it
            latencies = emptyMap()
            error = null
            banner = null
            return
        }
        refresh(scope, context)
    }

    fun refresh(
        scope: CoroutineScope,
        context: android.content.Context,
        force: Boolean = false,
    ) {
        if (loading) return
        val key = cacheKey()
        if (!force) {
            cache[key]?.let {
                nodes = it
                latencies = emptyMap()
                error = null
                banner = null
                return
            }
        }
        loading = true
        error = null
        banner = null
        val requestedCountry = country
        val requestedKey = key
        scope.launch {
            val result = runFfiIo(FREE_NODES_REFRESH_TIMEOUT_MS) {
                if (force) EngineHolder.engine().clearFreeNodeCache()
                EngineHolder.engine().fetchFreeNodeCatalogReport(
                    requestedCountry.takeIf { it != "ALL" },
                    force,
                )
            }.orTimeout("Timed out while refreshing Free Nodes.")
            result.onSuccess { report ->
                val mapped = report.nodes.mapNotNull(::toUiNode)
                if (cache.size >= 512 && !cache.containsKey(requestedKey)) {
                    cache.clear()
                }
                cache[requestedKey] = mapped
                if (requestedKey == cacheKey()) {
                    nodes = mapped
                    latencies = emptyMap()
                    banner = when {
                        report.refreshFailed -> "Showing cached list — refresh failed"
                        else -> skippedSourcesBanner(report.failedSources)
                    }
                    error = null
                }
                loadCountries()
            }.onFailure { failure ->
                if (requestedKey == cacheKey()) {
                    val retained = nodes.ifEmpty { cache[requestedKey].orEmpty() }
                    if (retained.isNotEmpty()) {
                        nodes = retained
                        banner = "Showing cached list — refresh failed"
                        error = null
                    } else {
                        error = describeThrowable(failure)
                        banner = null
                    }
                }
            }
            loading = false
            val queued = queuedKey
            queuedKey = null
            if (queued != null && queued != requestedKey) {
                refresh(scope, context)
            }
        }
    }

    fun hardRefresh(scope: CoroutineScope, context: android.content.Context) {
        cache.clear()
        refresh(scope, context, force = true)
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
                    { protocolPriority(it.protocol) },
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
        scope.launch {
            val result = runFfiIo(FREE_NODES_PING_TIMEOUT_MS) {
                val pings = EngineHolder.engine().pingFreeNodes(targets.map { it.id })
                pings.mapNotNull { ping -> ping.latencyMs?.let { ping.id to it } }.toMap()
            }.orTimeout("Timed out while pinging Free Nodes.")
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
                banner = "Latency check failed or timed out — try again."
                pinging = false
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
        scope.launch {
            val result = runFfiIo(FREE_NODES_LOCAL_TIMEOUT_MS) {
                EngineHolder.engine().getFreeNodeSources()
            }.orTimeout("Timed out while loading Free Nodes sources.")
            result.onSuccess { sources = it }
                .onFailure { sourcesError = describeThrowable(it) }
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

    fun resetSourcesFromEngine(scope: CoroutineScope) {
        scope.launch {
            val result = runFfiIo(FREE_NODES_LOCAL_TIMEOUT_MS) {
                EngineHolder.engine().defaultFreeNodeSources()
            }.orTimeout("Timed out while resetting Free Nodes sources.")
            result.onSuccess {
                sources = it
                sourcesError = null
            }.onFailure {
                sourcesError = describeThrowable(it)
            }
        }
    }

    fun saveSources(scope: CoroutineScope, onSaved: () -> Unit = {}) {
        val snapshot = sources
        scope.launch {
            val result = runFfiIo(FREE_NODES_LOCAL_TIMEOUT_MS) {
                EngineHolder.engine().saveFreeNodeSources(snapshot)
            }.orTimeout("Timed out while saving Free Nodes sources.")
            result.onSuccess {
                sourcesOpen = false
                sourcesError = null
                cache.clear()
                onSaved()
            }.onFailure { sourcesError = describeThrowable(it) }
        }
    }
}

private fun protocolPriority(protocol: String): Int = when (protocol) {
    "VLESS", "Trojan" -> 0
    "Shadowsocks" -> 2
    else -> 1
}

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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FreeNodesScreen(active: Boolean, onConnect: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val controller = remember { FreeNodesController() }
    val clipboard = LocalClipboardManager.current
    val snackbarHostState = remember { SnackbarHostState() }
    var countryMenu by remember { mutableStateOf(false) }
    var sourcesDialog by remember { mutableStateOf(false) }
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val snapshot by NetRustState.snapshot.collectAsState()
    val activeProfileId by NetRustState.activeProfileId.collectAsState()
    val switchingProfile by NetRustState.switchingProfile.collectAsState()
    val switchFeedback by NetRustState.switchFeedback.collectAsState()
    var activeProfileJson by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) { controller.ensureStarted(scope, context) }
    LaunchedEffect(activeProfileId) {
        activeProfileJson = withContext(Dispatchers.IO) {
            activeProfileId?.let { id ->
                ProfileStore.all(context).firstOrNull { it.id == id }?.json
            }
        }
    }
    LaunchedEffect(switchFeedback?.eventId) {
        val feedback = switchFeedback ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(feedback.message)
        NetRustState.consumeProfileSwitchFeedback(feedback.eventId)
    }

    fun notify(message: String) {
        scope.launch { snackbarHostState.showSnackbar(message) }
    }

    fun saveNode(node: UiFreeNode) {
        controller.markSaved(node.id)
        notify("Saved to Profiles / Free Nodes")
        scope.launch(Dispatchers.IO) {
            val result = runCatching {
                ProfileStore.saveFreeNode(context, profileWithGroup(node.profileJson, FREE_NODES_GROUP))
            }
            withContext(Dispatchers.Main) {
                result.onFailure {
                    controller.unmarkSaved(node.id)
                    NetRustState.log("error", "FREE_NODES", describeThrowable(it))
                    notify("Could not save profile")
                }
            }
        }
    }

    fun connectNode(node: UiFreeNode) {
        scope.launch(Dispatchers.IO) {
            runCatching {
                ProfileStore.saveFreeNode(context, profileWithGroup(node.profileJson, FREE_NODES_GROUP))
            }.onSuccess {
                controller.markSaved(node.id)
                withContext(Dispatchers.Main) { onConnect() }
            }.onFailure {
                NetRustState.log("error", "FREE_NODES", describeThrowable(it))
            }
        }
    }

    fun switchNode(node: UiFreeNode) {
        if (!snapshot.connected || switchingProfile != null) return
        scope.launch {
            val saved = withContext(Dispatchers.IO) {
                runCatching {
                    ProfileStore.saveFreeNode(
                        context,
                        profileWithGroup(node.profileJson, FREE_NODES_GROUP),
                    )
                }.getOrNull()
            }
            if (saved == null) {
                NetRustState.log("error", "FREE_NODES", "Could not save free node for live switch")
                notify("Could not save free node")
                return@launch
            }
            controller.markSaved(node.id)
            val routingJson = withContext(Dispatchers.IO) {
                RoutingStore.load(context).policy.toJson()
            }
            switchProfileLiveWithFeedback(
                context,
                saved.id,
                saved.name,
                saved.json,
                routingJson,
            )
        }
    }

    Box(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize().padding(16.dp)) {
            Text("Free Nodes", fontSize = 22.sp, fontWeight = FontWeight.Bold)
            Text(
                "Public exits by country, with latency measured from this device.",
                fontSize = 11.sp,
                color = NetRustMuted,
            )
            Spacer(Modifier.height(10.dp))

            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(Modifier.weight(1f)) {
                    OutlinedButton(
                        onClick = { countryMenu = true },
                        modifier = Modifier.fillMaxWidth(),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text(
                            controller.countries.firstOrNull { it.first == controller.country }?.second
                                ?: "Countries",
                            fontSize = 11.sp,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    DropdownMenu(expanded = countryMenu, onDismissRequest = { countryMenu = false }) {
                        controller.countries.forEach { (code, name) ->
                            DropdownMenuItem(
                                text = { Text(if (code == "ALL") name else "$code  $name", fontSize = 12.sp) },
                                onClick = {
                                    countryMenu = false
                                    controller.selectCountry(scope, context, code)
                                },
                            )
                        }
                    }
                }
                OutlinedButton(
                    onClick = { controller.hardRefresh(scope, context) },
                    enabled = !controller.loading,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                ) {
                    Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Refresh", fontSize = 11.sp, maxLines = 1, softWrap = false)
                }
            }

            Spacer(Modifier.height(6.dp))
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedButton(
                    onClick = { controller.pingVisible(scope) },
                    enabled = !controller.pinging,
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 2.dp, vertical = 7.dp),
                ) {
                    Text(
                        if (controller.pinging) "Pinging..." else "Ping Visible",
                        fontSize = 10.sp,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis,
                    )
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
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 2.dp, vertical = 7.dp),
                ) {
                    Text(
                        "Connect Fastest",
                        fontSize = 10.sp,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                OutlinedButton(
                    onClick = {
                        sourcesDialog = true
                        controller.openSources(scope)
                    },
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 2.dp, vertical = 7.dp),
                ) {
                    Text(
                        "Sources",
                        fontSize = 10.sp,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            Spacer(Modifier.height(8.dp))
            LazyRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                contentPadding = PaddingValues(horizontal = 2.dp, vertical = 2.dp),
            ) {
                items(PROTOCOL_FILTERS) { filter ->
                    FilterChip(
                        selected = controller.protocol == filter,
                        onClick = { controller.protocol = filter },
                        label = { Text(protocolChipLabel(filter), fontSize = 11.sp, maxLines = 1) },
                        colors = FilterChipDefaults.filterChipColors(
                            labelColor = NetRustMuted,
                            selectedContainerColor = NetRustPillBlue,
                            selectedLabelColor = NetRustAccentLight,
                        ),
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

            if (controller.loading && controller.nodes.isEmpty()) {
                Spacer(Modifier.height(24.dp))
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(modifier = Modifier.size(28.dp))
                }
            }

            Spacer(Modifier.height(8.dp))
            val visibleNodes = controller.visibleNodes()
            LazyColumn(
                modifier = Modifier.weight(1f).fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                controller.banner?.let { bannerText ->
                    item(key = "free_nodes_banner") {
                        Surface(
                            color = NetRustSurfaceHigh,
                            shape = RoundedCornerShape(10.dp),
                        ) {
                            Text(
                                bannerText,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 8.dp),
                                fontSize = 11.sp,
                                color = NetRustMuted,
                            )
                        }
                    }
                }
                controller.error?.let { rawError ->
                    item(key = "free_nodes_error") {
                        FreeNodesErrorCard(
                            rawError = rawError,
                            onRetry = { controller.hardRefresh(scope, context) },
                            onManageSources = {
                                sourcesDialog = true
                                controller.openSources(scope)
                            },
                        )
                    }
                }
                if (!controller.loading && controller.error == null &&
                    visibleNodes.isEmpty()
                ) {
                    item(key = "free_nodes_empty") {
                        Box(
                            Modifier
                                .fillMaxWidth()
                                .padding(vertical = 32.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                if (controller.loading) "Loading free nodes…" else "No free nodes match this filter.",
                                fontSize = 12.sp,
                                color = NetRustMuted,
                            )
                        }
                    }
                }
                items(visibleNodes, key = { it.id }) { node ->
                    val activeNode = activeProfileJson?.let { json ->
                        profileIdentityMatches(json, node.profileJson)
                    } == true
                    FreeNodeCard(
                        node = node,
                        latency = controller.latency(node.id),
                        saved = controller.isSaved(node.id),
                        connected = snapshot.connected,
                        active = snapshot.active,
                        activeNode = activeNode,
                        switching = switchingProfile != null,
                        onDetails = { controller.openDetails(scope, node) },
                        onSave = { saveNode(node) },
                        onConnect = { connectNode(node) },
                        onSwitch = { switchNode(node) },
                    )
                }
            }
        }

        SnackbarHost(
            hostState = snackbarHostState,
            modifier = Modifier.align(Alignment.BottomCenter).padding(16.dp),
        )
    }

    controller.detailsNode?.let { node ->
        ModalBottomSheet(
            onDismissRequest = { controller.closeDetails() },
            sheetState = sheetState,
            containerColor = NetRustSurface,
        ) {
            FreeNodeDetailsSheet(
                node = node,
                details = controller.detailsInfo,
                loading = controller.detailsLoading,
                error = controller.detailsError,
                saved = controller.isSaved(node.id),
                onCopy = {
                    val uri = controller.detailsInfo?.shareUri.orEmpty()
                    if (uri.isNotEmpty()) {
                        clipboard.setText(AnnotatedString(uri))
                        notify("Share URI copied to the clipboard")
                    }
                },
                onSave = { saveNode(node) },
                onConnect = {
                    if (!active) {
                        connectNode(node)
                        controller.closeDetails()
                    }
                },
                onDismiss = { controller.closeDetails() },
            )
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
                controller.saveSources(scope) {
                    controller.hardRefresh(scope, context)
                }
                sourcesDialog = false
            },
        )
    }
}

@Composable
private fun FreeNodesErrorCard(
    rawError: String,
    onRetry: () -> Unit,
    onManageSources: () -> Unit,
) {
    val presentation = remember(rawError) { formatFreeNodesError(rawError) }
    var showTechnical by remember(rawError) { mutableStateOf(false) }
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = NetRustSurface,
        border = BorderStroke(1.dp, NetRustBlue.copy(alpha = 0.4f)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                presentation.title,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                presentation.message,
                fontSize = 12.sp,
                lineHeight = 17.sp,
                color = NetRustMuted,
            )
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Button(
                    onClick = onRetry,
                    modifier = Modifier.heightIn(min = 44.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = NetRustBlue),
                ) {
                    Text("Retry", fontSize = 12.sp)
                }
                OutlinedButton(
                    onClick = onManageSources,
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text("Manage Sources", fontSize = 12.sp, maxLines = 1)
                }
            }
            TextButton(
                onClick = { showTechnical = !showTechnical },
                modifier = Modifier.heightIn(min = 40.dp),
                contentPadding = PaddingValues(0.dp),
            ) {
                Text(
                    if (showTechnical) "Hide technical details" else "Technical details",
                    fontSize = 11.sp,
                    color = NetRustBlue,
                )
            }
            if (showTechnical) {
                Surface(
                    color = NetRustBackground,
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        presentation.technical,
                        fontSize = 11.sp,
                        lineHeight = 15.sp,
                        color = NetRustMuted,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(10.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun FreeNodeCard(
    node: UiFreeNode,
    latency: UInt?,
    saved: Boolean,
    connected: Boolean,
    active: Boolean,
    activeNode: Boolean,
    switching: Boolean,
    onDetails: () -> Unit,
    onSave: () -> Unit,
    onConnect: () -> Unit,
    onSwitch: () -> Unit,
) {
    val actionState = freeNodeActionState(connected, active, activeNode, switching)
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = NetRustSurface,
        border = BorderStroke(1.dp, NetRustSurfaceHigh),
    ) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(countryFlagEmoji(node.countryCode), fontSize = 16.sp)
                Spacer(Modifier.width(6.dp))
                Text(
                    node.countryName,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                LatencyLabel(latency, Modifier.width(58.dp))
            }
            Spacer(Modifier.height(5.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Badge(node.protocol, NetRustBlue)
                Spacer(Modifier.width(4.dp))
                Badge(node.transport.uppercase(), NetRustMuted)
                if (node.security != "None") {
                    Spacer(Modifier.width(4.dp))
                    Badge(node.security.uppercase(), NetRustOrange)
                }
                Spacer(Modifier.weight(1f))
                Badge(
                    node.sourceName,
                    if (node.sourceName == "V2Nodes") NetRustGreen else NetRustMuted,
                    Modifier.widthIn(max = 96.dp),
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(
                sanitizeDisplayName(node.name),
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                "${node.address}:${node.port}",
                fontSize = 10.sp,
                color = NetRustMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(6.dp))
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TextButton(
                    onClick = onDetails,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                ) {
                    Text("Details", fontSize = 11.sp)
                }
                TextButton(
                    onClick = onSave,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                    colors = ButtonDefaults.textButtonColors(
                        contentColor = if (saved) NetRustGreen else NetRustMuted,
                    ),
                ) {
                    Text(if (saved) "✓ Saved" else "Save", fontSize = 11.sp, maxLines = 1)
                }
                if (actionState.showSwitch) {
                    Button(
                        onClick = onSwitch,
                        enabled = actionState.switchEnabled,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                    ) {
                        Text(actionState.label, fontSize = 11.sp, maxLines = 1, softWrap = false)
                    }
                } else {
                    Button(
                        onClick = onConnect,
                        enabled = actionState.connectEnabled,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                    ) {
                        Text(actionState.label, fontSize = 11.sp, maxLines = 1, softWrap = false)
                    }
                }
            }
        }
    }
}

@Composable
private fun FreeNodeDetailsSheet(
    node: UiFreeNode,
    details: FreeNodeDetailsInfo?,
    loading: Boolean,
    error: String?,
    saved: Boolean,
    onCopy: () -> Unit,
    onSave: () -> Unit,
    onConnect: () -> Unit,
    onDismiss: () -> Unit,
) {
    val snapshot by NetRustState.snapshot.collectAsState()
    Column(
        Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp)
            .padding(bottom = 28.dp),
    ) {
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text("Server Details", fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "${node.countryName} · ${node.protocol} · ${node.transport.uppercase()}",
                        fontSize = 10.sp,
                        color = NetRustMuted,
                    )
                    Spacer(Modifier.width(5.dp))
                    Badge(
                        node.sourceName,
                        if (node.sourceName == "V2Nodes") NetRustGreen else NetRustMuted,
                    )
                }
            }
            TextButton(onClick = onDismiss) { Text("Close", fontSize = 11.sp) }
        }
        Spacer(Modifier.height(8.dp))
        when {
            loading -> Box(
                Modifier.fillMaxWidth().height(160.dp),
                contentAlignment = Alignment.Center,
            ) {
                CircularProgressIndicator(modifier = Modifier.size(28.dp))
            }
            error != null -> Text(
                error,
                color = NetRustOrange,
                fontSize = 11.sp,
                maxLines = 5,
                overflow = TextOverflow.Ellipsis,
            )
            details != null -> {
                Text(
                    sanitizeDisplayName(node.name),
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                if (snapshot.connected) {
                    Spacer(Modifier.height(5.dp))
                    Text(
                        ltr(
                            "Active session · " +
                                formatSessionDuration(snapshot.sessionUptimeSeconds()),
                        ),
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = NetRustGreen,
                    )
                }
                Spacer(Modifier.height(8.dp))
                DetailRow("Protocol Type", details.protocolType)
                DetailRow("Server", details.server)
                DetailRow("Port", details.port)
                DetailRow("Credential", details.credential)
                DetailRow("Method", details.method)
                DetailRow("Flow", details.flow)
                DetailRow("Encryption", details.encryption)
                DetailRow("Security", details.security)
                DetailRow("SNI", details.sni)
                DetailRow("ALPN", details.alpn)
                DetailRow("Network", details.network)
                DetailRow("Fingerprint", details.fingerprint)
                DetailRow("Header Type", details.headerType)
                DetailRow("Reality Public Key", details.realityPublicKey)
                DetailRow("Reality Short ID", details.realityShortId)
                DetailRow("Path", details.path)
                DetailRow("Host Header", details.hostHeader)
                DetailRow("Service Name", details.serviceName)
                DetailRow("Mode", details.mode)
                DetailRow("Remark", sanitizeDisplayName(details.remark))
                if (details.shareUri.isNotBlank()) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "SHARE URI",
                        fontSize = 9.sp,
                        color = NetRustMuted,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        details.shareUri,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Spacer(Modifier.height(14.dp))
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedButton(
                        onClick = onCopy,
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(horizontal = 4.dp, vertical = 7.dp),
                    ) {
                        Text("Copy URI", fontSize = 10.sp, maxLines = 1, softWrap = false)
                    }
                    OutlinedButton(
                        onClick = onSave,
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(horizontal = 4.dp, vertical = 7.dp),
                    ) {
                        Text(
                            if (saved) "✓ Saved" else "Save",
                            fontSize = 10.sp,
                            maxLines = 1,
                            softWrap = false,
                            color = if (saved) NetRustGreen else NetRustMuted,
                        )
                    }
                    Button(
                        onClick = onConnect,
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(horizontal = 4.dp, vertical = 7.dp),
                    ) {
                        Text("Connect", fontSize = 10.sp, maxLines = 1, softWrap = false)
                    }
                }
            }
        }
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    if (value.isBlank()) return
    Column(Modifier.fillMaxWidth().padding(vertical = 3.dp)) {
        Text(
            label.uppercase(),
            fontSize = 9.sp,
            color = NetRustMuted,
            fontWeight = FontWeight.SemiBold,
        )
        Text(value, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun Badge(text: String, color: Color, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(5.dp),
        color = color.copy(alpha = 0.16f),
    ) {
        Text(
            text,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
            fontSize = 9.sp,
            color = color,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun LatencyLabel(latency: UInt?, modifier: Modifier = Modifier) {
    val (label, color) = when (val value = latency) {
        null -> "-- ms" to NetRustMuted
        else -> when {
            value < 120u -> "${value.toInt()} ms" to NetRustGreen
            value <= 250u -> "${value.toInt()} ms" to Color(0xFFFBC02D)
            else -> "${value.toInt()} ms" to Color(0xFFE53935)
        }
    }
    Text(
        label,
        modifier = modifier,
        fontSize = 11.sp,
        color = color,
        fontWeight = FontWeight.SemiBold,
        textAlign = TextAlign.End,
        maxLines = 1,
    )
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
                    "Free Nodes loads every enabled source below. Unavailable sources are skipped instead of failing the whole page.",
                    fontSize = 11.sp,
                    color = NetRustMuted,
                )
                Spacer(Modifier.height(8.dp))
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 260.dp),
                ) {
                    itemsIndexed(
                        items = controller.sources,
                        key = { index, source -> "${index}_${source.url}" },
                    ) { index, source ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = source.enabled,
                                onCheckedChange = { controller.toggleSource(index, it) },
                            )
                            Column(Modifier.weight(1f)) {
                                Text(
                                    source.name,
                                    fontSize = 11.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    source.url,
                                    fontSize = 9.sp,
                                    color = NetRustMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            TextButton(onClick = { controller.removeSource(index) }) {
                                Text("Remove", fontSize = 9.sp, color = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                    item { HorizontalDivider(color = NetRustMuted.copy(alpha = 0.2f)) }
                }
                controller.sourcesError?.let {
                    Text(it, color = MaterialTheme.colorScheme.error, fontSize = 10.sp)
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
                    TextButton(onClick = { controller.resetSourcesFromEngine(scope) }) {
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
