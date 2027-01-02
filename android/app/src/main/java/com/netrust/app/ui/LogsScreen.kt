@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package com.netrust.app.ui

import android.os.Build
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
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
import com.netrust.app.BuildConfig
import com.netrust.app.LifecycleDiag
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/** Info/Logs tab: Info | Logs segmented switcher over updates, links, logs. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun LogsScreen() {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    val snapshot by NetRustState.snapshot.collectAsState()
    val logs by NetRustState.logs.collectAsState()
    val updateState by UpdateManager.state.collectAsState()
    var segment by rememberSaveable { mutableStateOf("info") }
    var filter by remember { mutableStateOf("ALL") }
    val listState = rememberLazyListState()

    // Restore persisted channel/skip settings once when the screen opens.
    androidx.compose.runtime.LaunchedEffect(Unit) {
        UpdateManager.restore(context)
    }

    val counts = remember(logs) { LogSeverityPolicy.counts(logs) }
    val visible = remember(logs, filter) {
        logs.filter { LogSeverityPolicy.matches(it, filter) }
    }
    val stateColor = when {
        snapshot.connected -> NetRustBlue
        snapshot.failed -> MaterialTheme.colorScheme.error
        snapshot.busy -> NetRustOrange
        else -> NetRustMuted
    }
    val copyDiag: () -> Unit = {
        scope.launch {
            val diagnostic = withContext(Dispatchers.IO) {
                LifecycleDiag.tail(context, 120)
            }
            clipboard.setText(
                AnnotatedString(
                    "== Lifecycle (last 120) ==\n" +
                        diagnostic.ifBlank { "(no lifecycle entries yet)" } +
                        "\n\n== Visible engine logs ==\n" +
                        visible.joinToString("\n"),
                ),
            )
        }
    }

    Column(
        modifier = Modifier.fillMaxSize().padding(horizontal = 20.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Spacer(Modifier.height(10.dp))
        Text("Info & Logs", fontSize = 26.sp, fontWeight = FontWeight.Bold)
        Text(
            "App identity, channel-aware updates, official links, and session diagnostics.",
            fontSize = 12.sp,
            color = NetRustMuted,
        )
        SegmentSwitcher(
            selected = segment,
            onSelect = { segment = it },
        )
        if (segment == "logs") {
            LogsSegmentContent(
                snapshot = snapshot,
                logs = logs,
                visible = visible,
                counts = counts,
                filter = filter,
                onFilterChange = { filter = it },
                stateColor = stateColor,
                listState = listState,
                onCopyAll = { clipboard.setText(AnnotatedString(visible.joinToString("\n"))) },
                onCopyDiag = copyDiag,
                onClear = { NetRustState.clearLogs() },
            )
        } else {
            InfoSegmentContent(
                snapshot = snapshot,
                updateState = updateState,
                onToggleNightly = { enabled ->
                    UpdateManager.setReceiveNightly(context, enabled)
                    scope.launch { UpdateManager.check(context, manual = true) }
                },
                onCheck = { scope.launch { UpdateManager.check(context, manual = true) } },
                onDownload = { scope.launch { UpdateManager.download(context) } },
                onCancel = { UpdateManager.cancelDownload() },
                onInstall = { ready ->
                    UpdateManager.install(context, File(ready), updateState.sha256)
                },
                onSkip = { UpdateManager.skipVersion(context) },
                onOpenLogs = { segment = "logs" },
                onCopyDiag = copyDiag,
            )
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun SegmentSwitcher(selected: String, onSelect: (String) -> Unit) {
    Surface(
        color = NetRustSurface,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(3.dp),
            horizontalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            listOf("info" to "Info", "logs" to "Logs").forEach { (key, label) ->
                val active = selected == key
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .background(
                            if (active) NetRustBlue.copy(alpha = 0.24f) else Color.Transparent,
                            RoundedCornerShape(9.dp),
                        )
                        .border(
                            1.dp,
                            if (active) NetRustBlue else Color.Transparent,
                            RoundedCornerShape(9.dp),
                        )
                        .clickable { onSelect(key) }
                        .padding(vertical = 8.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        label,
                        fontSize = 12.sp,
                        fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                        color = if (active) Color(0xFF90CAF9) else NetRustMuted,
                    )
                }
            }
        }
    }
}

@Composable
private fun InfoCard(title: String, content: @Composable () -> Unit) {
    Surface(
        color = NetRustSurface,
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                title,
                fontSize = 9.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.2.sp,
                color = NetRustMuted,
            )
            content()
        }
    }
}

@Composable
private fun ColumnScope.InfoSegmentContent(
    snapshot: VpnSnapshot,
    updateState: UpdateUiState,
    onToggleNightly: (Boolean) -> Unit,
    onCheck: () -> Unit,
    onDownload: () -> Unit,
    onCancel: () -> Unit,
    onInstall: (String) -> Unit,
    onSkip: () -> Unit,
    onOpenLogs: () -> Unit,
    onCopyDiag: () -> Unit,
) {
    val context = LocalContext.current
    val nightlyBuild = UpdatePolicy.isNightlyBuild(BuildConfig.VERSION_NAME)
    val legacyBuild = BuildConfig.LEGACY_EDITION
    val busy = updateState.checking || updateState.downloading
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .weight(1f)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        InfoCard("APP IDENTITY") {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("NetRust", fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Text(ltr("v${BuildConfig.VERSION_NAME}"), fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                Surface(
                    color = when {
                        legacyBuild -> NetRustBlue
                        nightlyBuild -> NetRustOrange
                        else -> NetRustGreen
                    }.copy(alpha = 0.18f),
                    shape = RoundedCornerShape(50),
                ) {
                    Text(
                        when {
                            legacyBuild -> "LEGACY"
                            nightlyBuild -> "NIGHTLY"
                            else -> "STABLE"
                        },
                        fontSize = 9.sp,
                        fontWeight = FontWeight.Bold,
                        color = when {
                            legacyBuild -> NetRustBlue
                            nightlyBuild -> NetRustOrange
                            else -> NetRustGreen
                        },
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                    )
                }
            }
            Text(
                ltr("Session: ${snapshot.state.uppercase()}  ·  uptime ${formatSessionDuration(snapshot.sessionUptimeSeconds())}"),
                fontSize = 11.sp,
                color = NetRustMuted,
            )
            val abis = Build.SUPPORTED_ABIS.joinToString(", ")
            Text(
                ltr("Android ${Build.VERSION.RELEASE}  ·  $abis  ·  code ${BuildConfig.VERSION_CODE}"),
                fontSize = 10.sp,
                color = NetRustMuted,
            )
            Text(ltr("diag: files/lifecycle_diag.log"), fontSize = 10.sp, color = NetRustMuted)
        }

        InfoCard("UPDATES") {
            if (legacyBuild) {
                Text(
                    UpdatePolicy.LEGACY_MANUAL_UPDATE_NOTE,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    color = NetRustMuted,
                )
                Text(
                    "This legacy edition does not check for or install updates automatically. Download newer legacy APKs manually from GitHub Releases.",
                    fontSize = 10.sp,
                    color = NetRustMuted,
                )
                OutlinedButton(
                    onClick = {
                        UpdateManager.openExternal(context, UpdateManager.releasesUrl())
                    },
                ) {
                    Text("Open Releases", fontSize = 12.sp)
                }
            } else {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Experimental (Nightly) updates", fontSize = 13.sp, fontWeight = FontWeight.Medium)
                    Text(
                        "تفعيل تحديثات النسخ التجريبية (Nightly)",
                        fontSize = 11.sp,
                        color = NetRustMuted,
                        textAlign = TextAlign.Start,
                    )
                    Text(
                        if (updateState.receiveNightly) "Nightly: newest pre-release, or newer final stable." else "Stable: final releases only; never downgrades.",
                        fontSize = 10.sp,
                        color = NetRustMuted,
                    )
                }
                Switch(
                    checked = updateState.receiveNightly,
                    onCheckedChange = onToggleNightly,
                    enabled = !busy,
                )
            }
            val statusText = when {
                updateState.checking -> "Checking for updates..."
                updateState.statusMessage.isNotBlank() -> updateState.statusMessage
                else -> "Checks run at most every 6 hours; manual checks are always allowed."
            }
            Text(
                ltr(statusText),
                fontSize = 11.sp,
                color = if (updateState.error != null) NetRustOrange else NetRustMuted,
            )
            if (updateState.changelog.isNotBlank() && updateState.available) {
                Text(
                    updateState.changelog,
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 7,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            updateState.progress?.let { percent ->
                val detail = if (updateState.totalBytes > 0L) {
                    String.format(
                        java.util.Locale.US,
                        "%.1f / %.1f MB",
                        updateState.downloadedBytes / 1_048_576.0,
                        updateState.totalBytes / 1_048_576.0,
                    )
                } else {
                    String.format(java.util.Locale.US, "%.1f MB", updateState.downloadedBytes / 1_048_576.0)
                }
                Text("Downloading update: $percent%  ($detail)", fontSize = 11.sp, color = NetRustBlue)
                LinearProgressIndicator(
                    progress = { percent / 100f },
                    modifier = Modifier.fillMaxWidth().height(6.dp),
                )
            }
            updateState.error?.let { message ->
                Text(message, fontSize = 11.sp, color = NetRustOrange)
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onCheck, enabled = !busy) {
                    Text(if (updateState.checking) "Checking..." else "Check for updates", fontSize = 12.sp)
                }
                val readyPath = updateState.readyPath
                if (updateState.downloading) {
                    OutlinedButton(onClick = onCancel) { Text("Cancel", fontSize = 12.sp) }
                } else if (readyPath != null) {
                    Button(onClick = { onInstall(readyPath) }) {
                        Text("Install", fontSize = 12.sp)
                    }
                } else if (updateState.available) {
                    Button(onClick = onDownload) {
                        Text("Download & Install", fontSize = 12.sp)
                    }
                    OutlinedButton(onClick = onSkip) {
                        Text("Skip version", fontSize = 12.sp)
                    }
                }
                if (updateState.error != null && updateState.releaseUrl.isNotBlank()) {
                    OutlinedButton(onClick = { UpdateManager.openExternal(context, updateState.releaseUrl) }) {
                        Text("Releases", fontSize = 12.sp)
                    }
                }
            }
            }
        }

        InfoCard("LINKS") {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { UpdateManager.openExternal(context, UpdateManager.repoUrl()) }) {
                    Text("GitHub Repository", fontSize = 12.sp)
                }
                val telegram = remember { UpdateManager.telegramUrl() }
                if (telegram.isNotBlank()) {
                    OutlinedButton(onClick = { UpdateManager.openExternal(context, telegram) }) {
                        Text("Telegram Channel", fontSize = 12.sp)
                    }
                }
                OutlinedButton(onClick = { UpdateManager.openExternal(context, UpdateManager.releasesUrl()) }) {
                    Text("Releases", fontSize = 12.sp)
                }
            }
            Text(
                "Only HTTPS links to official NetRust pages are opened.",
                fontSize = 10.sp,
                color = NetRustMuted,
            )
        }

        InfoCard("SHORTCUTS") {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onOpenLogs) { Text("View Logs", fontSize = 12.sp) }
                OutlinedButton(onClick = onCopyDiag) { Text("Copy diag", fontSize = 12.sp) }
            }
        }
    }
}

@Composable
private fun ColumnScope.LogsSegmentContent(
    snapshot: VpnSnapshot,
    logs: List<String>,
    visible: List<String>,
    counts: Map<String, Int>,
    filter: String,
    onFilterChange: (String) -> Unit,
    stateColor: Color,
    listState: androidx.compose.foundation.lazy.LazyListState,
    onCopyAll: () -> Unit,
    onCopyDiag: () -> Unit,
    onClear: () -> Unit,
) {
    Column(
        modifier = Modifier.fillMaxWidth().weight(1f),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Surface(
            color = NetRustSurface,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("SESSION INFO", fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.2.sp, color = NetRustMuted, modifier = Modifier.weight(1f))
                    Surface(color = stateColor.copy(alpha = 0.16f), shape = RoundedCornerShape(50)) {
                        Text(
                            ltr(snapshot.state.uppercase()),
                            fontSize = 9.sp,
                            fontWeight = FontWeight.Bold,
                            color = stateColor,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        )
                    }
                }
                Text(ltr("v${BuildConfig.VERSION_NAME}  ·  uptime ${formatSessionDuration(snapshot.sessionUptimeSeconds())}"), fontSize = 11.sp, fontWeight = FontWeight.Medium)
                Text(ltr("diag: files/lifecycle_diag.log"), fontSize = 10.sp, color = NetRustMuted)
            }
        }

        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("ALL", "DEBUG", "INFO", "WARN", "ERROR").forEach { level ->
                FilterChip(
                    selected = filter == level,
                    onClick = { onFilterChange(level) },
                    label = { Text("$level ${counts[level] ?: 0}", fontSize = 10.sp) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = NetRustBlue.copy(alpha = 0.18f),
                        selectedLabelColor = NetRustBlue,
                    ),
                )
            }
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = "${visible.size} line${if (visible.size == 1) "" else "s"}",
                fontSize = 11.sp,
                color = NetRustMuted,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onCopyAll, enabled = visible.isNotEmpty()) { Text("Copy all", fontSize = 11.sp) }
            TextButton(onClick = onCopyDiag) { Text("Copy diag", fontSize = 11.sp) }
            TextButton(onClick = onClear, enabled = logs.isNotEmpty()) {
                Text("Clear", fontSize = 11.sp)
            }
        }

        Surface(
            color = NetRustSurface,
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth().weight(1f),
        ) {
            if (visible.isEmpty()) {
                Text(
                    "No log lines at this level yet.",
                    fontSize = 12.sp,
                    color = NetRustMuted,
                    modifier = Modifier.padding(16.dp),
                )
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize().padding(8.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    items(visible) { line ->
                        val rank = LogSeverityPolicy.classify(line)
                        val tint = when (rank) {
                            LogSeverity.ERROR -> MaterialTheme.colorScheme.error
                            LogSeverity.WARN -> NetRustOrange
                            LogSeverity.INFO -> NetRustBlue
                            LogSeverity.DEBUG -> NetRustMuted
                            else -> MaterialTheme.colorScheme.onSurface
                        }
                        Text(
                            text = ltr(line),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            lineHeight = 14.sp,
                            color = tint,
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(
                                    if (rank == LogSeverity.ERROR) tint.copy(alpha = 0.10f) else Color.Transparent,
                                    RoundedCornerShape(4.dp),
                                )
                                .padding(horizontal = 6.dp, vertical = 3.dp),
                        )
                    }
                }
            }
        }
    }
}
