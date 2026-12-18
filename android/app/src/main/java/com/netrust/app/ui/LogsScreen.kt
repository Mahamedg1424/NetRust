package com.netrust.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.netrust.app.BuildConfig
import com.netrust.app.LifecycleDiag
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Info/Logs tab: compact session diagnostics, severity filters, bounded logs. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun LogsScreen() {
    val snapshot by NetRustState.snapshot.collectAsState()
    val logs by NetRustState.logs.collectAsState()
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val listState = rememberLazyListState()
    var filter by remember { mutableStateOf("ALL") }

    fun levelOf(line: String): String = line.substringBefore(' ', "").uppercase()
    val counts = remember(logs) {
        mapOf(
            "ALL" to logs.size,
            "DEBUG" to logs.count { levelOf(it) == "DEBUG" },
            "INFO" to logs.count { levelOf(it) == "INFO" },
            "WARN" to logs.count { levelOf(it) == "WARN" || levelOf(it) == "WARNING" },
            "ERROR" to logs.count { levelOf(it) == "ERROR" },
        )
    }
    val visible = remember(logs, filter) {
        when (filter) {
            "ALL" -> logs
            "WARN" -> logs.filter { levelOf(it) == "WARN" || levelOf(it) == "WARNING" }
            else -> logs.filter { levelOf(it) == filter }
        }
    }
    val stateColor = when {
        snapshot.connected -> NetRustBlue
        snapshot.failed -> MaterialTheme.colorScheme.error
        snapshot.busy -> NetRustOrange
        else -> NetRustMuted
    }

    Column(
        modifier = Modifier.fillMaxSize().padding(horizontal = 20.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Spacer(Modifier.height(10.dp))
        Text("Info & Logs", fontSize = 26.sp, fontWeight = FontWeight.Bold)
        Text(
            "Live engine events and session diagnostics. Credentials are never logged.",
            fontSize = 12.sp,
            color = NetRustMuted,
        )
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
                    onClick = { filter = level },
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
            TextButton(onClick = {
                clipboard.setText(AnnotatedString(visible.joinToString("\n")))
            }, enabled = visible.isNotEmpty()) { Text("Copy all", fontSize = 11.sp) }
            TextButton(onClick = {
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
            }) { Text("Copy diag", fontSize = 11.sp) }
            TextButton(onClick = { NetRustState.clearLogs() }, enabled = logs.isNotEmpty()) {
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
                        val rank = levelOf(line)
                        val tint = when (rank) {
                            "ERROR" -> MaterialTheme.colorScheme.error
                            "WARN", "WARNING" -> NetRustOrange
                            "INFO" -> NetRustBlue
                            "DEBUG" -> NetRustMuted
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
                                    if (rank == "ERROR") tint.copy(alpha = 0.10f) else Color.Transparent,
                                    RoundedCornerShape(4.dp),
                                )
                                .padding(horizontal = 6.dp, vertical = 3.dp),
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}
