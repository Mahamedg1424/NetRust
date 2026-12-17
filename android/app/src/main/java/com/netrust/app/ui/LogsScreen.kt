package com.netrust.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import com.netrust.app.LifecycleDiag
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Logs tab: live engine output with level filters and clipboard export. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun LogsScreen() {
    val logs by NetRustState.logs.collectAsState()
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val listState = rememberLazyListState()
    var filter by remember { mutableStateOf("ALL") }

    val visible = remember(logs, filter) {
        when (filter) {
            "ALL" -> logs
            else -> logs.filter { it.startsWith("$filter ") || (filter == "WARN" && it.startsWith("WARNING ")) }
        }
    }

    Column(
        modifier = Modifier.fillMaxSize().padding(horizontal = 20.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Spacer(Modifier.height(8.dp))
        Text("Logs", fontSize = 26.sp, fontWeight = androidx.compose.ui.text.font.FontWeight.Bold)
        Text(
            "Engine events from this session. Credentials are never logged.",
            fontSize = 12.sp,
            color = NetRustMuted,
        )

        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("ALL", "INFO", "WARN", "ERROR").forEach { level ->
                FilterChip(
                    selected = filter == level,
                    onClick = { filter = level },
                    label = { Text(level, fontSize = 11.sp) },
                )
            }
        }

        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text(
                text = "${visible.size} line${if (visible.size == 1) "" else "s"}",
                fontSize = 11.sp,
                color = NetRustMuted,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = {
                clipboard.setText(AnnotatedString(visible.joinToString("\n")))
            }, enabled = visible.isNotEmpty()) { Text("Copy all") }
            TextButton(onClick = {
                // The persistent lifecycle ring is small and read off-main so
                // diagnostics export never holds a frame or blocks on disk.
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
            }) { Text("Copy diag") }
            TextButton(onClick = { NetRustState.clearLogs() }, enabled = logs.isNotEmpty()) {
                Text("Clear")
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
                    modifier = Modifier.fillMaxSize().padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    items(visible) { line ->
                        Text(
                            text = ltr(line),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            color = when {
                                line.startsWith("ERROR") -> MaterialTheme.colorScheme.error
                                line.startsWith("WARN") -> NetRustOrange
                                else -> MaterialTheme.colorScheme.onSurface
                            },
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}
