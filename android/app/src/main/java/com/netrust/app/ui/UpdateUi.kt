package com.netrust.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import java.io.File
import java.util.Locale

/** Modal APK update dialog with version, changelog, progress, and cancel. */
@Composable
fun UpdateDialog() {
    if (com.netrust.app.BuildConfig.LEGACY_EDITION) return
    val context = LocalContext.current
    val state by UpdateManager.state.collectAsState()
    val scope = rememberCoroutineScope()
    if (!state.dialogVisible || (!state.available && state.readyPath == null)) return

    AlertDialog(
        onDismissRequest = { UpdateManager.dismissDialog() },
        title = {
            Text(
                when {
                    state.latestVersion.isEmpty() -> "Update available"
                    state.available -> "Update " + state.latestVersion
                    else -> "Update ready"
                },
                fontSize = 20.sp,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    "Installed version " + com.netrust.app.BuildConfig.VERSION_NAME +
                        if (state.channel.isNotBlank()) "  ·  " + state.channel else "",
                    fontSize = 11.sp,
                    color = NetRustMuted,
                )
                if (state.changelog.isNotEmpty()) {
                    Text(state.changelog, fontSize = 12.sp)
                }
                state.progress?.let { percent ->
                    val downloadedMb = state.downloadedBytes / 1_048_576.0
                    val totalMb = state.totalBytes / 1_048_576.0
                    val detail = if (state.totalBytes > 0L) {
                        String.format(Locale.US, "%.1f / %.1f MB", downloadedMb, totalMb)
                    } else {
                        String.format(Locale.US, "%.1f MB", downloadedMb)
                    }
                    Text(
                        "Downloading update: $percent%  ($detail)",
                        fontSize = 12.sp,
                        color = NetRustBlue,
                    )
                    LinearProgressIndicator(
                        progress = { percent / 100f },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp),
                    )
                }
                state.statusMessage.takeIf { it.isNotBlank() && state.progress == null }?.let {
                    Text(it, fontSize = 11.sp, color = NetRustMuted)
                }
                state.error?.let { message ->
                    Text(message, fontSize = 11.sp, color = NetRustOrange)
                }
                if (state.mandatory) {
                    Text(
                        "This update is required to keep NetRust working.",
                        fontSize = 11.sp,
                        color = NetRustOrange,
                    )
                }
            }
        },
        confirmButton = {
            val ready = state.readyPath
            when {
                ready != null && state.progress == null -> Button(onClick = {
                    UpdateManager.install(context, File(ready), state.sha256)
                }) {
                    Text("Install")
                }
                state.progress != null -> Button(onClick = {}, enabled = false) {
                    Text("Downloading...")
                }
                else -> Button(onClick = {
                    scope.launch { UpdateManager.download(context) }
                }) {
                    Text("Update Now")
                }
            }
        },
        dismissButton = {
            if (state.progress != null) {
                TextButton(onClick = { UpdateManager.cancelDownload() }) {
                    Text("Cancel")
                }
            } else {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (state.available && state.readyPath == null) {
                        TextButton(onClick = { UpdateManager.skipVersion(context) }) {
                            Text("Skip version", fontSize = 12.sp)
                        }
                    }
                    TextButton(
                        onClick = { UpdateManager.dismissDialog() },
                        enabled = !state.mandatory,
                    ) {
                        Text("Later")
                    }
                }
            }
        },
    )
}

/** Material 3 top banner shown across every tab while an update is available. */
@Composable
fun UpdateBanner() {
    if (com.netrust.app.BuildConfig.LEGACY_EDITION) return
    val context = LocalContext.current
    val state by UpdateManager.state.collectAsState()
    val scope = rememberCoroutineScope()
    if (!state.available || state.bannerDismissed || state.downloading) return

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        shape = RoundedCornerShape(10.dp),
        color = Color(0xFF3A2E12),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                "New Update Available: v" + state.latestVersion,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = Color(0xFFFACC15),
            )
            Spacer(Modifier.width(8.dp))
            Spacer(Modifier.weight(1f))
            TextButton(
                onClick = { UpdateManager.dismissBanner() },
                enabled = !state.mandatory,
            ) {
                Text("Later", fontSize = 11.sp)
            }
            Button(
                onClick = {
                    UpdateManager.showDialog()
                    scope.launch { UpdateManager.download(context) }
                },
                contentPadding = androidx.compose.foundation.layout.PaddingValues(
                    horizontal = 10.dp,
                    vertical = 4.dp,
                ),
            ) {
                Text("Update Now", fontSize = 11.sp, maxLines = 1)
            }
        }
    }
}
