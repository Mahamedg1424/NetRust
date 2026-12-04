package com.netrust.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** Profiles tab: import from the clipboard, select, ping, delete. */
@Composable
fun ProfilesScreen() {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    var profiles by remember { mutableStateOf(ProfileStore.all(context)) }
    var selectedId by remember { mutableStateOf(ProfileStore.selected(context)?.id) }
    var message by remember { mutableStateOf<String?>(null) }
    var messageIsError by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }

    fun refresh() {
        profiles = ProfileStore.all(context)
        selectedId = ProfileStore.selected(context)?.id
    }

    fun importFromClipboard() {
        val text = try {
            clipboard.getText()?.text?.trim().orEmpty()
        } catch (error: Throwable) {
            message = "Could not read the clipboard: ${describeThrowable(error)}"
            messageIsError = true
            return
        }
        if (text.isEmpty()) {
            message = "Clipboard is empty."
            messageIsError = true
            return
        }
        if (text.startsWith("meow://", ignoreCase = true)) {
            message = "meow:// is the transport library, not a profile URI. " +
                "Use vless://, ss://, trojan://, or slipstream://."
            messageIsError = true
            return
        }
        if (busy) return
        busy = true
        scope.launch {
            try {
                val json = withContext(Dispatchers.IO) {
                    EngineHolder.engine().parseProfileUri(text)
                }
                val profile = ProfileStore.add(context, json)
                refresh()
                message = "Imported ${profile.name}."
                messageIsError = false
            } catch (error: Throwable) {
                message = describeThrowable(error)
                messageIsError = true
            } finally {
                busy = false
            }
        }
    }

    fun testLatency(profile: SavedProfile) {
        if (busy) return
        busy = true
        message = "Testing ${profile.name}…"
        messageIsError = false
        scope.launch {
            try {
                val latency = withContext(Dispatchers.IO) {
                    EngineHolder.engine().testProfilePing(profile.json)
                }
                ProfileStore.setLatency(context, profile.id, latency.toInt())
                refresh()
                message = "${profile.name}: $latency ms."
                messageIsError = false
            } catch (error: Throwable) {
                message = describeThrowable(error)
                messageIsError = true
            } finally {
                busy = false
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp),
    ) {
        Spacer(Modifier.height(16.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Profiles", fontSize = 26.sp, fontWeight = FontWeight.Bold)
                Text("Saved on this device only", fontSize = 12.sp, color = NetRustMuted)
            }
            Button(
                onClick = { importFromClipboard() },
                enabled = !busy,
                colors = ButtonDefaults.buttonColors(containerColor = NetRustBlue),
            ) {
                Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Import")
            }
        }
        Text(
            text = "Clipboard: vless://, ss://, trojan://, slipstream://, vmess://, socks5://",
            fontSize = 11.sp,
            color = NetRustMuted,
            modifier = Modifier.padding(top = 8.dp),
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
        if (profiles.isEmpty()) {
            EmptyProfiles()
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(profiles, key = { it.id }) { profile ->
                    ProfileCard(
                        profile = profile,
                        selected = profile.id == selectedId,
                        busy = busy,
                        onSelect = {
                            ProfileStore.select(context, profile.id)
                            refresh()
                        },
                        onPing = { testLatency(profile) },
                        onDelete = {
                            ProfileStore.remove(context, profile.id)
                            refresh()
                            message = "Removed ${profile.name}."
                            messageIsError = false
                        },
                    )
                }
            }
        }
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun EmptyProfiles() {
    Surface(
        color = NetRustSurface,
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("No profiles yet", fontSize = 16.sp, fontWeight = FontWeight.Medium)
            Text(
                text = "Copy a share link, then tap Import.",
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
    onDelete: () -> Unit,
) {
    Surface(
        color = if (selected) NetRustBlue.copy(alpha = 0.10f) else NetRustSurface,
        shape = RoundedCornerShape(18.dp),
        border = if (selected) BorderStroke(1.dp, NetRustBlue.copy(alpha = 0.65f)) else null,
        modifier = Modifier.fillMaxWidth().clickable(onClick = onSelect),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = profile.name,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                    )
                    if (selected) {
                        Spacer(Modifier.width(8.dp))
                        Surface(color = NetRustBlue, shape = RoundedCornerShape(50)) {
                            Text(
                                text = "ACTIVE",
                                fontSize = 8.sp,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onPrimary,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                            )
                        }
                    }
                }
                Text(
                    text = profileSubtitle(profile),
                    fontSize = 11.sp,
                    color = NetRustMuted,
                    maxLines = 1,
                )
            }
            LatencyBadge(profile.latencyMs)
            IconButton(onClick = onPing, enabled = !busy) {
                Icon(Icons.Default.Refresh, contentDescription = "Test latency", tint = NetRustMuted)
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
            text = latencyMs?.let { "$it ms" } ?: "—",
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
    val address = json.optString("address")
    val port = json.optInt("port", 0)
    val endpoint = if (port > 0) "$address:$port" else address
    listOf(protocol.uppercase(), endpoint).filter { it.isNotBlank() }.joinToString("  ")
}.getOrDefault("")
