package com.netrust.app.ui

import com.netrust.app.sanitizeDisplayName
import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import android.os.SystemClock
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

/** Home tab: glowing tunnel switch, live counters, active profile, ping test. */
@Composable
fun HomeScreen(snapshot: VpnSnapshot, onToggle: () -> Unit) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    val hotspot by NetRustState.hotspot.collectAsState()
    // The first frame must not touch disk: profiles arrive from a background
    // read once composition is on screen.
    var profiles by remember { mutableStateOf<List<SavedProfile>>(emptyList()) }
    var selected by remember { mutableStateOf<SavedProfile?>(null) }
    var menuExpanded by remember { mutableStateOf(false) }
    var pinging by remember { mutableStateOf(false) }
    var pingResult by remember { mutableStateOf<String?>(null) }
    var lanEndpoint by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) {
        val loaded = withContext(Dispatchers.IO) {
            ProfileStore.all(context) to ProfileStore.selected(context)
        }
        profiles = loaded.first
        selected = loaded.second
    }

    LaunchedEffect(snapshot.state) {
        lanEndpoint = if (snapshot.connected) {
            withContext(Dispatchers.IO) {
                val settings = SettingsStore.load(context)
                if (!settings.allowLan) {
                    null
                } else {
                    detectLanIpv4Addresses().firstOrNull()?.let { entry ->
                        "${entry.address}:${settings.lanPort}"
                    }
                }
            }
        } else {
            null
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(16.dp))
        Header(snapshot)
        Spacer(Modifier.height(20.dp))
        GlowPower(snapshot = snapshot, onToggle = onToggle)
        Spacer(Modifier.height(10.dp))
        Crossfade(
            targetState = Triple(
                statusTitle(snapshot),
                ltr(statusHint(snapshot)),
                statusColor(snapshot),
            ),
            animationSpec = tween(
                durationMillis = motionDurationMs(context, 220),
                easing = FastOutSlowInEasing,
            ),
            label = "homeStatus",
        ) { (title, hint, color) ->
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    text = title,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = color,
                )
                Text(
                    text = hint,
                    fontSize = 12.sp,
                    color = NetRustMuted,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
        }
        Spacer(Modifier.height(24.dp))
        StatsRow(snapshot)
        if (snapshot.connected) {
            Spacer(Modifier.height(10.dp))
            SessionUptime(snapshot)
        }
        lanEndpoint?.let { endpoint ->
            Spacer(Modifier.height(14.dp))
            Surface(
                color = NetRustBlue.copy(alpha = 0.14f),
                shape = RoundedCornerShape(50),
                modifier = Modifier.clickable {
                    clipboard.setText(AnnotatedString(endpoint))
                },
            ) {
                Text(
                    text = ltr("LAN Sharing: $endpoint"),
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = NetRustBlue,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                )
            }
        }
        if (snapshot.connected && hotspot.active) {
            Spacer(Modifier.height(10.dp))
            Surface(
                color = NetRustGreen.copy(alpha = 0.14f),
                shape = RoundedCornerShape(50),
            ) {
                Text(
                    text = ltr("Hotspot Bridge: Active (No Proxy)"),
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = NetRustGreen,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                )
            }
            Text(
                text = "If you turn Wi-Fi off before enabling Hotspot, Wireless Debugging can pause unless Shizuku was started over USB ADB.",
                fontSize = 10.sp,
                color = NetRustMuted,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(top = 6.dp, start = 12.dp, end = 12.dp),
            )
        }
        Spacer(Modifier.height(20.dp))

        Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = "ACTIVE PROFILE",
                        fontSize = 10.sp,
                        letterSpacing = 1.2.sp,
                        color = NetRustMuted,
                    )
                    Text(
                        text = selected?.let { sanitizeDisplayName(it.name) } ?: "No profile selected",
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Medium,
                        color = if (selected == null) NetRustMuted else MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = selected?.let { profile ->
                            profile.latencyMs?.let { "${profile.group} · last latency $it ms" }
                                ?: "Group: ${profile.group}"
                        } ?: "Create or import a profile on the Profiles tab.",
                        fontSize = 11.sp,
                        color = NetRustMuted,
                    )
                    if (snapshot.connected) {
                        Text(
                            text = ltr(
                                "Session ${formatSessionDuration(snapshot.sessionUptimeSeconds())}",
                            ),
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = NetRustGreen,
                        )
                    }
                }
                Box {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                profiles = withContext(Dispatchers.IO) { ProfileStore.all(context) }
                                menuExpanded = true
                            }
                        },
                        enabled = profiles.isNotEmpty(),
                    ) {
                        Text("Change")
                        Spacer(Modifier.width(2.dp))
                        Icon(Icons.Default.KeyboardArrowDown, contentDescription = null, modifier = Modifier.size(18.dp))
                    }
                    DropdownMenu(expanded = menuExpanded, onDismissRequest = { menuExpanded = false }) {
                        profiles.forEach { profile ->
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        "${sanitizeDisplayName(profile.name)}  ·  ${profile.group}",
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                },
                                onClick = {
                                    scope.launch {
                                        withContext(Dispatchers.IO) {
                                            ProfileStore.select(context, profile.id)
                                        }
                                    }
                                    selected = profile
                                    pingResult = null
                                    menuExpanded = false
                                },
                            )
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))
        OutlinedButton(
            onClick = {
                val profile = selected
                if (profile == null) {
                    pingResult = "Select a profile first."
                } else {
                    pinging = true
                    pingResult = null
                    scope.launch {
                        try {
                            val outcome = runFfiIo(PROFILE_PING_TIMEOUT_MS) {
                                EngineHolder.engine().testProfilePing(profile.json)
                            } ?: throw IllegalStateException("Ping timed out")
                            val latency = outcome.getOrElse { throw it }
                            withContext(Dispatchers.IO) {
                                ProfileStore.setLatency(context, profile.id, latency.toInt())
                            }
                            selected = withContext(Dispatchers.IO) {
                                ProfileStore.selected(context)
                            }
                            pingResult = "Latency: $latency ms"
                        } catch (error: Throwable) {
                            pingResult = friendlyPingError(error)
                        } finally {
                            pinging = false
                        }
                    }
                }
            },
            enabled = selected != null && !pinging,
            modifier = Modifier.fillMaxWidth(),
        ) {
            if (pinging) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                    color = NetRustBlue,
                )
                Spacer(Modifier.width(8.dp))
            }
            Text(if (pinging) "Testing…" else "Test profile latency")
        }
        pingResult?.let {
            Text(
                text = ltr(it),
                fontSize = 12.sp,
                color = NetRustMuted,
                modifier = Modifier.padding(top = 8.dp),
            )
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun Header(snapshot: VpnSnapshot) {
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("NetRust", fontSize = 26.sp, fontWeight = FontWeight.Bold)
            Text("Fast, quiet, private", fontSize = 12.sp, color = NetRustMuted)
        }
        Surface(
            color = statusColor(snapshot).copy(alpha = 0.16f),
            shape = RoundedCornerShape(50),
        ) {
            Text(
                text = ltr(snapshot.state.uppercase(Locale.ROOT)),
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.sp,
                color = statusColor(snapshot),
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            )
        }
    }
}

@Composable
private fun GlowPower(snapshot: VpnSnapshot, onToggle: () -> Unit) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    var resumed by remember { mutableStateOf(false) }
    var pulseTarget by remember { mutableStateOf(0.45f) }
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
    val active = snapshot.active
    val accent = statusColor(snapshot)
    LaunchedEffect(active, resumed, snapshot.state) {
        val animate = active && resumed && (snapshot.connected || snapshot.busy)
        if (!animate) {
            pulseTarget = 0.45f
            return@LaunchedEffect
        }
        val duration = motionDurationMs(context, 900)
        if (duration == 0) {
            pulseTarget = 0.45f
            return@LaunchedEffect
        }
        while (true) {
            pulseTarget = if (pulseTarget < 0.7f) 1f else 0.45f
            delay(duration.toLong())
        }
    }
    val pulse by animateFloatAsState(
        targetValue = if (active) pulseTarget else 0.28f,
        animationSpec = tween(
            durationMillis = motionDurationMs(context, 220),
            easing = FastOutSlowInEasing,
        ),
        label = "glowAlpha",
    )

    Box(modifier = Modifier.size(248.dp), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val radius = size.minDimension / 2f
            val alpha = if (active) pulse else 0.28f
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(accent.copy(alpha = 0.45f * alpha), Color.Transparent),
                    center = center,
                    radius = radius,
                ),
                radius = radius,
            )
            drawCircle(color = accent.copy(alpha = 0.10f * alpha), radius = radius * 0.76f)
        }
        Box(
            modifier = Modifier
                .size(148.dp)
                .clip(CircleShape)
                .background(
                    Brush.verticalGradient(
                        listOf(NetRustSurfaceHigh, NetRustSurface),
                    ),
                )
                .clickable(onClick = onToggle),
            contentAlignment = Alignment.Center,
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(
                    imageVector = Icons.Default.PowerSettingsNew,
                    contentDescription = if (active) "Disconnect" else "Connect",
                    tint = accent,
                    modifier = Modifier.size(46.dp),
                )
                Text(
                    text = if (active) "TAP TO STOP" else "TAP TO CONNECT",
                    fontSize = 9.sp,
                    letterSpacing = 1.sp,
                    color = NetRustMuted,
                )
            }
        }
    }
}

@Composable
private fun SessionUptime(snapshot: VpnSnapshot) {
    // Tick only while a session is connected AND the activity is resumed. A
    // null session or a paused/backgrounded UI must schedule no work at all.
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
    var now by remember(snapshot.connectedSinceElapsedMs) {
        mutableStateOf(SystemClock.elapsedRealtime())
    }
    LaunchedEffect(snapshot.connectedSinceElapsedMs, resumed) {
        if (snapshot.connectedSinceElapsedMs == null || !resumed) return@LaunchedEffect
        while (true) {
            now = SystemClock.elapsedRealtime()
            delay(1_000L)
        }
    }
    Surface(
        color = NetRustGreen.copy(alpha = 0.12f),
        shape = RoundedCornerShape(50),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "SESSION UPTIME",
                fontSize = 9.sp,
                letterSpacing = 1.2.sp,
                fontWeight = FontWeight.Bold,
                color = NetRustMuted,
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = ltr(formatSessionDuration(snapshot.sessionUptimeSeconds(now))),
                style = TextStyle(
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    fontFeatureSettings = "tnum",
                ),
                color = NetRustGreen,
            )
        }
    }
}

@Composable
private fun StatsRow(snapshot: VpnSnapshot) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        StatCard(
            modifier = Modifier.weight(1f),
            label = "UPLOAD",
            arrow = "↑",
            speed = humanRate(snapshot.uploadBytesPerSecond),
            total = "Total: ${humanBytes(snapshot.bytesUp)}",
            accent = NetRustBlue,
        )
        StatCard(
            modifier = Modifier.weight(1f),
            label = "DOWNLOAD",
            arrow = "↓",
            speed = humanRate(snapshot.downloadBytesPerSecond),
            total = "Total: ${humanBytes(snapshot.bytesDown)}",
            accent = NetRustOrange,
        )
    }
}

@Composable
private fun StatCard(
    modifier: Modifier,
    label: String,
    arrow: String,
    speed: String,
    total: String,
    accent: Color,
) {
    Surface(color = NetRustSurface, shape = RoundedCornerShape(18.dp), modifier = modifier) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(arrow, fontSize = 15.sp, color = accent, fontWeight = FontWeight.Bold)
                Spacer(Modifier.width(6.dp))
                Text(label, fontSize = 10.sp, letterSpacing = 1.2.sp, color = NetRustMuted)
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = ltr(speed),
                style = TextStyle(
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                    fontFeatureSettings = "tnum",
                ),
                maxLines = 1,
                softWrap = false,
            )
            Text(
                text = ltr(total),
                fontSize = 10.sp,
                color = NetRustMuted,
                maxLines = 1,
                softWrap = false,
            )
        }
    }
}

@Composable
private fun statusColor(snapshot: VpnSnapshot): Color = when {
    snapshot.connected -> NetRustBlue
    snapshot.busy -> NetRustOrange
    snapshot.failed -> MaterialTheme.colorScheme.error
    else -> NetRustMuted
}

private fun statusTitle(snapshot: VpnSnapshot): String = when {
    snapshot.connected -> "Protected"
    snapshot.reconnecting -> "Reconnecting…"
    snapshot.state == "disconnecting" -> "Disconnecting…"
    snapshot.busy -> "Connecting…"
    snapshot.failed -> "Connection error"
    else -> "Disconnected"
}

private fun statusHint(snapshot: VpnSnapshot): String = when {
    snapshot.connected -> "Traffic is routed through the tunnel."
    snapshot.reconnecting -> "Rebuilding the upstream session; the VPN interface stays up."
    snapshot.state == "disconnecting" -> "Releasing the tunnel and restoring the network."
    snapshot.busy -> "Dialing the server and attaching the TUN device."
    snapshot.failed -> "Open the notification or retry from here."
    else -> "Tap the power button to start the tunnel."
}
