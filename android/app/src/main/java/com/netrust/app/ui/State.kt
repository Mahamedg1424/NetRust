package com.netrust.app.ui

import android.content.Context
import android.content.ComponentCallbacks2
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.util.Log
import com.netrust.app.NetRustTileService
import com.netrust.app.NetRustVpnService
import com.netrust.app.LifecycleDiag
import com.netrust.app.sanitizeDisplayName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume
import org.json.JSONArray
import org.json.JSONObject
import rikka.shizuku.Shizuku
import uniffi.netrust_ffi.AndroidVpnHost
import uniffi.netrust_ffi.NetRustEngine
import java.lang.ref.WeakReference
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.Collections
import java.util.Locale
import java.util.concurrent.Executors

/** Hard cap for the in-memory engine log; the oldest lines are evicted first. */
private const val MAX_LOG_LINES = 200

/** UI JNI calls are best-effort and must never hold the frame past this bound. */
internal const val UI_JNI_TIMEOUT_MS = 500L

/** Native profile parse/save/create calls are local CPU work with a short ceiling. */
internal const val PROFILE_PARSE_TIMEOUT_MS = 5_000L

/** A subscription import may parse many lines in one native worker task. */
internal const val PROFILE_BATCH_PARSE_TIMEOUT_MS = 15_000L

/** Profile latency probes share Home's network-probe bound. */
internal const val PROFILE_PING_TIMEOUT_MS = 12_000L

/** Free Nodes saved-state lookup, details, and source persistence are local work. */
internal const val FREE_NODES_LOCAL_TIMEOUT_MS = 5_000L

/** Core Refresh is capped at 10 s; leave headroom for JNI conversion and materialization. */
internal const val FREE_NODES_REFRESH_TIMEOUT_MS = 15_000L

/** Ceiling for multi-wave 48-way Free Nodes probe batches. */
internal const val FREE_NODES_PING_TIMEOUT_MS = 60_000L

/**
 * Run a UniFFI call on a worker thread with a hard caller-visible timeout.
 *
 * A cancelled `withContext(Dispatchers.IO)` still waits for a non-cooperative
 * blocking JNI call, so UI callers use an executor + continuation instead. A
 * wedged native thread is detached from the UI and cannot freeze the frame.
 */
suspend fun <T> runEngineIo(
    timeoutMs: Long = UI_JNI_TIMEOUT_MS,
    block: (NetRustEngine) -> T,
): Result<T>? = withTimeoutOrNull(timeoutMs) {
    suspendCancellableCoroutine { continuation ->
        uiJniExecutor.execute {
            val result = runCatching { block(EngineHolder.engine()) }
            continuation.resume(result)
        }
    }
}

/** Run an arbitrary UniFFI call off the UI thread with the same 500 ms bound. */
suspend fun <T> runFfiIo(
    timeoutMs: Long = UI_JNI_TIMEOUT_MS,
    block: () -> T,
): Result<T>? = withTimeoutOrNull(timeoutMs) {
    suspendCancellableCoroutine { continuation ->
        uiJniExecutor.execute {
            val result = runCatching { block() }
            continuation.resume(result)
        }
    }
}

/**
 * Normalize a [runFfiIo] outcome, turning a timeout (`null`) into a failure
 * [Result] carrying [message] so callers keep their Result pipelines.
 */
internal fun <T> Result<T>?.orTimeout(message: String): Result<T> =
    if (this == null) {
        Result.failure(IllegalStateException(message))
    } else {
        runCatching { getOrThrow() }
    }

// Bound the worker pool so a wedged JNI call cannot create an unbounded number
// of threads during a multi-hour session. Callers still time out at 500 ms.
private val uiJniExecutor = Executors.newFixedThreadPool(4) { runnable ->
    Thread(runnable, "netrust-ui-jni").apply { isDaemon = true }
}

/** Hard upper bound for a UI-visible Disconnecting transition. */
private const val DISCONNECT_WATCHDOG_MS = 2_500L

/** Shared failure copy for synchronous and lifecycle-reported switch failures. */
const val PROFILE_SWITCH_FAILURE_MESSAGE: String =
    "Profile switch failed; previous upstream kept live"

/** Group shown for profiles that are not assigned to a named group. */
const val DEFAULT_PROFILE_GROUP = "Default"

/** Group used when a Free Nodes row is saved or connected. */
const val FREE_NODES_GROUP = "Free Nodes"

/** Connection snapshot shared by the service, the tile, and Compose. */
data class VpnSnapshot(
    val state: String = "disconnected",
    val bytesUp: Long = 0L,
    val bytesDown: Long = 0L,
    /** Smoothed upload rate in bytes per second, updated by the service meter. */
    val uploadBytesPerSecond: Long = 0L,
    /** Smoothed download rate in bytes per second, updated by the service meter. */
    val downloadBytesPerSecond: Long = 0L,
    /** Wall-clock start of the current tunnel, cleared on every disconnect. */
    val connectedSinceEpochMs: Long? = null,
    /** Monotonic start of the current tunnel for rotation-safe uptime. */
    val connectedSinceElapsedMs: Long? = null,
    /** Mean absolute consecutive probe RTT difference, when enough samples exist. */
    val jitterMs: Int? = null,
    /** Failed probe attempts as a whole percentage, when probes have run. */
    val lossPct: Int? = null,
    /** Profile that owns the current probe sample window, when one is bound. */
    val probeProfileId: Long? = null,
    /** Active Direct L3 UDP flows reported by the lock-free health snapshot. */
    val activeUdpFlows: Long = 0L,
    /** Cumulative ipstack UDP queue drops + bridge flow-cap drops. */
    val udpDrops: Long = 0L,
) {
    val connected: Boolean get() = state == "connected"
    val reconnecting: Boolean get() = state == "reconnecting"
    val busy: Boolean get() = state == "connecting" || state == "disconnecting" || reconnecting
    val failed: Boolean get() = state == "error"

    /**
     * True whenever a user tap must ask the service to stop instead of start.
     *
     * `reconnecting` and `error` can still own a running engine, so the power
     * control must not fall through to the start path in those states.
     */
    val active: Boolean get() = state != "disconnected"

    /** Whole seconds since this session reached Connected, or 0 when idle. */
    fun sessionUptimeSeconds(nowElapsedMs: Long = SystemClock.elapsedRealtime()): Long {
        val started = connectedSinceElapsedMs ?: return 0L
        return ((nowElapsedMs - started).coerceAtLeast(0L) / 1_000L)
    }
}

/** Format a duration as HH:MM:SS without locale-dependent grouping. */
fun formatSessionDuration(totalSeconds: Long): String {
    val seconds = totalSeconds.coerceAtLeast(0L)
    val hours = seconds / 3_600L
    val minutes = (seconds % 3_600L) / 60L
    val remaining = seconds % 60L
    return String.format(Locale.US, "%02d:%02d:%02d", hours, minutes, remaining)
}

/** Live Shizuku hotspot bridge status shown on the Home screen. */
data class HotspotBridgeState(
    val active: Boolean = false,
    val detail: String = "",
)

/** Target of an in-flight live profile switch, shared by all screens/service. */
data class ProfileSwitchTarget(
    val id: Long,
    val name: String,
)

/** One-shot success/failure feedback published when a switch settles. */
data class ProfileSwitchFeedback(
    val eventId: Long,
    val success: Boolean,
    val message: String,
)

/** Process-wide observable state. Rust callbacks write; Compose collects. */
object NetRustState {
    private val _snapshot = MutableStateFlow(VpnSnapshot())
    val snapshot: StateFlow<VpnSnapshot> = _snapshot.asStateFlow()

    private val _hotspot = MutableStateFlow(HotspotBridgeState())
    val hotspot: StateFlow<HotspotBridgeState> = _hotspot.asStateFlow()

    private val _switchingProfile = MutableStateFlow<ProfileSwitchTarget?>(null)
    val switchingProfile: StateFlow<ProfileSwitchTarget?> = _switchingProfile.asStateFlow()

    private val _switchFeedback = MutableStateFlow<ProfileSwitchFeedback?>(null)
    val switchFeedback: StateFlow<ProfileSwitchFeedback?> = _switchFeedback.asStateFlow()

    private val _activeProfileId = MutableStateFlow<Long?>(null)
    val activeProfileId: StateFlow<Long?> = _activeProfileId.asStateFlow()

    private var switchFeedbackSeq = 0L

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs.asStateFlow()

    // Set by MainActivity for ACTION_VIEW content URIs. Compose collects it,
    // switches to Profiles, reads the archive off-main, then consumes it.
    private val _incomingProfileFile = MutableStateFlow<Uri?>(null)
    val incomingProfileFile: StateFlow<Uri?> = _incomingProfileFile.asStateFlow()

    // Native callbacks only enqueue here. When the UI is foregrounded a single
    // drainer publishes at most 200 lines; while backgrounded the bounded
    // channel drops the oldest events, so returning to the app has no backlog.
    private val logEvents = Channel<String>(MAX_LOG_LINES, BufferOverflow.DROP_OLDEST)
    private val logScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Volatile
    private var logDrainJob: Job? = null

    @Volatile
    private var uiForeground = false

    @Volatile
    private var minimumLogRank = 0

    private val disconnectScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var disconnectWatchdog: Job? = null
    private val probeTelemetry = ProbeTelemetry()

    /**
     * Bind a manual ping to [profileId] before the FFI call starts and capture
     * the epoch its result must carry. A different profile clears the previous
     * server's JITTER/LOSS window immediately.
     */
    fun beginProbe(profileId: Long?): Long {
        val epoch = probeTelemetry.beginProbe(profileId)
        publishProbe(probeTelemetry.snapshot())
        return epoch
    }

    /**
     * Record one real single-profile ping outcome for the Home tiles.
     *
     * [latencyMs] is `null` for timeouts and errors so failures always count
     * toward LOSS. [epoch] guards against an in-flight result from a previous
     * profile or session resurrecting a cleared window.
     */
    fun recordProbeSample(
        profileId: Long?,
        latencyMs: Int?,
        epoch: Long = probeTelemetry.currentEpoch(),
    ) {
        publishProbe(probeTelemetry.record(profileId, latencyMs, epoch))
    }

    /** Reset the Home probe window when the selected profile changes offline. */
    fun selectProbeProfile(profileId: Long?) {
        publishProbe(probeTelemetry.onActiveProfileChanged(profileId))
    }

    private fun publishProbe(probe: ProbeTelemetry.Snapshot) {
        _snapshot.update { previous ->
            previous.copy(
                jitterMs = probe.jitterMs,
                lossPct = probe.lossPct,
                probeProfileId = probe.probeProfileId,
            )
        }
    }

    /** Apply the Settings tab's minimum level to the in-memory log stream. */
    fun setLogLevel(level: String) {
        minimumLogRank = logRank(level)
    }

    /**
     * Publish cumulative totals and a connection state.
     *
     * The service meter owns the live rates; a state event keeps the previous
     * rate only while the tunnel stays connected, so connecting/disconnected/
     * error snapshots never show a stale speed.
     */
    fun stats(
        bytesUp: ULong,
        bytesDown: ULong,
        state: String,
        uptimeSeconds: Long? = null,
    ) {
        if (state != "disconnecting") clearDisconnectWatchdog()
        if (state == "disconnected") {
            _activeProfileId.value = null
            _switchingProfile.value = null
        }
        // Clear the probe window on disconnect/reconnect/new-session
        // transitions, but keep it across repeated same-state traffic events.
        probeTelemetry.onConnectionState(state)
        _snapshot.update { previous ->
            val connected = state == "connected"
            val probe = probeTelemetry.snapshot()
            // An automatic upstream rebuild keeps the same session clock so
            // uptime does not reset while the TUN stays attached.
            val keepSession = connected || state == "reconnecting"
            val uptimeMs = (uptimeSeconds ?: 0L).coerceAtLeast(0L) * 1_000L
            val nowElapsed = SystemClock.elapsedRealtime()
            // Engine Traffic callbacks and the one-second meter can race.
            // Never let a transient zero snapshot erase a live session total;
            // totals are monotonic for the lifetime of one connected session.
            val nextUp = if (keepSession) {
                maxOf(previous.bytesUp, bytesUp.toLong().coerceAtLeast(0L))
            } else {
                bytesUp.toLong().coerceAtLeast(0L)
            }
            val nextDown = if (keepSession) {
                maxOf(previous.bytesDown, bytesDown.toLong().coerceAtLeast(0L))
            } else {
                bytesDown.toLong().coerceAtLeast(0L)
            }
            VpnSnapshot(
                state = state,
                bytesUp = nextUp,
                bytesDown = nextDown,
                uploadBytesPerSecond = if (connected) {
                    previous.uploadBytesPerSecond
                } else {
                    0L
                },
                downloadBytesPerSecond = if (connected) {
                    previous.downloadBytesPerSecond
                } else {
                    0L
                },
                connectedSinceEpochMs = if (keepSession) {
                    previous.connectedSinceEpochMs
                        ?: if (connected) {
                            (System.currentTimeMillis() - uptimeMs).coerceAtLeast(0L)
                        } else {
                            null
                        }
                } else {
                    null
                },
                connectedSinceElapsedMs = if (keepSession) {
                    previous.connectedSinceElapsedMs
                        ?: if (connected) {
                            (nowElapsed - uptimeMs).coerceAtLeast(0L)
                        } else {
                            null
                        }
                } else {
                    null
                },
                jitterMs = probe.jitterMs,
                lossPct = probe.lossPct,
                probeProfileId = probe.probeProfileId,
            )
        }
    }

    /** Apply the compact engine snapshot fetched off-main when returning to the app. */
    fun applyEngineStatus(status: uniffi.netrust_ffi.EngineStatusSnapshot) {
        val state = status.connectionState.ifBlank { "disconnected" }
        // The service usually owns the transition into "disconnected"; a stale
        // native snapshot must not erase a stop/reconnect it already published.
        if (state == "disconnected" && _snapshot.value.state != "disconnected") return
        stats(
            bytesUp = status.txBytes,
            bytesDown = status.rxBytes,
            state = state,
            uptimeSeconds = status.uptimeSecs.toLong(),
        )
    }

    /** Publish Direct L3 UDP flow/drop diagnostics from the engine health meter. */
    fun stability(activeUdpFlows: Long, udpDrops: Long) {
        _snapshot.update { previous ->
            previous.copy(
                activeUdpFlows = activeUdpFlows.coerceAtLeast(0L),
                udpDrops = udpDrops.coerceAtLeast(0L),
            )
        }
    }

    /** Publish the service meter's cumulative totals and smoothed rates. */
    fun traffic(bytesUp: Long, bytesDown: Long, uploadBytesPerSecond: Long, downloadBytesPerSecond: Long) {
        _snapshot.update { previous ->
            previous.copy(
                bytesUp = maxOf(previous.bytesUp, bytesUp.coerceAtLeast(0L)),
                bytesDown = maxOf(previous.bytesDown, bytesDown.coerceAtLeast(0L)),
                uploadBytesPerSecond = uploadBytesPerSecond.coerceAtLeast(0L),
                downloadBytesPerSecond = downloadBytesPerSecond.coerceAtLeast(0L),
            )
        }
    }

    fun log(level: String, tag: String, message: String) {
        if (logRank(level) < minimumLogRank) return
        // Messages come from netrust-core, which never logs credentials.
        val line = "${level.uppercase(Locale.US)} $tag: $message"
        logEvents.trySend(line)
    }

    fun clearLogs() {
        while (logEvents.tryReceive().isSuccess) {
            // Drain queued events so they cannot reappear after Clear.
        }
        _logs.value = emptyList()
    }

    /** Replace the visible tail with the compact snapshot returned by Rust on resume. */
    fun replaceLogs(lines: List<String>) {
        while (logEvents.tryReceive().isSuccess) {
            // The tail already contains every line still in the native ring.
        }
        _logs.value = lines.takeLast(MAX_LOG_LINES)
    }

    /** Pause/resume the UI log drainer; backgrounded sessions keep at most 200 events. */
    fun setUiForeground(active: Boolean) {
        if (uiForeground == active) return
        uiForeground = active
        logDrainJob?.cancel()
        logDrainJob = null
        if (!active) return
        logDrainJob = logScope.launch {
            while (true) {
                val line = logEvents.tryReceive().getOrNull() ?: break
                appendLog(line)
            }
            for (line in logEvents) appendLog(line)
        }
    }

    private fun appendLog(line: String) {
        _logs.update { previous -> (previous + line).takeLast(MAX_LOG_LINES) }
    }

    /** Drop non-essential UI log buffers under pressure without touching the tunnel. */
    fun trimMemory(level: Int) {
        if (level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_LOW) clearLogs()
    }

    fun publishHotspot(active: Boolean, detail: String = "") {
        _hotspot.value = HotspotBridgeState(active = active, detail = detail)
    }

    /** Publish the profile id that currently owns the connected tunnel. */
    fun setActiveProfile(profileId: Long?) {
        val normalized = profileId?.takeIf { it > 0L }
        val previous = _activeProfileId.value
        _activeProfileId.value = normalized
        if (previous != normalized) {
            publishProbe(probeTelemetry.onActiveProfileChanged(normalized))
        }
    }

    /** Mark the start of a live switch before the FFI request is queued. */
    fun beginProfileSwitch(profileId: Long, name: String) {
        val display = sanitizeDisplayName(name).ifBlank { "profile" }
        publishProbe(probeTelemetry.reset())
        _switchingProfile.value = ProfileSwitchTarget(profileId, display)
        _switchFeedback.value = null
    }

    /** Settle a successful live switch and publish shared feedback. */
    fun completeProfileSwitch(profileId: Long? = null, name: String? = null) {
        val target = _switchingProfile.value
        val resolvedId = profileId ?: target?.id
        val resolvedName = sanitizeDisplayName(name ?: target?.name.orEmpty()).ifBlank { "profile" }
        if (target == null || resolvedId == null || target.id == resolvedId) {
            _switchingProfile.value = null
        }
        if (resolvedId != null && resolvedId > 0L) {
            _activeProfileId.value = resolvedId
        }
        publishProbe(probeTelemetry.onHotSwitch(resolvedId))
        emitSwitchFeedback(true, "Switched to $resolvedName")
    }

    /** Settle a failed live switch; the previous upstream remains active. */
    fun failProfileSwitch(
        profileId: Long? = null,
        message: String = PROFILE_SWITCH_FAILURE_MESSAGE,
    ) {
        val target = _switchingProfile.value
        if (profileId == null || target == null || target.id == profileId) {
            _switchingProfile.value = null
        }
        emitSwitchFeedback(false, message)
    }

    private fun emitSwitchFeedback(success: Boolean, message: String) {
        switchFeedbackSeq += 1L
        _switchFeedback.value = ProfileSwitchFeedback(switchFeedbackSeq, success, message)
    }

    /** Clear one displayed feedback event without disturbing a newer one. */
    fun consumeProfileSwitchFeedback(eventId: Long) {
        if (_switchFeedback.value?.eventId == eventId) {
            _switchFeedback.value = null
        }
    }

    fun openProfileFile(uri: Uri?) {
        if (uri != null) _incomingProfileFile.value = uri
    }

    fun consumeProfileFile() {
        _incomingProfileFile.value = null
    }

    /**
     * Arm the repository-level 2.5 s escape hatch for a Disconnecting UI.
     *
     * The service normally resets the flow itself. If Android killed the
     * service, the stop intent was dropped, or a native teardown is wedged,
     * this clears the notification and forces the shared state to Disconnected
     * so the Compose power control can never stay stuck.
     */
    fun armDisconnectWatchdog(context: Context) {
        val app = context.applicationContext
        disconnectWatchdog?.cancel()
        disconnectWatchdog = disconnectScope.launch {
            delay(DISCONNECT_WATCHDOG_MS)
            // Fire only from a stop-owned state. A newer session publishes
            // "connecting"/"connected" (which also disarms the watchdog via
            // stats()), and it must never be torn down by a stale timer.
            val state = _snapshot.value.state
            if (state != "disconnecting" && state != "error") return@launch
            runCatching { NetRustVpnService.forceStopped(app) }
            reset()
            runCatching { NetRustTileService.requestTileRefresh(app) }
        }
    }

    fun clearDisconnectWatchdog() {
        disconnectWatchdog?.cancel()
        disconnectWatchdog = null
    }

    fun reset() {
        probeTelemetry.onServiceReset()
        _snapshot.value = VpnSnapshot()
        _hotspot.value = HotspotBridgeState()
        _activeProfileId.value = null
        _switchingProfile.value = null
        _switchFeedback.value = null
        clearDisconnectWatchdog()
    }
}

/**
 * Single live-switch entry point for Home, Profiles, and Free Nodes.
 * Queues the hot switch through the existing FFI call, never starts a new
 * connection/reconnect, and publishes shared progress/failure feedback.
 */
suspend fun switchProfileLiveWithFeedback(
    context: Context,
    profileId: Long,
    profileName: String,
    profileJson: String,
    routingJson: String,
): Boolean {
    NetRustState.beginProfileSwitch(profileId, profileName)
    withContext(Dispatchers.IO) { ProfileStore.select(context, profileId) }
    val outcome = runFfiIo(UI_JNI_TIMEOUT_MS) {
        EngineHolder.engine().switchProfileLive(
            profileId.toULong(),
            profileJson,
            routingJson,
        )
    }
    if (outcome != null && outcome.isSuccess) return true
    val reason = outcome?.exceptionOrNull()?.message ?: "timed out"
    NetRustState.log("warn", "VPN", "Profile switch request failed: ${reason.take(160)}")
    NetRustState.failProfileSwitch(profileId, PROFILE_SWITCH_FAILURE_MESSAGE)
    return false
}

/** Match the persisted profile identity used by Free Nodes saved-state reuse. */
fun profileIdentityMatches(firstJson: String, secondJson: String): Boolean = runCatching {
    val first = JSONObject(firstJson)
    val second = JSONObject(secondJson)
    first.optString("protocol") == second.optString("protocol") &&
        first.optString("address") == second.optString("address") &&
        first.optInt("port") == second.optInt("port") &&
        first.optString("credential") == second.optString("credential")
}.getOrDefault(false)

internal fun logRank(level: String): Int = when (level.lowercase(Locale.US)) {
    "debug" -> 0
    "info" -> 1
    "warn", "warning" -> 2
    "error" -> 3
    else -> 1
}

/** Force LTR runs for URIs, endpoints, counters, and English status text. */
fun ltr(value: String): String = "\u202A$value\u202C"

/** Turn any throwable (including JNA [Error]s) into one readable line. */
fun describeThrowable(error: Throwable): String {
    val parts = generateSequence(error) { it.cause }
        .take(4)
        .map { cause ->
            val message = cause.message?.trim().orEmpty()
            if (message.isEmpty()) cause.javaClass.name else "${cause.javaClass.name}: $message"
        }
        .distinct()
        .toList()
    return parts.joinToString(" <- ")
}

/**
 * Owns the single [NetRustEngine] of this process.
 *
 * `netrust-core` installs one process-wide socket protector, so hosts must not
 * create more than one engine. Callbacks are forwarded to the currently
 * attached [AndroidVpnHost] (the foreground service); without an attachment the
 * engine still runs and only the UI state/logs are updated.
 */
object EngineHolder {
    private const val TAG = "NetRustEngine"

    @Volatile
    private var instance: NetRustEngine? = null

    @Volatile
    private var loadFailure: Throwable? = null

    private object ForwardingHost : AndroidVpnHost {
        // The service is owned by Android, not by Rust/JNA. A weak reference
        // lets a destroyed service be collected even if a native callback is
        // still in flight, and `detach` clears it eagerly in `onDestroy`.
        @Volatile
        private var delegate: WeakReference<AndroidVpnHost>? = null

        private fun currentHost(): AndroidVpnHost? = delegate?.get()

        override fun protectFd(fd: Int): Boolean {
            // No established VPN means the socket needs no protection.
            return currentHost()?.protectFd(fd) ?: true
        }

        override fun bindFd(fd: Int): Boolean {
            // Best-effort physical-network bind; absence of a host is not a failure.
            return currentHost()?.bindFd(fd) ?: true
        }

        override fun resolveIpv4(host: String): List<String> {
            return currentHost()?.resolveIpv4(host) ?: emptyList()
        }

        override fun onLog(level: String, tag: String, message: String) {
            val host = currentHost()
            if (host != null) host.onLog(level, tag, message) else NetRustState.log(level, tag, message)
        }

        override fun onStats(bytesUp: ULong, bytesDown: ULong, state: String) {
            val host = currentHost()
            if (host != null) {
                host.onStats(bytesUp, bytesDown, state)
            } else if (state == "disconnected" || state == "error") {
                // No service owns a tunnel once onDestroy detached the host. A
                // late "connected"/"connecting" callback must never resurrect
                // stale "Connected" UI state after the service stopped.
                NetRustState.stats(0uL, 0uL, "disconnected")
            }
        }

        override fun onLifecycle(scope: String, reason: String, detail: String) {
            val host = currentHost()
            if (host != null) {
                host.onLifecycle(scope, reason, detail)
            } else {
                LifecycleDiag.record("engine:$scope", reason, detail, 0L)
                if (reason != "WakeClockJumpIgnored" && reason != "NetworkCallbackIgnored") {
                    NetRustState.log("info", "VPN", "Lifecycle $reason: ${detail.take(160)}")
                }
            }
        }

        fun attach(host: AndroidVpnHost) {
            delegate = WeakReference(host)
        }

        fun detach(host: AndroidVpnHost) {
            if (currentHost() === host) {
                delegate = null
            }
        }
    }

    fun engine(): NetRustEngine {
        instance?.let { return it }
        return synchronized(this) {
            instance?.let { return it }
            loadFailure?.let { failure ->
                throw IllegalStateException(
                    "NetRust native engine unavailable: ${describeThrowable(failure)}",
                    failure,
                )
            }
            try {
                // `netrust_ffi` depends on the NDK C++ runtime because of
                // BoringSSL. Preload it so a missing/mismatched library fails
                // with a clear message instead of a bare dlopen error.
                try {
                    System.loadLibrary("c++_shared")
                } catch (error: Throwable) {
                    Log.w(TAG, "libc++_shared.so preload failed: ${describeThrowable(error)}")
                }
                System.loadLibrary("netrust_ffi")
                NetRustEngine(ForwardingHost).also { instance = it }
            } catch (error: Throwable) {
                loadFailure = error
                val detail = "NetRust native engine unavailable: ${describeThrowable(error)}"
                Log.e(TAG, detail, error)
                throw IllegalStateException(detail, error)
            }
        }
    }

    fun active(): NetRustEngine? = instance

    fun attach(host: AndroidVpnHost) {
        ForwardingHost.attach(host)
    }

    fun detach(host: AndroidVpnHost) {
        ForwardingHost.detach(host)
    }
}

/** One imported profile. [json] is the normalized UniFFI profile JSON. */
data class SavedProfile(
    val id: Long,
    val name: String,
    val json: String,
    val latencyMs: Int? = null,
    val group: String = DEFAULT_PROFILE_GROUP,
    /** ISO 3166-1 alpha-2 exit country resolved by the bulk tester, if any. */
    val countryCode: String? = null,
)

/** Trim a group name and fold blanks / `Default` into the ungrouped bucket. */
fun normalizeGroupName(raw: String): String {
    val trimmed = raw.trim().replace(Regex("\\s+"), " ")
    return if (trimmed.isEmpty() || trimmed.equals(DEFAULT_PROFILE_GROUP, ignoreCase = true)) {
        DEFAULT_PROFILE_GROUP
    } else {
        trimmed
    }
}

/** Exit country stored in a profile JSON, or null when unavailable/invalid. */
fun profileCountryCode(profileJson: String): String? = runCatching {
    val code = JSONObject(profileJson).optString("country_code").trim().uppercase(Locale.US)
    code.takeIf { it.length == 2 && it.all { letter -> letter in 'A'..'Z' } }
}.getOrNull()

/** Native regional-indicator flag for [code]; empty when the code is invalid. */
fun countryFlagEmoji(code: String?): String {
    val normalized = code?.trim()?.uppercase(Locale.US).orEmpty()
    if (normalized.length != 2 || normalized.any { it !in 'A'..'Z' }) return ""
    val first = Character.toChars(0x1F1E6 + (normalized[0] - 'A'))
    val second = Character.toChars(0x1F1E6 + (normalized[1] - 'A'))
    return String(first) + String(second)
}

/** Group persisted in a profile JSON, falling back to the default group. */
fun profileGroupName(profileJson: String): String = runCatching {
    val root = JSONObject(profileJson)
    if (root.isNull("group")) DEFAULT_PROFILE_GROUP
    else normalizeGroupName(root.optString("group"))
}.getOrDefault(DEFAULT_PROFILE_GROUP)

/** Return a copy of [profileJson] assigned to [group] without touching other fields. */
fun profileWithGroup(profileJson: String, group: String): String = runCatching {
    val root = JSONObject(profileJson)
    val normalized = normalizeGroupName(group)
    if (normalized == DEFAULT_PROFILE_GROUP) {
        root.put("group", JSONObject.NULL)
    } else {
        root.put("group", normalized)
    }
    root.toString()
}.getOrDefault(profileJson)

/** Persisted selected/last-connected profile IDs for startup and tile launch. */
object SelectionStore {
    private const val PREFS = "netrust_prefs"
    private const val KEY_SELECTED = "selected_profile_id"
    private const val KEY_LAST_CONNECTED = "last_connected_profile_id"

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun selected(context: Context): Long? =
        prefs(context).getLong(KEY_SELECTED, -1L).takeIf { it > 0L }

    fun lastConnected(context: Context): Long? =
        prefs(context).getLong(KEY_LAST_CONNECTED, -1L).takeIf { it > 0L }

    fun select(context: Context, id: Long) {
        prefs(context).edit().putLong(KEY_SELECTED, id).apply()
    }

    /** Record the profile that reached the connected state; also reselect it. */
    fun markConnected(context: Context, id: Long) {
        prefs(context).edit()
            .putLong(KEY_SELECTED, id)
            .putLong(KEY_LAST_CONNECTED, id)
            .apply()
    }

    /** Drop both IDs when their profile is deleted. */
    fun forget(context: Context, id: Long) {
        val prefs = prefs(context)
        val editor = prefs.edit()
        if (prefs.getLong(KEY_SELECTED, -1L) == id) editor.remove(KEY_SELECTED)
        if (prefs.getLong(KEY_LAST_CONNECTED, -1L) == id) editor.remove(KEY_LAST_CONNECTED)
        editor.apply()
    }
}

/** Persisted Shizuku hotspot toggle; intentionally in `netrust_prefs`. */
object HotspotStore {
    private const val PREFS = "netrust_prefs"
    private const val KEY_SHIZUKU_HOTSPOT = "shizuku_hotspot"

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun enabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_SHIZUKU_HOTSPOT, false)

    fun setEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_SHIZUKU_HOTSPOT, enabled).apply()
    }
}

/** Real-time Shizuku/Nightzuku availability shown by the hotspot card. */
enum class ShizukuHotspotStatus {
    RequiresAndroid11,
    ServiceStopped,
    PermissionRequired,
    Authorized,
}

/** Binder state plus the manager package visible to this app, when stopped. */
data class ShizukuHotspotAvailability(
    val status: ShizukuHotspotStatus,
    val managerPackage: String?,
)

/** Action and permission shared by Shizuku, Nightzuku, Sui, and their forks. */
private const val SHIZUKU_BINDER_ACTION = "moe.shizuku.manager.intent.action.REQUEST_BINDER"
private const val SHIZUKU_API_PERMISSION = "moe.shizuku.manager.permission.API_V23"

/**
 * Binder-first availability. A live binder means the service is installed,
 * running, and ready for a permission check, whatever manager package
 * delivered it; package visibility is never allowed to hide it.
 */
fun detectShizukuHotspotStatus(): ShizukuHotspotStatus {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
        return ShizukuHotspotStatus.RequiresAndroid11
    }
    val binderAlive = runCatching { Shizuku.pingBinder() }.getOrDefault(false)
    if (!binderAlive) return ShizukuHotspotStatus.ServiceStopped
    val granted = runCatching {
        Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    }.getOrDefault(false)
    return if (granted) ShizukuHotspotStatus.Authorized else ShizukuHotspotStatus.PermissionRequired
}

/**
 * Find an installed Shizuku-compatible manager without hardcoding a package.
 *
 * The binder action catches Shizuku, Nightzuku, Sui, and forks even when an
 * OEM package-visibility filter hides their names. Managers that do not
 * advertise the action are found by the permission they declare, never by a
 * package name.
 */
@Suppress("DEPRECATION")
fun findShizukuManagerPackage(context: Context): String? {
    val manager = context.packageManager
    val action = Intent(SHIZUKU_BINDER_ACTION)
    val handlers = LinkedHashSet<String>()
    val declarePermission = LinkedHashSet<String>()

    fun addHandler(packageName: String?) {
        if (!packageName.isNullOrEmpty() && packageName != context.packageName) {
            handlers.add(packageName)
        }
    }

    runCatching {
        manager.queryIntentActivities(action, PackageManager.MATCH_ALL)
    }.getOrDefault(emptyList()).forEach { addHandler(it.activityInfo?.packageName) }
    runCatching {
        manager.queryIntentServices(action, PackageManager.MATCH_ALL)
    }.getOrDefault(emptyList()).forEach { addHandler(it.serviceInfo?.packageName) }
    runCatching {
        manager.queryIntentContentProviders(action, PackageManager.MATCH_ALL)
    }.getOrDefault(emptyList()).forEach { addHandler(it.providerInfo?.packageName) }
    runCatching {
        manager.queryBroadcastReceivers(action, PackageManager.MATCH_ALL)
    }.getOrDefault(emptyList()).forEach { addHandler(it.activityInfo?.packageName) }

    runCatching {
        manager.getInstalledPackages(PackageManager.GET_PERMISSIONS)
    }.getOrDefault(emptyList()).forEach { info ->
        if (info.packageName == context.packageName) return@forEach
        val declares = info.permissions?.any { it.name == SHIZUKU_API_PERMISSION } == true
        if (declares) declarePermission.add(info.packageName)
    }

    return handlers.firstOrNull() ?: declarePermission.firstOrNull()
}

/** Detect the status and the manager package only while the binder is down. */
fun detectShizukuHotspotAvailability(context: Context): ShizukuHotspotAvailability {
    val status = detectShizukuHotspotStatus()
    val managerPackage = if (status == ShizukuHotspotStatus.ServiceStopped) {
        findShizukuManagerPackage(context)
    } else {
        null
    }
    return ShizukuHotspotAvailability(status, managerPackage)
}

/** Persistent profile list; credentials stay in app-private storage. */
object ProfileStore {
    private const val PREFS = "netrust_profiles"
    private const val KEY_PROFILES = "profiles"
    private const val KEY_SELECTED = "selected"

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    @Synchronized
    fun all(context: Context): List<SavedProfile> {
        val raw = prefs(context).getString(KEY_PROFILES, null) ?: return emptyList()
        val array = runCatching { JSONArray(raw) }.getOrNull() ?: return emptyList()
        val profiles = ArrayList<SavedProfile>(array.length())
        val seenIds = HashSet<Long>()
        for (index in 0 until array.length()) {
            val item = array.optJSONObject(index) ?: continue
            // optString/optLong/optInt coerce or fall back instead of dropping
            // an otherwise valid entry because of one malformed field.
            val profileJson = item.optString("json")
            if (profileJson.isBlank()) continue
            val profile = SavedProfile(
                id = item.optLong("id", index + 1L),
                name = sanitizeDisplayName(item.optString("name", "Profile")).ifBlank { "Profile" },
                json = profileJson,
                latencyMs = item.optInt("latency", -1).takeIf { it >= 0 },
                group = profileGroupName(profileJson),
                countryCode = profileCountryCode(profileJson),
            )
            // Duplicate ids would crash the keyed profile list; keep the first record.
            if (seenIds.add(profile.id)) profiles.add(profile)
        }
        return profiles
    }

    @Synchronized
    private fun write(context: Context, profiles: List<SavedProfile>) {
        val array = JSONArray()
        profiles.forEach { profile ->
            array.put(
                JSONObject()
                    .put("id", profile.id)
                    .put("name", profile.name)
                    .put("json", profile.json)
                    .apply { profile.latencyMs?.let { put("latency", it) } },
            )
        }
        prefs(context).edit().putString(KEY_PROFILES, array.toString()).apply()
    }

    @Synchronized
    fun add(context: Context, profileJson: String): SavedProfile {
        val parsed = JSONObject(profileJson)
        val name = sanitizeDisplayName(parsed.optString("name")).ifEmpty {
            val address = parsed.optString("address")
            if (address.isEmpty()) "Imported profile" else address
        }
        val profiles = all(context)
        val profile = SavedProfile(
            // Time alone can collide when two imports land in the same millisecond.
            id = maxOf(System.currentTimeMillis(), (profiles.maxOfOrNull { it.id } ?: 0L) + 1L),
            name = name,
            json = profileJson,
            group = profileGroupName(profileJson),
            countryCode = profileCountryCode(profileJson),
        )
        write(context, profiles + profile)
        select(context, profile.id)
        return profile
    }

    @Synchronized
    fun addAll(context: Context, profileJsons: List<String>): List<SavedProfile> {
        if (profileJsons.isEmpty()) return emptyList()
        val existing = all(context)
        val base = maxOf(System.currentTimeMillis(), (existing.maxOfOrNull { it.id } ?: 0L) + 1L)
        val added = profileJsons.mapIndexed { index, profileJson ->
            val parsed = JSONObject(profileJson)
            val name = sanitizeDisplayName(parsed.optString("name")).ifEmpty {
                parsed.optString("address").ifEmpty { "Imported profile" }
            }
            SavedProfile(
                id = base + index,
                name = name,
                json = profileJson,
                group = profileGroupName(profileJson),
                countryCode = profileCountryCode(profileJson),
            )
        }
        write(context, existing + added)
        added.lastOrNull()?.let { select(context, it.id) }
        return added
    }

    @Synchronized
    fun update(context: Context, id: Long, name: String, profileJson: String) {
        write(
            context,
            all(context).map { profile ->
                if (profile.id == id) {
                    profile.copy(
                        name = sanitizeDisplayName(name).ifEmpty { profile.name },
                        json = profileJson,
                        latencyMs = null,
                        group = profileGroupName(profileJson),
                        countryCode = profileCountryCode(profileJson),
                    )
                } else {
                    profile
                }
            },
        )
    }

    /** Move every profile from [from] to [to]; returns how many changed. */
    @Synchronized
    fun applyGroup(context: Context, from: String, to: String): Int {
        val source = normalizeGroupName(from)
        val target = normalizeGroupName(to)
        if (source.equals(target, ignoreCase = true)) return 0
        var changed = 0
        val updated = all(context).map { profile ->
            if (profile.group.equals(source, ignoreCase = true)) {
                changed += 1
                profile.copy(
                    group = target,
                    json = profileWithGroup(profile.json, target),
                )
            } else {
                profile
            }
        }
        if (changed > 0) write(context, updated)
        return changed
    }

    @Synchronized
    fun remove(context: Context, id: Long) {
        write(context, all(context).filterNot { it.id == id })
        SelectionStore.forget(context, id)
        if (prefs(context).getLong(KEY_SELECTED, -1L) == id) {
            prefs(context).edit().remove(KEY_SELECTED).apply()
        }
    }

    @Synchronized
    fun select(context: Context, id: Long) {
        SelectionStore.select(context, id)
        prefs(context).edit().putLong(KEY_SELECTED, id).apply()
    }

    /** Save a Free Nodes row once, reusing an existing identity in that group. */
    @Synchronized
    fun saveFreeNode(context: Context, profileJson: String): SavedProfile {
        val wanted = JSONObject(profileJson)
        val existing = all(context).firstOrNull { profile ->
            profile.group.equals(FREE_NODES_GROUP, ignoreCase = true) &&
                runCatching {
                    val current = JSONObject(profile.json)
                    current.optString("protocol") == wanted.optString("protocol") &&
                        current.optString("address") == wanted.optString("address") &&
                        current.optInt("port") == wanted.optInt("port") &&
                        current.optString("credential") == wanted.optString("credential")
                }.getOrDefault(false)
        }
        if (existing != null) {
            select(context, existing.id)
            return existing
        }
        return add(context, profileWithGroup(profileJson, FREE_NODES_GROUP))
    }

    /** Record the profile that actually connected, for the next cold start. */
    fun markConnected(context: Context, id: Long) {
        if (id > 0L) SelectionStore.markConnected(context, id)
    }

    @Synchronized
    fun setLatency(context: Context, id: Long, latencyMs: Int?) {
        write(context, all(context).map { if (it.id == id) it.copy(latencyMs = latencyMs) else it })
    }

    fun selected(context: Context): SavedProfile? {
        val profiles = all(context)
        if (profiles.isEmpty()) return null
        // Prefer the explicit selection, then the last profile that actually
        // connected, then the legacy key, and only then the first row.
        val candidates = sequenceOf(
            SelectionStore.selected(context),
            SelectionStore.lastConnected(context),
            prefs(context).getLong(KEY_SELECTED, -1L).takeIf { it > 0L },
        )
        val id = candidates.filterNotNull().firstOrNull()
        return profiles.firstOrNull { it.id == id } ?: profiles.firstOrNull()
    }

    /**
     * Resolve only an explicitly remembered profile for boot auto-connect.
     * Unlike [selected], never fall back to an arbitrary first row: after a
     * profile is deleted, boot must skip instead of connecting somewhere new.
     */
    fun bootSelected(context: Context): SavedProfile? {
        val id = sequenceOf(
            SelectionStore.selected(context),
            SelectionStore.lastConnected(context),
        ).filterNotNull().firstOrNull() ?: return null
        return all(context).firstOrNull { it.id == id }
    }

    fun selectedJson(context: Context): String? = selected(context)?.json
}

/**
 * User-created group names. Profiles store their own group in JSON, so this
 * list only keeps empty groups visible and preserves rename history.
 */
object GroupStore {
    private const val PREFS = "netrust_groups"
    private const val KEY_GROUPS = "groups"

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun read(context: Context): List<String> =
        prefs(context).getString(KEY_GROUPS, "")
            .orEmpty()
            .split('\n')
            .map(::normalizeGroupName)
            .filter { it != DEFAULT_PROFILE_GROUP }
            .distinct()

    private fun write(context: Context, groups: List<String>) {
        prefs(context).edit()
            .putString(KEY_GROUPS, groups.distinct().joinToString("\n"))
            .apply()
    }

    /** Default first, then user groups and groups derived from saved profiles. */
    fun all(context: Context): List<String> {
        val names = LinkedHashSet<String>()
        names.add(DEFAULT_PROFILE_GROUP)
        read(context).forEach { names.add(it) }
        ProfileStore.all(context).forEach { names.add(it.group) }
        return names.toList().sortedWith(
            compareBy({ it != DEFAULT_PROFILE_GROUP }, { it.lowercase(Locale.US) }),
        )
    }

    /** Add [name] if new and return the canonical spelling already in use. */
    fun add(context: Context, name: String): String {
        val normalized = normalizeGroupName(name)
        if (normalized == DEFAULT_PROFILE_GROUP) return DEFAULT_PROFILE_GROUP
        val existing = all(context).firstOrNull { it.equals(normalized, ignoreCase = true) }
        if (existing != null) return existing
        write(context, read(context) + normalized)
        return normalized
    }

    /** Rename [from] to [to], moving its profiles. Returns profiles moved. */
    fun rename(context: Context, from: String, to: String): Int {
        val source = normalizeGroupName(from)
        if (source == DEFAULT_PROFILE_GROUP) return 0
        val requested = normalizeGroupName(to)
        if (source.equals(requested, ignoreCase = true)) return 0
        val target = if (requested == DEFAULT_PROFILE_GROUP) {
            DEFAULT_PROFILE_GROUP
        } else {
            all(context).firstOrNull { it.equals(requested, ignoreCase = true) } ?: requested
        }
        val moved = ProfileStore.applyGroup(context, source, target)
        val groups = read(context).filterNot { it.equals(source, ignoreCase = true) }.toMutableList()
        if (target != DEFAULT_PROFILE_GROUP && groups.none { it.equals(target, ignoreCase = true) }) {
            groups.add(target)
        }
        write(context, groups)
        return moved
    }

    /** Delete [name]; its profiles move to [DEFAULT_PROFILE_GROUP]. */
    fun remove(context: Context, name: String): Int {
        val source = normalizeGroupName(name)
        if (source == DEFAULT_PROFILE_GROUP) return 0
        val moved = ProfileStore.applyGroup(context, source, DEFAULT_PROFILE_GROUP)
        write(context, read(context).filterNot { it.equals(source, ignoreCase = true) })
        return moved
    }
}

/** Default outbound strategy plus the ordered rule list. */
data class RouteRule(
    val id: Long,
    val enabled: Boolean,
    val name: String,
    val matchType: String,
    val pattern: String,
    val action: String,
)

data class RoutingPolicy(
    val defaultAction: String = "proxy_auto",
    val rules: List<RouteRule> = emptyList(),
) {
    fun toJson(): String {
        val array = JSONArray()
        rules.forEach { rule ->
            array.put(
                JSONObject()
                    .put("id", rule.id)
                    .put("enabled", rule.enabled)
                    .put("name", rule.name)
                    .put("match_type", rule.matchType)
                    .put("pattern", rule.pattern)
                    .put("action", rule.action),
            )
        }
        return JSONObject()
            .put("default_action", defaultAction)
            .put("rules", array)
            .toString()
    }

    fun nextRuleId(): Long = (rules.maxOfOrNull { it.id } ?: 0L) + 1L

    companion object {
        fun fromJson(raw: String?): RoutingPolicy {
            if (raw.isNullOrBlank()) return RoutingPolicy()
            val root = runCatching { JSONObject(raw) }.getOrNull() ?: return RoutingPolicy()
            val array = root.optJSONArray("rules") ?: JSONArray()
            val parsed = ArrayList<RouteRule>(array.length())
            for (index in 0 until array.length()) {
                val item = array.optJSONObject(index) ?: continue
                val rule = runCatching {
                    RouteRule(
                        id = item.optLong("id", index + 1L),
                        enabled = item.optBoolean("enabled", true),
                        name = item.optString("name"),
                        matchType = item.optString("match_type", "domain_suffix"),
                        pattern = item.optString("pattern"),
                        action = item.optString("action", "proxy_auto"),
                    )
                }.getOrNull() ?: continue
                parsed.add(rule)
            }
            // Duplicate ids would crash the keyed rule list; hand out fresh ones.
            val usedIds = HashSet<Long>()
            var nextId = (parsed.maxOfOrNull { it.id } ?: 0L) + 1L
            val rules = parsed.map { rule ->
                if (usedIds.add(rule.id)) rule else rule.copy(id = nextId++)
            }
            return RoutingPolicy(
                defaultAction = root.optString("default_action", "proxy_auto"),
                rules = rules,
            )
        }
    }
}

/**
 * Settings applied when the service builds the Android TUN interface.
 *
 * The MTU and DNS resolvers are consumed by `VpnService.Builder`; the engine's
 * TUN attachment receives the already-built descriptor, so these cannot live in
 * the FFI call. Log level filters the in-memory stream and auto-reconnect is
 * consumed by [com.netrust.app.NetRustVpnService].
 */
data class AppSettings(
    val primaryDns: String = SettingsStore.DEFAULT_DNS,
    val secondaryDns: String = SettingsStore.DEFAULT_DNS_SECONDARY,
    val mtu: Int = 1380,
    val bypassPackages: Set<String> = emptySet(),
    val logLevel: String = "info",
    val autoReconnect: Boolean = true,
    val allowLan: Boolean = false,
    val lanPort: Int = SettingsStore.DEFAULT_LAN_PORT,
    val lanUsername: String = "",
    val lanPassword: String = "",
    /** "balanced" or "low_latency" HTTP/2 flow-control profile. */
    val latencyMode: String = "balanced",
    /** Ordered Auto-Failover toggle and candidate profile ids. */
    val autoFailover: Boolean = false,
    val autoFailoverIds: List<Long> = emptyList(),
    /** Split DNS suffix rules evaluated before the default resolver pair. */
    val splitDnsRules: List<SplitDnsRule> = emptyList(),
)

/** One Split DNS suffix rule persisted with the app settings. */
data class SplitDnsRule(
    val enabled: Boolean = true,
    val pattern: String = "",
    val server: String = "",
)

/** One quick-pick resolver pair shown in the Settings tab. */
data class DnsPreset(val name: String, val primary: String, val secondary: String)

val DNS_PRESETS = listOf(
    DnsPreset("Cloudflare", "1.1.1.1", "1.0.0.1"),
    DnsPreset("Google", "8.8.8.8", "8.8.4.4"),
    DnsPreset("Quad9", "9.9.9.9", "149.112.112.112"),
    DnsPreset("AdGuard", "94.140.14.14", "94.140.15.15"),
    DnsPreset("Gcore", "95.85.95.85", "2.56.220.2"),
)

/**
 * Accept a literal IPv4 or IPv6 resolver. Hostnames are rejected so a typo is
 * reported instead of being resolved through the physical network.
 */
fun isDnsLiteral(value: String): Boolean {
    val trimmed = value.trim()
    if (trimmed.isEmpty()) return false
    if (trimmed.contains(':')) {
        // Only hex digits, separators, and an optional IPv4 tail can be an
        // IPv6 literal. Reject hostnames before `getByName` so validation can
        // never trigger a DNS lookup over the physical network.
        if (!trimmed.all { it in "0123456789abcdefABCDEF:." }) return false
        return runCatching { java.net.InetAddress.getByName(trimmed) }
            .getOrNull() is java.net.Inet6Address
    }
    val parts = trimmed.split('.')
    return parts.size == 4 && parts.all { part ->
        part.isNotEmpty() && part.length <= 3 && part.all(Char::isDigit) &&
            (part.toIntOrNull() ?: -1) in 0..255
    }
}

object SettingsStore {
    private const val PREFS = "netrust_settings"
    private const val KEY_DNS = "dns_server"
    private const val KEY_PRIMARY_DNS = "primary_dns"
    private const val KEY_SECONDARY_DNS = "secondary_dns"
    private const val KEY_MTU = "mtu"
    private const val KEY_BYPASS = "bypass_packages"
    private const val KEY_LOG_LEVEL = "log_level"
    private const val KEY_AUTO_RECONNECT = "auto_reconnect"
    private const val KEY_ALLOW_LAN = "allow_lan"
    private const val KEY_LAN_PORT = "lan_port"
    private const val KEY_LAN_USERNAME = "lan_username"
    private const val KEY_LAN_PASSWORD = "lan_password"
    private const val KEY_LATENCY_MODE = "latency_mode"
    private const val KEY_AUTO_FAILOVER = "auto_failover"
    private const val KEY_AUTO_FAILOVER_IDS = "auto_failover_ids"
    private const val KEY_SPLIT_DNS = "split_dns_rules"
    const val DEFAULT_DNS = "1.1.1.1"
    const val DEFAULT_DNS_SECONDARY = "1.0.0.1"
    const val DEFAULT_MTU = 1380
    const val MIN_MTU = 1280
    const val MAX_MTU = 1500
    val MTU_PRESETS = listOf(1280, 1350, 1380, 1420, 1500)
    const val DEFAULT_LAN_PORT = 10808
    const val MIN_LAN_PORT = 1024
    const val MAX_LAN_PORT = 65535

    fun load(context: Context): AppSettings {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        // Schema 1 stored one `dns_server`; migrate it into the primary slot
        // and leave the secondary at its default.
        val legacy = prefs.getString(KEY_DNS, null)?.trim().orEmpty()
        val primary = prefs.getString(KEY_PRIMARY_DNS, null)?.trim()
            ?.takeIf(::isDnsLiteral)
            ?: legacy.takeIf(::isDnsLiteral)
            ?: DEFAULT_DNS
        val secondary = prefs.getString(KEY_SECONDARY_DNS, null)?.trim()
            ?.takeIf(::isDnsLiteral)
            ?: DEFAULT_DNS_SECONDARY
        return AppSettings(
            primaryDns = primary,
            secondaryDns = secondary,
            mtu = normalizeMtu(prefs.getInt(KEY_MTU, DEFAULT_MTU)),
            bypassPackages = prefs.getStringSet(KEY_BYPASS, emptySet()).orEmpty(),
            logLevel = prefs.getString(KEY_LOG_LEVEL, "info") ?: "info",
            autoReconnect = prefs.getBoolean(KEY_AUTO_RECONNECT, true),
            allowLan = prefs.getBoolean(KEY_ALLOW_LAN, false),
            lanPort = prefs.getInt(KEY_LAN_PORT, DEFAULT_LAN_PORT)
                .coerceIn(MIN_LAN_PORT, MAX_LAN_PORT),
            lanUsername = prefs.getString(KEY_LAN_USERNAME, null)?.trim().orEmpty(),
            lanPassword = prefs.getString(KEY_LAN_PASSWORD, null).orEmpty(),
            latencyMode = prefs.getString(KEY_LATENCY_MODE, "balanced")
                ?.takeIf { it == "low_latency" || it == "balanced" } ?: "balanced",
            autoFailover = prefs.getBoolean(KEY_AUTO_FAILOVER, false),
            autoFailoverIds = decodeIdList(prefs.getString(KEY_AUTO_FAILOVER_IDS, null)),
            splitDnsRules = decodeSplitDns(prefs.getString(KEY_SPLIT_DNS, null)),
        ).also { NetRustState.setLogLevel(it.logLevel) }
    }

    fun save(context: Context, settings: AppSettings) {
        val primary = settings.primaryDns.trim().takeIf(::isDnsLiteral) ?: DEFAULT_DNS
        val secondary = settings.secondaryDns.trim().takeIf(::isDnsLiteral) ?: DEFAULT_DNS_SECONDARY
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PRIMARY_DNS, primary)
            .putString(KEY_SECONDARY_DNS, secondary)
            .remove(KEY_DNS)
            .putInt(KEY_MTU, normalizeMtu(settings.mtu))
            .putStringSet(KEY_BYPASS, settings.bypassPackages)
            .putString(KEY_LOG_LEVEL, settings.logLevel)
            .putBoolean(KEY_AUTO_RECONNECT, settings.autoReconnect)
            .putBoolean(KEY_ALLOW_LAN, settings.allowLan)
            .putInt(KEY_LAN_PORT, settings.lanPort.coerceIn(MIN_LAN_PORT, MAX_LAN_PORT))
            .putString(KEY_LAN_USERNAME, settings.lanUsername.trim())
            .putString(KEY_LAN_PASSWORD, settings.lanPassword)
            .putString(KEY_LATENCY_MODE, if (settings.latencyMode == "low_latency") "low_latency" else "balanced")
            .putBoolean(KEY_AUTO_FAILOVER, settings.autoFailover)
            .putString(KEY_AUTO_FAILOVER_IDS, encodeIdList(settings.autoFailoverIds))
            .putString(KEY_SPLIT_DNS, encodeSplitDns(settings.splitDnsRules))
            .apply()
        NetRustState.setLogLevel(settings.logLevel)
    }

    private fun encodeIdList(ids: List<Long>): String = runCatching {
        val array = JSONArray()
        ids.distinct().take(16).forEach { array.put(it) }
        array.toString()
    }.getOrDefault("[]")

    private fun decodeIdList(raw: String?): List<Long> = runCatching {
        val array = JSONArray(raw ?: "[]")
        (0 until array.length()).mapNotNull { index ->
            array.optLong(index, -1L).takeIf { it > 0L }
        }.distinct().take(16)
    }.getOrDefault(emptyList())

    private fun encodeSplitDns(rules: List<SplitDnsRule>): String = runCatching {
        val array = JSONArray()
        rules.take(64).forEach { rule ->
            array.put(
                JSONObject()
                    .put("enabled", rule.enabled)
                    .put("pattern", rule.pattern.trim())
                    .put("server", rule.server.trim()),
            )
        }
        array.toString()
    }.getOrDefault("[]")

    private fun decodeSplitDns(raw: String?): List<SplitDnsRule> = runCatching {
        val array = JSONArray(raw ?: "[]")
        (0 until array.length()).mapNotNull { index ->
            val item = array.optJSONObject(index) ?: return@mapNotNull null
            SplitDnsRule(
                enabled = item.optBoolean("enabled", true),
                pattern = item.optString("pattern", "").trim(),
                server = item.optString("server", "").trim(),
            )
        }.take(64)
    }.getOrDefault(emptyList())
}

/** Clamp a user-entered MTU into the safe 1280-1500 range. */
fun normalizeMtu(value: Int): Int =
    value.coerceIn(SettingsStore.MIN_MTU, SettingsStore.MAX_MTU)

/** One active non-loopback IPv4 address shown in the LAN sharing card. */
data class LanAddress(val name: String, val address: String)

/**
 * Enumerate active Wi-Fi, hotspot, and other non-loopback IPv4 addresses.
 *
 * `NetworkInterface` needs no root and no special permission. Link-local,
 * loopback, multicast, and unspecified entries are dropped; hotspot and Wi-Fi
 * interface names sort first, then the usual private subnets.
 */
fun detectLanIpv4Addresses(): List<LanAddress> = runCatching {
    Collections.list(NetworkInterface.getNetworkInterfaces()).asSequence()
        .filter { iface -> runCatching { iface.isUp }.getOrDefault(false) }
        .filter { iface -> runCatching { !iface.isLoopback }.getOrDefault(false) }
        .filter { iface -> !isIgnoredLanInterface(iface.name) }
        .flatMap { iface ->
            Collections.list(iface.inetAddresses).asSequence()
                .filterIsInstance<Inet4Address>()
                .filter { address ->
                    !address.isLoopbackAddress &&
                        !address.isLinkLocalAddress &&
                        !address.isAnyLocalAddress &&
                        !address.isMulticastAddress
                }
                .mapNotNull { address -> address.hostAddress?.let { LanAddress(iface.name, it) } }
        }
        .distinctBy { it.address }
        .sortedWith(compareBy({ lanPriority(it) }, { it.address }))
        .toList()
}.getOrDefault(emptyList())

/**
 * The VPN's own `tun0`, cellular data, and container bridges are not LAN
 * addresses. Android has no friendly interface names, so the kernel name is
 * the reliable discriminator.
 */
private fun isIgnoredLanInterface(name: String): Boolean {
    val lower = name.lowercase(Locale.ROOT)
    return listOf(
        "tun", "tap", "ppp", "ipsec", "wireguard", "wg", "netrust", "vpn",
        "tailscale", "docker", "veth", "br-", "virbr", "vmnet", "vboxnet",
        "rmnet", "p2p", "ccmni", "clat", "dummy", "bluetooth",
    ).any { lower.startsWith(it) }
}

private fun lanPriority(entry: LanAddress): Int {
    val name = entry.name.lowercase(Locale.ROOT)
    val address = entry.address
    val secondOctet = address.split('.').getOrNull(1)?.toIntOrNull()
    return when {
        name.startsWith("ap") || name.startsWith("swlan") -> 0
        name.startsWith("wlan") -> 1
        address.startsWith("192.168.43.") || address.startsWith("192.168.137.") -> 2
        address.startsWith("192.168.") -> 3
        address.startsWith("10.") -> 4
        address.startsWith("172.") && secondOctet in 16..31 -> 5
        else -> 6
    }
}

/** Routing policy and TUN toggles persisted for the next service start. */
data class RoutingSettings(
    val policy: RoutingPolicy = RoutingPolicy(),
    val blockIpv6: Boolean = true,
    val blockQuic: Boolean = false,
    val secondaryProfileId: Long? = null,
    val secondaryPort: Int = 10809,
)

object RoutingStore {
    private const val PREFS = "netrust_routing"
    private const val KEY_POLICY = "policy"
    private const val KEY_IPV6 = "block_ipv6"
    private const val KEY_QUIC = "block_quic"
    private const val KEY_SECONDARY_PROFILE = "secondary_profile"
    private const val KEY_SECONDARY_PORT = "secondary_port"

    fun load(context: Context): RoutingSettings {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val profile = prefs.getLong(KEY_SECONDARY_PROFILE, -1L).takeIf { it >= 0L }
        return RoutingSettings(
            policy = RoutingPolicy.fromJson(prefs.getString(KEY_POLICY, null)),
            blockIpv6 = prefs.getBoolean(KEY_IPV6, true),
            blockQuic = prefs.getBoolean(KEY_QUIC, false),
            secondaryProfileId = profile,
            secondaryPort = prefs.getInt(KEY_SECONDARY_PORT, 10809)
                .coerceIn(1024, 65535),
        )
    }

    fun save(context: Context, settings: RoutingSettings) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_POLICY, settings.policy.toJson())
            .putBoolean(KEY_IPV6, settings.blockIpv6)
            .putBoolean(KEY_QUIC, settings.blockQuic)
            .putLong(KEY_SECONDARY_PROFILE, settings.secondaryProfileId ?: -1L)
            .putInt(KEY_SECONDARY_PORT, settings.secondaryPort.coerceIn(1024, 65535))
            .apply()
    }

    fun savePolicy(context: Context, policy: RoutingPolicy) {
        save(context, load(context).copy(policy = policy))
    }
}

/** User-facing labels for the engine's routing vocabulary. */
fun actionLabel(action: String): String = when (action) {
    "proxy_auto" -> "Auto (tunnel)"
    "proxy_ipv4_only" -> "Force IPv4"
    "proxy_ipv6_only" -> "Force IPv6"
    "direct" -> "Direct"
    "block" -> "Block"
    else -> action
}

fun matchLabel(matchType: String): String = when (matchType) {
    "domain_suffix" -> "Domain suffix"
    "domain_exact" -> "Exact domain"
    "domain_keyword" -> "Domain keyword"
    "ip_cidr" -> "IP / CIDR"
    else -> matchType
}

/** Compact byte and rate formatting for counters and notifications. */
fun humanBytes(value: Long): String {
    if (value < 1024) return "$value B"
    val units = listOf("KB", "MB", "GB", "TB")
    var scaled = value.toDouble()
    var unit = -1
    while (scaled >= 1024.0 && unit < units.lastIndex) {
        scaled /= 1024.0
        unit++
    }
    return String.format(Locale.US, "%.1f %s", scaled, units[unit])
}

fun humanRate(bytesPerSecond: Long): String = "${humanBytes(bytesPerSecond.coerceAtLeast(0L))}/s"

/** Reduce the raw UniFFI diagnostic to something useful on the Home card. */
fun friendlyPingError(error: Throwable): String {
    val raw = generateSequence(error) { it.cause }
        .mapNotNull { it.message }
        .joinToString(" ")
        .lowercase(Locale.US)
    return when {
        "hostname mismatch" in raw || "certificate_verify_failed" in raw ->
            "TLS hostname mismatch — enable Insecure or check SNI"
        "502 bad gateway" in raw || "server/proxy returned 502" in raw ->
            "Server/proxy returned 502 Bad Gateway — check WS Host/Path or server status"
        "timed out" in raw || "timeout" in raw ->
            "Probe timed out — check the server or network"
        "connection refused" in raw ->
            "Connection refused — check address and port"
        "proxy handshake failed" in raw ->
            "Tunnel handshake failed — check protocol and TLS settings"
        else -> "Ping failed — open Logs for details"
    }
}

/** Honor Android's Animator duration scale (0 = remove animations). */
fun motionDurationMs(context: Context, requested: Int): Int = runCatching {
    val scale = android.provider.Settings.Global.getFloat(
        context.contentResolver,
        android.provider.Settings.Global.ANIMATOR_DURATION_SCALE,
        1f,
    )
    if (scale == 0f) 0 else requested
}.getOrDefault(requested)
