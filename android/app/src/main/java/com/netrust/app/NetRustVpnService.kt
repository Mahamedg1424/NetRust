package com.netrust.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.netrust.app.ui.EngineHolder
import com.netrust.app.ui.NetRustState
import com.netrust.app.ui.ProfileStore
import com.netrust.app.ui.RoutingStore
import com.netrust.app.ui.SettingsStore
import com.netrust.app.ui.describeThrowable
import com.netrust.app.ui.humanRate
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import uniffi.netrust_ffi.AndroidVpnHost
import uniffi.netrust_ffi.FfiException

/**
 * Foreground VPN service and the Android side of the engine bridge.
 *
 * The service owns the `VpnService.Builder` lifecycle, passes the detached TUN
 * descriptor to [uniffi.netrust_ffi.NetRustEngine.startVpnWithMtu], and exposes
 * `VpnService.protect` through [protectFd] so the engine's outbound sockets
 * bypass the tunnel.
 */
class NetRustVpnService : VpnService(), AndroidVpnHost {
    companion object {
        const val ACTION_START = "com.netrust.app.action.START"
        const val ACTION_STOP = "com.netrust.app.action.STOP"

        private const val EXTRA_PROFILE_JSON = "profile_json"
        private const val EXTRA_ROUTING_JSON = "routing_json"
        private const val EXTRA_IPV6_BLOCK = "ipv6_block"
        private const val EXTRA_BLOCK_QUIC = "block_quic"

        private const val CHANNEL_ID = "netrust-vpn"
        private const val NOTIFICATION_ID = 27

        private const val MAX_RECONNECT_ATTEMPTS = 5
        private const val MAX_RECONNECT_DELAY_MS = 30_000L

        /**
         * Upper bound for the engine teardown during a user-visible disconnect.
         * Safely longer than the Rust side's <1 s TUN teardown, so `stopSelf()`
         * can never cancel the service scope before the kernel descriptor (and
         * therefore the system VPN key) is released.
         */
        private const val STOP_TIMEOUT_MS = 4_000L

        /** Engine log fragments that mean a retry cannot succeed. */
        private val FATAL_LOG_MARKERS = arrayOf(
            "invalid profile",
            "invalid routing",
            "unsupported",
            "authentication",
            "unauthorized",
            "not configured",
        )

        @Volatile
        var isRunning: Boolean = false
            private set

        /** Intent that starts the service from the current persisted settings. */
        fun startIntent(context: Context): Intent {
            val routing = RoutingStore.load(context)
            return Intent(context, NetRustVpnService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_PROFILE_JSON, ProfileStore.selectedJson(context).orEmpty())
                .putExtra(EXTRA_ROUTING_JSON, routing.policy.toJson())
                .putExtra(EXTRA_IPV6_BLOCK, routing.blockIpv6)
                .putExtra(EXTRA_BLOCK_QUIC, routing.blockQuic)
        }

        fun stopIntent(context: Context): Intent =
            Intent(context, NetRustVpnService::class.java).setAction(ACTION_STOP)
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Serializes engine start/stop calls so a stop cannot race a fresh start. */
    private val engineMutex = Mutex()

    @Volatile
    private var connectJob: Job? = null
    @Volatile
    private var reconnectJob: Job? = null

    /** Bumped whenever a new session is accepted; stale cleanup blocks bail out. */
    @Volatile
    private var sessionToken = 0L

    @Volatile
    private var stopping = false
    @Volatile
    private var autoReconnect = true
    @Volatile
    private var fatalError = false
    @Volatile
    private var reconnectAttempts = 0

    /** True between a successful engine start and the next cleanup. */
    @Volatile
    private var engineStarted = false

    private var lastProfileJson = ""
    private var lastRoutingJson = ""
    private var lastIpv6Block = true
    private var lastBlockQuic = false

    private var lastUp = 0L
    private var lastDown = 0L
    private var lastStatsAt = 0L
    private var lastNotificationAt = 0L

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        EngineHolder.attach(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return Service.START_NOT_STICKY
        }

        val extras = intent
        val routing = RoutingStore.load(this)
        val profileJson = extras?.getStringExtra(EXTRA_PROFILE_JSON)?.takeIf { it.isNotBlank() }
            ?: ProfileStore.selectedJson(this)
        if (profileJson.isNullOrBlank()) {
            // The service was started with startForegroundService(), so it must
            // enter the foreground before it can report the failure.
            startForeground(NOTIFICATION_ID, buildNotification("NetRust · Disconnected", "No profile selected"))
            fail("No profile is selected. Import one on the Profiles tab.")
            return Service.START_NOT_STICKY
        }
        val routingJson = extras?.getStringExtra(EXTRA_ROUTING_JSON)
            ?.takeIf { it.isNotBlank() }
            ?: routing.policy.toJson()
        val ipv6LeakBlock = extras?.getBooleanExtra(EXTRA_IPV6_BLOCK, routing.blockIpv6)
            ?: routing.blockIpv6
        val blockQuicUdp = extras?.getBooleanExtra(EXTRA_BLOCK_QUIC, routing.blockQuic)
            ?: routing.blockQuic

        // A repeated START is idempotent: keep the live session, its counters,
        // and its notification. Only a changed profile or policy replaces the
        // tunnel, and that replacement happens through [connect].
        if (isRunning || connectJob?.isActive == true) {
            val sameSession = profileJson == lastProfileJson &&
                routingJson == lastRoutingJson &&
                ipv6LeakBlock == lastIpv6Block &&
                blockQuicUdp == lastBlockQuic
            if (sameSession) {
                return Service.START_STICKY
            }
            reconnectJob?.cancel()
            connectJob?.cancel()
            isRunning = false
        }

        // Invalidate delayed cleanup blocks from a previous session before this
        // one takes ownership of the service.
        sessionToken += 1
        reconnectJob?.cancel()
        stopping = false
        reconnectAttempts = 0
        lastProfileJson = profileJson
        lastRoutingJson = routingJson
        lastIpv6Block = ipv6LeakBlock
        lastBlockQuic = blockQuicUdp
        startForeground(NOTIFICATION_ID, buildNotification("Connecting…", "Starting the tunnel"))
        NetRustState.stats(0uL, 0uL, "connecting")
        connect(profileJson, routingJson, ipv6LeakBlock, blockQuicUdp)
        return Service.START_STICKY
    }

    /** Build the descriptor, then hand it and the selected policy to Rust. */
    private fun connect(
        profileJson: String,
        routingJson: String,
        ipv6LeakBlock: Boolean,
        blockQuicUdp: Boolean,
    ) {
        connectJob?.cancel()
        fatalError = false
        val token = sessionToken
        connectJob = scope.launch {
            val settings = SettingsStore.load(this@NetRustVpnService)
            autoReconnect = settings.autoReconnect
            val builder = this@NetRustVpnService.Builder()
                .setSession("NetRust")
                .setMtu(settings.mtu)
                .addAddress("10.0.0.2", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(settings.dnsServer)
                .addDisallowedApplication(packageName)
            // Bypass the configured apps; uninstalled entries are harmless.
            settings.bypassPackages.forEach { pkg ->
                runCatching { builder.addDisallowedApplication(pkg) }
            }
            // A has-IPv6-address route carries v6; a bare ::/0 route blackholes
            // it so a dual-stack app cannot leak around the tunnel.
            if (!ipv6LeakBlock) {
                builder.addAddress("fd00::2", 64)
            }
            builder.addRoute("::", 0)

            val descriptor = try {
                builder.establish()
            } catch (error: Exception) {
                null
            } ?: run {
                fail("Android refused to establish the VPN interface.")
                return@launch
            }

            val engine = try {
                EngineHolder.engine()
            } catch (error: Throwable) {
                descriptor.close()
                fail(describeThrowable(error))
                return@launch
            }

            var descriptorDetached = false
            var descriptorClosed = false
            var startedHere = false
            try {
                engineMutex.withLock {
                    // A stop may have landed while the interface was prepared. The
                    // descriptor is still owned here until it is detached below.
                    if (!isActive) {
                        descriptor.close()
                        descriptorClosed = true
                        return@launch
                    }
                    // Release any session left behind by a replaced profile/policy.
                    if (engineStarted) {
                        stopEngine()
                    }
                    val fd = descriptor.detachFd()
                    descriptorDetached = true
                    try {
                        engine.startVpnWithMtu(
                            profileJson,
                            routingJson,
                            fd,
                            settings.dnsServer,
                            settings.mtu.toUShort(),
                            ipv6LeakBlock,
                            blockQuicUdp,
                        )
                        startedHere = true
                        engineStarted = true
                    } catch (error: FfiException) {
                        // A stop that landed during the dial shows up as a
                        // cancellation; the stop path already owns the UI.
                        if (token != sessionToken) return@launch
                        fail(error.message ?: "The engine could not start the tunnel.")
                        return@launch
                    } catch (error: Throwable) {
                        if (token != sessionToken) return@launch
                        fail(describeThrowable(error))
                        return@launch
                    }
                }

                // A stop or a newer start may have landed while the engine was
                // starting. Only tear down the session this attempt owns, but
                // always do so after a stop: the stop path may already have
                // returned while this dial was still in flight.
                if (!isActive) {
                    // The coroutine is cancelled here, so a plain suspension
                    // would throw before cleanup runs; NonCancellable keeps the
                    // engine teardown reachable.
                    withContext(NonCancellable) {
                        engineMutex.withLock {
                            if (startedHere && (token == sessionToken || stopping)) {
                                stopEngine()
                            }
                        }
                    }
                    return@launch
                }

                isRunning = true
                reconnectAttempts = 0
                NetRustState.stats(0uL, 0uL, "connected")
                lastNotificationAt = 0L
                updateNotification(0L, 0L)
            } finally {
                // Before detachFd the descriptor is ours to close; afterwards the
                // engine owns the native fd.
                if (!descriptorDetached && !descriptorClosed) {
                    runCatching { descriptor.close() }
                }
            }
        }
    }

    private fun stopVpn() {
        // Publish the stop before touching the engine: every stale coroutine
        // observes the new token, and the UI reflects the disconnect
        // immediately instead of waiting for the tunnel teardown.
        val token = ++sessionToken
        stopping = true
        reconnectJob?.cancel()
        connectJob?.cancel()
        isRunning = false
        NetRustState.reset()
        scope.launch {
            // `stopSelf()` cancels this scope, so the engine teardown must be
            // non-cancellable: Android only removes the VPN key once Rust has
            // closed the TUN descriptor, and that must finish first.
            withContext(NonCancellable) {
                withTimeoutOrNull(STOP_TIMEOUT_MS) {
                    // Signal Rust outside [engineMutex] first. A start that is
                    // already dialing holds that mutex for up to 25 s and
                    // cannot be cancelled cooperatively, but the engine
                    // observes this request within one event poll and tears its
                    // half-built session down.
                    if (token == sessionToken) {
                        runCatching { EngineHolder.active()?.stopVpn() }
                    }
                    engineMutex.withLock {
                        // A newer start may already own the engine; only stop
                        // the session this token belongs to.
                        if (token == sessionToken) {
                            stopEngine()
                        }
                    }
                }
                // The notification and the service leave only after the engine
                // had its bounded chance to close the `tun` fd, so Android can
                // never keep routing traffic into a dead service.
                withContext(Dispatchers.Main) {
                    stopForeground(Service.STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
    }

    private fun fail(message: String) {
        val token = ++sessionToken
        stopping = true
        reconnectJob?.cancel()
        isRunning = false
        reconnectAttempts = 0
        NetRustState.log("error", "VPN", message)
        NetRustState.stats(0uL, 0uL, "error")
        updateNotification(0L, 0L, message)
        scope.launch {
            engineMutex.withLock {
                if (token == sessionToken) {
                    stopEngine()
                }
            }
            delay(1500)
            if (token != sessionToken) return@launch
            NetRustState.reset()
            withContext(Dispatchers.Main) {
                stopForeground(Service.STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    override fun onRevoke() {
        val token = ++sessionToken
        stopping = true
        reconnectJob?.cancel()
        connectJob?.cancel()
        isRunning = false
        NetRustState.log("warn", "VPN", "Another VPN app replaced NetRust's tunnel.")
        scope.launch {
            engineMutex.withLock {
                if (token == sessionToken) {
                    stopEngine()
                }
            }
            if (token != sessionToken) return@launch
            NetRustState.reset()
            withContext(Dispatchers.Main) {
                stopForeground(Service.STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    /**
     * Stops the engine session and releases its TUN descriptor. The caller must
     * hold [engineMutex]; the engine's stop is idempotent, so this is safe when
     * no session was started.
     */
    private fun stopEngine() {
        engineStarted = false
        runCatching { EngineHolder.active()?.stopVpn() }
    }

    override fun onDestroy() {
        EngineHolder.detach(this)
        stopping = true
        reconnectJob?.cancel()
        connectJob?.cancel()
        scope.cancel()
        isRunning = false
        NetRustState.reset()
        // `onDestroy` can run before a queued stop reached the engine, or
        // because the system destroyed the service while a session was still
        // live. A detached scope keeps this teardown alive after [scope] is
        // cancelled, and `stopVpn` is idempotent.
        CoroutineScope(Dispatchers.IO).launch {
            runCatching { EngineHolder.active()?.stopVpn() }
        }
        super.onDestroy()
    }

    // --- AndroidVpnHost -----------------------------------------------------

    /** Called by netrust-core for every outbound socket it dials. */
    override fun protectFd(fd: Int): Boolean = protect(fd)

    override fun onLog(level: String, tag: String, message: String) {
        NetRustState.log(level, tag, message)
        // Remember fatal engine errors so the reconnect loop can give up.
        if (level == "error" && FATAL_LOG_MARKERS.any { message.contains(it, ignoreCase = true) }) {
            fatalError = true
        }
    }

    override fun onStats(bytesUp: ULong, bytesDown: ULong, state: String) {
        // The stop path already told the UI "disconnected". Late callbacks from
        // the session being torn down must not flip it back to "connected" or
        // restart the reconnect loop while the service is leaving.
        if (stopping) {
            isRunning = false
            return
        }
        NetRustState.stats(bytesUp, bytesDown, state)
        when (state) {
            "connected" -> {
                if (!stopping) isRunning = true
                reconnectAttempts = 0
                updateNotification(bytesUp.toLong(), bytesDown.toLong())
            }
            "error" -> {
                isRunning = false
                // Stop the launch coroutine before it can report "connected"
                // after the engine has already failed.
                connectJob?.cancel()
                if (autoReconnect && !stopping && !fatalError &&
                    reconnectAttempts < MAX_RECONNECT_ATTEMPTS &&
                    lastProfileJson.isNotBlank() && reconnectJob?.isActive != true
                ) {
                    reconnectAttempts += 1
                    val delayMs = reconnectDelayMs(reconnectAttempts)
                    NetRustState.log(
                        "warn",
                        "VPN",
                        "Engine stopped; reconnect attempt " +
                            "$reconnectAttempts/$MAX_RECONNECT_ATTEMPTS in ${delayMs / 1000}s.",
                    )
                    NetRustState.stats(0uL, 0uL, "connecting")
                    updateNotification(0L, 0L, "Reconnecting…")
                    val token = sessionToken
                    reconnectJob = scope.launch {
                        engineMutex.withLock {
                            if (token == sessionToken) {
                                stopEngine()
                            }
                        }
                        delay(delayMs)
                        if (!stopping && token == sessionToken) {
                            connect(lastProfileJson, lastRoutingJson, lastIpv6Block, lastBlockQuic)
                        }
                    }
                } else {
                    val detail = if (fatalError) {
                        "A configuration or authentication error stopped the tunnel"
                    } else {
                        "The tunnel stopped unexpectedly"
                    }
                    updateNotification(0L, 0L, detail)
                    val token = sessionToken
                    scope.launch {
                        delay(1500)
                        // A newer start may have revived the service meanwhile;
                        // never tear down a session this error did not own.
                        if (token != sessionToken || isRunning) return@launch
                        NetRustState.reset()
                        withContext(Dispatchers.Main) {
                            stopForeground(Service.STOP_FOREGROUND_REMOVE)
                            stopSelf()
                        }
                    }
                }
            }
            "disconnected" -> {
                isRunning = false
                updateNotification(bytesUp.toLong(), bytesDown.toLong())
            }
            else -> updateNotification(bytesUp.toLong(), bytesDown.toLong())
        }
    }

    /** Exponential backoff with a hard ceiling: 1.5s, 3s, 6s, 12s, 24s. */
    private fun reconnectDelayMs(attempt: Int): Long =
        (1_500L shl (attempt - 1).coerceIn(0, 5)).coerceAtMost(MAX_RECONNECT_DELAY_MS)

    // --- Notification -------------------------------------------------------

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.vpn_channel_description)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    @Synchronized
    private fun updateNotification(bytesUp: Long, bytesDown: Long, overrideText: String? = null) {
        val now = SystemClock.elapsedRealtime()
        if (now - lastNotificationAt < 1500L && overrideText == null) return
        lastNotificationAt = now
        val state = NetRustState.snapshot.value.state
        val title = when (state) {
            "connected" -> "NetRust · Connected"
            "connecting" -> "NetRust · Connecting"
            "error" -> "NetRust · Error"
            else -> "NetRust · Disconnected"
        }
        val detail = overrideText ?: speedLine(bytesUp, bytesDown, now)
        runCatching {
            NotificationManagerCompat.from(this).notify(
                NOTIFICATION_ID,
                buildNotification(title, detail),
            )
        }
    }

    /** Bytes per second since the previous sample, rendered for the shade. */
    private fun speedLine(bytesUp: Long, bytesDown: Long, now: Long): String {
        val elapsedSeconds = (now - lastStatsAt).coerceAtLeast(1L) / 1000.0
        val upDelta = (bytesUp - lastUp).coerceAtLeast(0L)
        val downDelta = (bytesDown - lastDown).coerceAtLeast(0L)
        lastUp = bytesUp
        lastDown = bytesDown
        lastStatsAt = now
        return "↑ ${humanRate((upDelta / elapsedSeconds).toLong())}   ↓ ${
            humanRate((downDelta / elapsedSeconds).toLong())
        }"
    }

    private fun buildNotification(title: String, detail: String): Notification {
        val disconnect = PendingIntent.getService(
            this,
            0,
            stopIntent(this),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val open = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_vpn)
            .setContentTitle(title)
            .setContentText(detail)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .addAction(0, getString(R.string.notification_disconnect), disconnect)
            .build()
    }
}
