package com.netrust.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.netrust.app.ui.EngineHolder
import com.netrust.app.ui.NetRustState
import com.netrust.app.ui.ProfileStore
import com.netrust.app.ui.RoutingStore
import com.netrust.app.ui.describeThrowable
import com.netrust.app.ui.humanRate
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.netrust_ffi.AndroidVpnHost
import uniffi.netrust_ffi.FfiException

/**
 * Foreground VPN service and the Android side of the engine bridge.
 *
 * The service owns the `VpnService.Builder` lifecycle, passes the detached TUN
 * descriptor to [uniffi.netrust_ffi.NetRustEngine.startVpn], and exposes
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
    private var connectJob: Job? = null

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
        startForeground(NOTIFICATION_ID, buildNotification("Connecting…", "Starting the tunnel"))
        if (isRunning || connectJob?.isActive == true) {
            return Service.START_STICKY
        }

        val extras = intent
        val routing = RoutingStore.load(this)
        val profileJson = extras?.getStringExtra(EXTRA_PROFILE_JSON)?.takeIf { it.isNotBlank() }
            ?: ProfileStore.selectedJson(this)
        if (profileJson.isNullOrBlank()) {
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
        connectJob = scope.launch {
            val builder = this@NetRustVpnService.Builder()
                .setSession("NetRust")
                .setMtu(1500)
                .addAddress("10.0.0.2", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("1.1.1.1")
                .addDisallowedApplication(packageName)
            // A has-IPv6-address route carries v6; a bare ::/0 route blackholes
            // it so a dual-stack app cannot leak around the tunnel.
            if (!ipv6LeakBlock) {
                builder.addAddress("fd00::2", 64)
            }
            builder.addRoute("::", 0)

            val descriptor: ParcelFileDescriptor? = try {
                builder.establish()
            } catch (error: Exception) {
                null
            }
            if (descriptor == null) {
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
            val fd = descriptor.detachFd()
            try {
                engine.startVpn(
                    profileJson,
                    routingJson,
                    fd,
                    "1.1.1.1",
                    ipv6LeakBlock,
                    blockQuicUdp,
                )
            } catch (error: FfiException) {
                fail(error.message ?: "The engine could not start the tunnel.")
                return@launch
            } catch (error: Throwable) {
                fail(describeThrowable(error))
                return@launch
            }
            // A stop request may have landed while the engine was starting.
            ensureActive()

            isRunning = true
            NetRustState.stats(0uL, 0uL, "connected")
            lastNotificationAt = 0L
            updateNotification(0L, 0L)
        }
    }

    private fun stopVpn() {
        connectJob?.cancel()
        isRunning = false
        scope.launch {
            EngineHolder.active()?.stopVpn()
            NetRustState.reset()
            withContext(Dispatchers.Main) {
                stopForeground(Service.STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    private fun fail(message: String) {
        isRunning = false
        NetRustState.log("error", "VPN", message)
        NetRustState.stats(0uL, 0uL, "error")
        updateNotification(0L, 0L, message)
        scope.launch {
            EngineHolder.active()?.stopVpn()
            delay(1500)
            NetRustState.reset()
            withContext(Dispatchers.Main) {
                stopForeground(Service.STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    override fun onRevoke() {
        isRunning = false
        NetRustState.log("warn", "VPN", "Another VPN app replaced NetRust's tunnel.")
        scope.launch {
            EngineHolder.active()?.stopVpn()
            NetRustState.reset()
            withContext(Dispatchers.Main) {
                stopForeground(Service.STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    override fun onDestroy() {
        EngineHolder.detach(this)
        connectJob?.cancel()
        scope.cancel()
        isRunning = false
        NetRustState.reset()
        super.onDestroy()
    }

    // --- AndroidVpnHost -----------------------------------------------------

    /** Called by netrust-core for every outbound socket it dials. */
    override fun protectFd(fd: Int): Boolean = protect(fd)

    override fun onLog(level: String, tag: String, message: String) {
        NetRustState.log(level, tag, message)
    }

    override fun onStats(bytesUp: ULong, bytesDown: ULong, state: String) {
        NetRustState.stats(bytesUp, bytesDown, state)
        when (state) {
            "connected" -> {
                isRunning = true
                updateNotification(bytesUp.toLong(), bytesDown.toLong())
            }
            "error" -> {
                isRunning = false
                updateNotification(0L, 0L, "The tunnel stopped unexpectedly")
                scope.launch {
                    delay(1500)
                    NetRustState.reset()
                    withContext(Dispatchers.Main) {
                        stopForeground(Service.STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    }
                }
            }
            else -> updateNotification(bytesUp.toLong(), bytesDown.toLong())
        }
    }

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
