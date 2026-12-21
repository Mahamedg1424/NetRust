package com.netrust.app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.netrust.app.ui.describeThrowable
import java.util.concurrent.atomic.AtomicLong

/** Last connection mode persisted for the next boot. */
enum class BootMode {
    TUN,
    PROXY;

    companion object {
        fun fromStored(raw: String?): BootMode =
            if (raw.equals("PROXY", ignoreCase = true)) PROXY else TUN
    }
}

/** Stable automatic-start reason labels shared by Android and lifecycle diagnostics. */
object VpnStartIntentPolicy {
    const val AUTO_CONNECT_ON_BOOT = "AutoConnectOnBoot"
    const val ALWAYS_ON_VPN_START = "AlwaysOnVpnStart"

    private val BOOT_ACTIONS = setOf(
        Intent.ACTION_BOOT_COMPLETED,
        "android.intent.action.QUICKBOOT_POWERON",
        "com.htc.intent.action.QUICKBOOT_POWERON",
    )

    fun isBootAction(action: String?): Boolean = action != null && action in BOOT_ACTIONS

    /**
     * Android's built-in Always-on VPN starts the service with the framework
     * `VpnService.SERVICE_INTERFACE` action and no NetRust extras. Treat that
     * action as a first-class automatic start, never as an unknown sticky
     * intent. A null intent is deliberately not matched here: that is the
     * START_STICKY redelivery which must never build a fresh tunnel by itself.
     */
    fun isAlwaysOnSystemIntent(action: String?): Boolean =
        action == VpnService.SERVICE_INTERFACE || action == "android.net.VpnService"

    fun startReasonFor(action: String?, requestedReason: String?): String = when {
        isAlwaysOnSystemIntent(action) -> ALWAYS_ON_VPN_START
        !requestedReason.isNullOrBlank() -> requestedReason
        else -> "UserStart"
    }

    fun isAutomaticStartReason(reason: String): Boolean =
        reason == AUTO_CONNECT_ON_BOOT || reason == ALWAYS_ON_VPN_START
}

/** Whether an automatic start must park until a physical network exists. */
enum class BootNetworkWaitAction {
    WAIT_FOR_NETWORK,
    START_IMMEDIATELY,
    NOT_AUTO_START,
}

object BootAutoConnectActionPolicy {
    fun networkWaitAction(reason: String, hasInternetNetwork: Boolean): BootNetworkWaitAction =
        when {
            !VpnStartIntentPolicy.isAutomaticStartReason(reason) ->
                BootNetworkWaitAction.NOT_AUTO_START
            hasInternetNetwork -> BootNetworkWaitAction.START_IMMEDIATELY
            else -> BootNetworkWaitAction.WAIT_FOR_NETWORK
        }
}

/** Policy for a framework Always-on VPN start with no NetRust extras. */
enum class AlwaysOnVpnAction {
    START,
    SKIP_NO_PROFILE,
    SKIP_USER_STOPPED,
}

object AlwaysOnVpnPolicy {
    fun decide(hasProfile: Boolean, explicitlyStopped: Boolean): AlwaysOnVpnAction = when {
        !hasProfile -> AlwaysOnVpnAction.SKIP_NO_PROFILE
        explicitlyStopped -> AlwaysOnVpnAction.SKIP_USER_STOPPED
        else -> AlwaysOnVpnAction.START
    }
}

object BootReconnectBackoff {
    /**
     * Boot starts use a short 1s -> 2s -> 4s ramp so a transient TLS/DNS
     * failure cannot push the first connection minutes out. Normal sessions
     * keep the existing 1.5s -> 3s -> 6s -> 12s -> 24s cap. Network callbacks
     * reset the attempt counter before the next dial.
     */
    fun delayMs(attempt: Int, bootInitiated: Boolean): Long = if (bootInitiated) {
        (1_000L shl (attempt - 1).coerceIn(0, 2)).coerceAtMost(4_000L)
    } else {
        (1_500L shl (attempt - 1).coerceIn(0, 5)).coerceAtMost(30_000L)
    }
}

/**
 * Boot timing markers kept in process memory only. They contain monotonic
 * timestamps and never profile data. LifecycleDiag persists each snapshot as a
 * bounded JSON line, so a real device trace distinguishes OS broadcast delay
 * from application work.
 */
object BootTiming {
    private val receiverAt = AtomicLong(0L)
    private val serviceStartAt = AtomicLong(0L)
    private val firstNetworkAt = AtomicLong(0L)
    private val connectedAt = AtomicLong(0L)

    fun onReceiver(elapsedMs: Long) {
        receiverAt.compareAndSet(0L, elapsedMs.coerceAtLeast(0L))
    }

    fun onServiceStart(elapsedMs: Long) {
        serviceStartAt.compareAndSet(0L, elapsedMs.coerceAtLeast(0L))
    }

    fun onFirstNetwork(elapsedMs: Long): Boolean =
        firstNetworkAt.compareAndSet(0L, elapsedMs.coerceAtLeast(0L))

    fun onConnected(elapsedMs: Long): Boolean =
        connectedAt.compareAndSet(0L, elapsedMs.coerceAtLeast(0L))

    fun hasReceiver(): Boolean = receiverAt.get() > 0L

    fun detail(nowElapsedMs: Long): String {
        val receiver = receiverAt.get()
        val service = serviceStartAt.get()
        val network = firstNetworkAt.get()
        val connected = connectedAt.get()
        return "elapsed_realtime_ms=$nowElapsedMs " +
            "boot_to_receiver_ms=${receiver.takeIf { it > 0L } ?: -1L} " +
            "receiver_to_service_ms=${delta(receiver, service)} " +
            "service_to_network_ms=${delta(service, network)} " +
            "network_to_connected_ms=${delta(network, connected)}"
    }

    private fun delta(start: Long, end: Long): Long =
        if (start > 0L && end >= start) end - start else -1L
}

/** Persisted boot preference; shares `netrust_prefs` with profile selection. */
object BootPreferences {
    private const val PREFS = "netrust_prefs"
    private const val KEY_ENABLED = "auto_connect_on_boot"
    private const val KEY_LAST_MODE = "last_connection_mode"
    private const val KEY_SUPPRESSED = "auto_start_suppressed"

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun enabled(context: Context): Boolean = prefs(context).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_ENABLED, enabled).apply()
    }

    fun lastMode(context: Context): BootMode =
        BootMode.fromStored(prefs(context).getString(KEY_LAST_MODE, null))

    fun setLastMode(context: Context, mode: BootMode) {
        prefs(context).edit().putString(KEY_LAST_MODE, mode.name).apply()
    }

    /** True when the user pressed Stop since the last explicit user start. */
    fun autoStartSuppressed(context: Context): Boolean =
        prefs(context).getBoolean(KEY_SUPPRESSED, false)

    fun setAutoStartSuppressed(context: Context, suppressed: Boolean) {
        prefs(context).edit().putBoolean(KEY_SUPPRESSED, suppressed).apply()
    }
}

enum class BootAutoConnectAction {
    SKIP_DISABLED,
    SKIP_NO_PROFILE,
    NOTIFY_TUN_CONSENT,
    START,
}

/** Pure, unit-testable policy for the boot receiver. */
object BootAutoConnectPolicy {
    fun decide(
        enabled: Boolean,
        hasProfile: Boolean,
        mode: BootMode,
        tunConsentRequired: Boolean,
    ): BootAutoConnectAction = when {
        !enabled -> BootAutoConnectAction.SKIP_DISABLED
        !hasProfile -> BootAutoConnectAction.SKIP_NO_PROFILE
        mode == BootMode.TUN && tunConsentRequired -> BootAutoConnectAction.NOTIFY_TUN_CONSENT
        else -> BootAutoConnectAction.START
    }
}

/** Safe one-tap shortcuts shown below the boot toggle. */
object BootSystemSettings {
    fun openAlwaysOnVpn(context: Context): Boolean = launchFirst(
        context,
        listOf(
            Intent(Settings.ACTION_VPN_SETTINGS),
            Intent(Settings.ACTION_WIRELESS_SETTINGS),
            appDetails(context),
        ),
    )

    fun openBatteryOptimization(context: Context): Boolean = launchFirst(
        context,
        listOf(
            Intent(
                Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                Uri.parse("package:${context.packageName}"),
            ),
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
            appDetails(context),
        ),
    )

    private fun appDetails(context: Context): Intent =
        Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:${context.packageName}"),
        )

    private fun launchFirst(context: Context, intents: List<Intent>): Boolean {
        for (intent in intents) {
            val launched = runCatching {
                context.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }.isSuccess
            if (launched) return true
        }
        return false
    }
}

/** One-tap fallback used when automatic start cannot proceed. */
object BootNotifications {
    private const val CHANNEL_ID = "netrust-boot"
    private const val NOTIFICATION_ID = 28

    fun showVpnConsentNeeded(context: Context) {
        show(
            context,
            "VPN permission needed",
            "Tap to open NetRust and grant VPN permission for boot auto-connect.",
        )
    }

    fun showStartBlocked(context: Context) {
        show(
            context,
            "NetRust couldn't start automatically",
            "Tap to open NetRust and connect, or allow background start in system settings.",
        )
    }

    private fun show(context: Context, title: String, body: String) {
        val app = context.applicationContext
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val manager = app.getSystemService(NotificationManager::class.java)
                manager?.createNotificationChannel(
                    NotificationChannel(
                        CHANNEL_ID,
                        "Boot auto-connect",
                        NotificationManager.IMPORTANCE_HIGH,
                    ).apply { description = "VPN permission or manual connect after device boot" },
                )
            }
            val open = PendingIntent.getActivity(
                app,
                1003,
                Intent(app, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
                },
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val notification = NotificationCompat.Builder(app, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_vpn)
                .setContentTitle(title)
                .setContentText(body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setAutoCancel(true)
                .setContentIntent(open)
                .build()
            NotificationManagerCompat.from(app).notify(NOTIFICATION_ID, notification)
        }.onFailure { error ->
            LifecycleDiag.record(
                app,
                "boot",
                "BootNotificationFailed",
                describeThrowable(error),
            )
        }
    }
}

/**
 * Fast boot/quick-boot trigger. It intentionally performs no profile parsing,
 * store reads, VPN consent query, or coroutine/goAsync work before dispatching
 * the foreground service. The service performs every gate on its IO scope.
 */
class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!VpnStartIntentPolicy.isBootAction(intent.action)) return
        val app = context.applicationContext
        val elapsed = SystemClock.elapsedRealtime()
        BootTiming.onReceiver(elapsed)
        LifecycleDiag.record(
            app,
            "boot",
            "BootReceiverArrival",
            BootTiming.detail(elapsed),
        )
        if (!BootPreferences.enabled(app)) {
            // One boolean read avoids starting a foreground service for users
            // who never opted in. No profile/consent work happens here.
            LifecycleDiag.record(app, "boot", "AutoConnectSkipped", "disabled")
            return
        }
        try {
            val component = ContextCompat.startForegroundService(
                app,
                NetRustVpnService.autoConnectIntent(
                    app,
                    VpnStartIntentPolicy.AUTO_CONNECT_ON_BOOT,
                ),
            )
            LifecycleDiag.record(
                app,
                "boot",
                "AutoConnectStartDispatched",
                "component=$component action=${intent.action}",
            )
        } catch (error: IllegalStateException) {
            val api = Build.VERSION.SDK_INT
            LifecycleDiag.record(
                app,
                "boot",
                "AutoConnectStartBlocked",
                "api=$api fgs_restricted=${api >= Build.VERSION_CODES.S} " +
                    "${error.javaClass.simpleName}: ${error.message.orEmpty().take(160)}",
            )
            BootNotifications.showStartBlocked(app)
        } catch (error: Throwable) {
            LifecycleDiag.record(
                app,
                "boot",
                "AutoConnectFailed",
                describeThrowable(error),
            )
        }
    }
}
