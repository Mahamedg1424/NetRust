package com.netrust.app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.netrust.app.ui.ProfileStore
import com.netrust.app.ui.describeThrowable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/** Last connection mode persisted for the next boot. */
enum class BootMode {
    TUN,
    PROXY;

    companion object {
        fun fromStored(raw: String?): BootMode =
            if (raw.equals("PROXY", ignoreCase = true)) PROXY else TUN
    }
}

/** Persisted boot preference; shares `netrust_prefs` with profile selection. */
object BootPreferences {
    private const val PREFS = "netrust_prefs"
    private const val KEY_ENABLED = "auto_connect_on_boot"
    private const val KEY_LAST_MODE = "last_connection_mode"

    fun enabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putBoolean(KEY_ENABLED, enabled).apply()
    }

    fun lastMode(context: Context): BootMode =
        BootMode.fromStored(
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_LAST_MODE, null),
        )

    fun setLastMode(context: Context, mode: BootMode) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_LAST_MODE, mode.name).apply()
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

/** Reconnect to the explicitly selected profile after a normal device boot. */
class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val app = context.applicationContext
        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val finished = withTimeoutOrNull(BOOT_TIMEOUT_MS) {
                    handleBoot(app)
                    true
                }
                if (finished == null) {
                    LifecycleDiag.record(app, "boot", "AutoConnectTimeout", "boot handler timed out")
                }
            } catch (error: Throwable) {
                LifecycleDiag.record(
                    app,
                    "boot",
                    "AutoConnectFailed",
                    describeThrowable(error),
                )
            } finally {
                pending.finish()
            }
        }
    }

    private fun handleBoot(context: Context) {
        val enabled = BootPreferences.enabled(context)
        val profile = if (enabled) ProfileStore.bootSelected(context) else null
        val mode = BootPreferences.lastMode(context)
        val tunConsentRequired = mode == BootMode.TUN && runCatching {
            VpnService.prepare(context) != null
        }.getOrDefault(true)
        when (BootAutoConnectPolicy.decide(enabled, profile != null, mode, tunConsentRequired)) {
            BootAutoConnectAction.SKIP_DISABLED -> {
                LifecycleDiag.record(context, "boot", "AutoConnectSkipped", "disabled")
            }
            BootAutoConnectAction.SKIP_NO_PROFILE -> {
                LifecycleDiag.record(
                    context,
                    "boot",
                    "AutoConnectSkipped",
                    "no saved profile",
                )
            }
            BootAutoConnectAction.NOTIFY_TUN_CONSENT -> {
                LifecycleDiag.record(
                    context,
                    "boot",
                    "AutoConnectNeedsVpnConsent",
                    "TUN mode needs VPN permission before automatic start",
                )
                BootNotifications.showVpnConsentNeeded(context)
            }
            BootAutoConnectAction.START -> startTunnel(context, mode, profile?.id ?: -1L)
        }
    }

    private fun startTunnel(context: Context, mode: BootMode, profileId: Long) {
        LifecycleDiag.record(
            context,
            "boot",
            "AutoConnectStartRequested",
            "mode=${mode.name} profile_id=$profileId",
        )
        try {
            val started = ContextCompat.startForegroundService(
                context,
                NetRustVpnService.startIntent(context, reason = "AutoConnectOnBoot", mode = mode),
            )
            LifecycleDiag.record(
                context,
                "boot",
                "AutoConnectStartDispatched",
                "component=$started mode=${mode.name}",
            )
        } catch (error: IllegalStateException) {
            val api = Build.VERSION.SDK_INT
            LifecycleDiag.record(
                context,
                "boot",
                "AutoConnectStartBlocked",
                "api=$api fgs_restricted=${api >= Build.VERSION_CODES.S} " +
                    "${error.javaClass.simpleName}: ${error.message.orEmpty().take(160)}",
            )
            BootNotifications.showStartBlocked(context)
        }
    }

    private companion object {
        const val BOOT_TIMEOUT_MS = 8_000L
    }
}
