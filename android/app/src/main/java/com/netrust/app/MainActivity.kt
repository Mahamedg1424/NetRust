package com.netrust.app

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.netrust.app.ui.NetRustApp
import com.netrust.app.ui.NetRustState
import com.netrust.app.ui.UpdateManager
import com.netrust.app.ui.NetRustTheme
import com.netrust.app.ui.ProfileStore
import com.netrust.app.ui.SettingsStore
import com.netrust.app.ui.EngineHolder
import com.netrust.app.ui.UI_JNI_TIMEOUT_MS
import com.netrust.app.ui.VpnSnapshot
import com.netrust.app.ui.runEngineIo
import kotlinx.coroutines.Job
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Single-activity host. It owns VPN consent, notification permission, and the
 * start/stop intents; all connection state flows back from the service.
 */
class MainActivity : ComponentActivity() {
    private val mainHandler = Handler(Looper.getMainLooper())

    /** A single consent flow is in flight; another tap must not open a second dialog. */
    private val consentInFlight = AtomicBoolean(false)

    /**
     * A single ACTION_START dispatch is in flight. Activity-result delivery and
     * post-dialog recomposition can both try to start; only the first wins.
     */
    private val startDispatchInFlight = AtomicBoolean(false)
    private var refreshJob: Job? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        // The consent flow is over regardless of the answer; release it before
        // dispatching so the result itself is never treated as a duplicate.
        consentInFlight.set(false)
        if (result.resultCode == Activity.RESULT_OK) {
            startTunnel()
        } else {
            toast(getString(R.string.vpn_permission_denied))
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { /* The foreground notification is advisory on Android 13+. */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        receiveProfileFileIntent(intent)
        enableEdgeToEdge()
        // Settings are only needed once the UI is up: SharedPreferences and
        // JSON parsing stay off the first-frame path.
        lifecycleScope.launch {
            withContext(Dispatchers.IO) { SettingsStore.load(applicationContext) }
        }
        requestNotificationPermission()
        setContent {
            NetRustTheme {
                val snapshot by NetRustState.snapshot.collectAsState()
                NetRustApp(
                    snapshot = snapshot,
                    onToggle = { toggleVpn(snapshot) },
                    onConnectFreeNode = { connectSelectedProfile() },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        receiveProfileFileIntent(intent)
    }

    /** ACTION_VIEW `.nr` content URIs open in the Profiles import preview. */
    private fun receiveProfileFileIntent(intent: Intent?) {
        if (intent?.action == Intent.ACTION_VIEW) {
            NetRustState.openProfileFile(intent.data)
        }
    }

    override fun onStart() {
        super.onStart()
        LifecycleDiag.record(this, "ui", "UiAttached", "MainActivity.onStart", 0L)
        NetRustState.setUiForeground(true)
        refreshEngineSnapshot()
    }

    override fun onResume() {
        super.onResume()
        NetRustState.setUiForeground(true)
        refreshEngineSnapshot()
        UpdateManager.resumePendingInstall(this)
    }

    override fun onStop() {
        NetRustState.setUiForeground(false)
        refreshJob?.cancel()
        refreshJob = null
        LifecycleDiag.record(this, "ui", "UiDetached", "MainActivity.onStop", 0L)
        super.onStop()
    }

    /**
     * Refresh only a compact status snapshot and the tail of the native log ring.
     * Both native calls are bounded at 500 ms and never run on the UI thread.
     */
    private fun refreshEngineSnapshot() {
        refreshJob?.cancel()
        refreshJob = lifecycleScope.launch {
            if (EngineHolder.active() == null) return@launch
            val status = runEngineIo { it.statusSnapshot() }?.getOrNull() ?: return@launch
            NetRustState.applyEngineStatus(status)
            val logs = runEngineIo { it.recentLogs(100u) }?.getOrNull() ?: return@launch
            NetRustState.replaceLogs(logs)
        }
    }

    private fun toggleVpn(snapshot: VpnSnapshot) {
        // Stop whenever the tunnel may be up or still being built. This is a
        // pure state check, so the tap reacts immediately.
        if (snapshot.active || NetRustVpnService.isRunning) {
            // A late Rust callback or a stale snapshot can leave the UI on
            // "Connected" after the service already stopped. Reset locally when
            // no service is running; the live path publishes Disconnecting,
            // arms the repository watchdog, and sends ACTION_STOP.
            if (!NetRustVpnService.isRunning) {
                NetRustState.reset()
                stopTunnel()
                return
            }
            NetRustState.stats(0uL, 0uL, "disconnecting")
            NetRustState.armDisconnectWatchdog(applicationContext)
            stopTunnel()
            return
        }
        // Choosing between "start" and "import a profile" needs the persisted
        // selection; read it off the main thread and apply the result there.
        // A second tap while the first request (or the consent dialog) is still
        // open is ignored, so a consent return can never launch ACTION_START
        // twice.
        if (!consentInFlight.compareAndSet(false, true)) return
        lifecycleScope.launch {
            val hasProfile = withContext(Dispatchers.IO) {
                ProfileStore.selected(applicationContext) != null
            }
            if (!hasProfile) {
                consentInFlight.set(false)
                toast(getString(R.string.no_profile_selected))
            } else {
                requestVpnConsent()
            }
        }
    }

    /** Start the profile the Free Nodes tab just saved and selected. */
    private fun connectSelectedProfile() {
        if (!consentInFlight.compareAndSet(false, true)) return
        lifecycleScope.launch {
            val hasProfile = withContext(Dispatchers.IO) {
                ProfileStore.selected(applicationContext) != null
            }
            if (!hasProfile) {
                consentInFlight.set(false)
                toast(getString(R.string.no_profile_selected))
            } else {
                requestVpnConsent()
            }
        }
    }

    private fun requestVpnConsent() {
        val approval = runCatching { VpnService.prepare(this) }.getOrElse { error ->
            consentInFlight.set(false)
            toast(error.message ?: getString(R.string.vpn_start_failed))
            return
        }
        if (approval != null) {
            runCatching { vpnPermissionLauncher.launch(approval) }.onFailure { error ->
                consentInFlight.set(false)
                toast(error.message ?: getString(R.string.vpn_start_failed))
            }
        } else {
            consentInFlight.set(false)
            startTunnel()
        }
    }

    private fun startTunnel() {
        // Debounce duplicate dispatches from consent-result delivery and rapid
        // taps. The service is single-flight as well, but never sending the
        // second ACTION_START avoids a second builder.establish().
        if (!startDispatchInFlight.compareAndSet(false, true)) return
        mainHandler.postDelayed(
            { startDispatchInFlight.set(false) },
            START_DISPATCH_WINDOW_MS,
        )
        lifecycleScope.launch {
            // Building the intent reads profile/routing/settings JSON. Keep that
            // disk work off the UI thread and do not let it outlive 500 ms.
            val intent = withTimeoutOrNull(UI_JNI_TIMEOUT_MS) {
                withContext(Dispatchers.IO) {
                    runCatching { NetRustVpnService.startIntent(applicationContext) }.getOrNull()
                }
            }
            if (intent == null) {
                startDispatchInFlight.set(false)
                toast(getString(R.string.vpn_start_failed))
                return@launch
            }
            runCatching {
                ContextCompat.startForegroundService(this@MainActivity, intent)
            }.onFailure {
                startDispatchInFlight.set(false)
                toast(getString(R.string.vpn_start_failed))
            }
        }
    }

    private fun stopTunnel() {
        // The service is already running, so a plain start is allowed from the
        // foreground and delivers the ACTION_STOP command.
        runCatching { startService(NetRustVpnService.stopIntent(this)) }
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    override fun onDestroy() {
        NetRustState.setUiForeground(false)
        refreshJob?.cancel()
        refreshJob = null
        // Drop a pending debounce reset so the activity is not retained.
        mainHandler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    private companion object {
        /** Window in which a second ACTION_START dispatch is treated as a duplicate. */
        const val START_DISPATCH_WINDOW_MS = 2_000L
    }
}
