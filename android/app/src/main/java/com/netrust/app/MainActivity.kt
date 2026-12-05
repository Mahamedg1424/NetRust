package com.netrust.app

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import com.netrust.app.ui.NetRustApp
import com.netrust.app.ui.NetRustState
import com.netrust.app.ui.NetRustTheme
import com.netrust.app.ui.ProfileStore
import com.netrust.app.ui.SettingsStore
import com.netrust.app.ui.VpnSnapshot

/**
 * Single-activity host. It owns VPN consent, notification permission, and the
 * start/stop intents; all connection state flows back from the service.
 */
class MainActivity : ComponentActivity() {
    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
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
        SettingsStore.load(this)
        enableEdgeToEdge()
        requestNotificationPermission()
        setContent {
            NetRustTheme {
                val snapshot by NetRustState.snapshot.collectAsState()
                NetRustApp(
                    snapshot = snapshot,
                    onToggle = { toggleVpn(snapshot) },
                )
            }
        }
    }

    private fun toggleVpn(snapshot: VpnSnapshot) {
        when {
            // Stop whenever the tunnel may be up or still being built.
            // "reconnecting" and "error" can still own a running engine, so
            // sending a start there would strand the tunnel instead of ending
            // it. `isRunning` covers the gap while the service is winding down.
            snapshot.active || NetRustVpnService.isRunning -> stopTunnel()
            ProfileStore.selected(this) == null -> toast(getString(R.string.no_profile_selected))
            else -> requestVpnConsent()
        }
    }

    private fun requestVpnConsent() {
        val approval = VpnService.prepare(this)
        if (approval != null) {
            vpnPermissionLauncher.launch(approval)
        } else {
            startTunnel()
        }
    }

    private fun startTunnel() {
        runCatching {
            ContextCompat.startForegroundService(this, NetRustVpnService.startIntent(this))
        }.onFailure {
            toast(getString(R.string.vpn_start_failed))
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
}
