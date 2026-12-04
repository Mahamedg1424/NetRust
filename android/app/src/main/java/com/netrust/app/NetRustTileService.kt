package com.netrust.app

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.netrust.app.ui.NetRustState
import com.netrust.app.ui.ProfileStore
import com.netrust.app.ui.VpnSnapshot

/**
 * Quick Settings tile: one tap starts or stops the same foreground service the
 * activity uses. If Android still needs VPN consent, the prepared intent is
 * surfaced as an activity so the user can approve it from the shade.
 */
class NetRustTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        updateTile()
    }

    override fun onClick() {
        super.onClick()
        val snapshot = NetRustState.snapshot.value
        if (snapshot.connected || snapshot.busy) {
            startService(NetRustVpnService.stopIntent(this))
            scheduleTileRefresh()
            return
        }
        if (ProfileStore.selected(this) == null) {
            updateTile()
            return
        }

        val approval = VpnService.prepare(this)
        if (approval != null) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startActivityAndCollapse(
                    PendingIntent.getActivity(
                        this,
                        0,
                        approval,
                        PendingIntent.FLAG_IMMUTABLE,
                    ),
                )
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(approval)
            }
            return
        }

        ContextCompat.startForegroundService(this, NetRustVpnService.startIntent(this))
        scheduleTileRefresh()
    }

    /** The engine reports state asynchronously; refresh once it has settled. */
    private fun scheduleTileRefresh() {
        Handler(Looper.getMainLooper()).postDelayed({ updateTile() }, 1200)
    }

    private fun updateTile() {
        val tile = qsTile ?: return
        val snapshot: VpnSnapshot = NetRustState.snapshot.value
        tile.state = if (snapshot.connected) {
            Tile.STATE_ACTIVE
        } else {
            Tile.STATE_INACTIVE
        }
        tile.label = getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                snapshot.connected -> "VPN on"
                snapshot.busy -> "Connecting…"
                snapshot.failed -> "VPN error"
                else -> "VPN off"
            }
        }
        tile.updateTile()
    }

    override fun onStopListening() {
        super.onStopListening()
    }
}
