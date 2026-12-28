package com.netrust.app

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Quick Settings tile: one tap starts or stops the same foreground service the
 * activity uses. If Android still needs VPN consent, the prepared intent is
 * surfaced as an activity so the user can approve it from the shade.
 */
class NetRustTileService : TileService() {
    /** Tile interactions are rare; keep one scope so no work outlives the tile. */
    private val tileScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val refreshHandler = Handler(Looper.getMainLooper())

    /** A second tap inside this window must not dispatch a second ACTION_START. */
    private val startDispatchInFlight = AtomicBoolean(false)

    override fun onStartListening() {
        super.onStartListening()
        updateTile()
    }

    override fun onClick() {
        super.onClick()
        val snapshot = NetRustState.snapshot.value
        // Stop whenever the tunnel may be up or still being built, including a
        // repeated tap while Disconnecting; the service's duplicate-stop path
        // force-finishes the state reset.
        if (snapshot.active || NetRustVpnService.isRunning) {
            NetRustState.stats(0uL, 0uL, "disconnecting")
            NetRustState.armDisconnectWatchdog(this)
            startService(NetRustVpnService.stopIntent(this))
            scheduleTileRefresh()
            return
        }
        // The persisted selection lives on disk: resolve it off the main thread.
        tileScope.launch {
            val hasProfile = ProfileStore.selected(applicationContext) != null
            withContext(Dispatchers.Main) {
                if (!hasProfile) {
                    updateTile()
                    return@withContext
                }
                requestStart()
            }
        }
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun requestStart() {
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
        // A duplicate tap (or a queued tile click after consent) must not open
        // a second TUN interface; the service is single-flight too, but avoid
        // sending the duplicate at all.
        if (!startDispatchInFlight.compareAndSet(false, true)) return
        refreshHandler.postDelayed(
            { startDispatchInFlight.set(false) },
            START_DISPATCH_WINDOW_MS,
        )
        // startIntent() parses persisted profile/routing JSON; keep it off the
        // main thread so the Quick Settings panel never freezes on a slow disk.
        tileScope.launch {
            val intent = runCatching {
                withContext(Dispatchers.IO) {
                    NetRustVpnService.startIntent(applicationContext)
                }
            }.getOrNull()
            withContext(Dispatchers.Main) {
                if (intent == null) {
                    startDispatchInFlight.set(false)
                    return@withContext
                }
                runCatching {
                    ContextCompat.startForegroundService(this@NetRustTileService, intent)
                }.onFailure {
                    startDispatchInFlight.set(false)
                }
                scheduleTileRefresh()
            }
        }
    }

    companion object {
        /** Window in which a second ACTION_START dispatch is treated as a duplicate. */
        private const val START_DISPATCH_WINDOW_MS = 2_000L

        /**
         * Ask the system to re-deliver [onStartListening] after the service
         * changes state. Without this a stop in the shade or a revoke can leave
         * the Quick Settings tile showing "VPN on" until the panel is reopened.
         */
        fun requestTileRefresh(context: Context) {
            runCatching {
                TileService.requestListeningState(
                    context,
                    ComponentName(context, NetRustTileService::class.java),
                )
            }
        }
    }

    /** The engine reports state asynchronously; refresh once it has settled. */
    private fun scheduleTileRefresh() {
        refreshHandler.postDelayed({ updateTile() }, 1200)
    }

    private fun updateTile() {
        val tile = qsTile ?: return
        val snapshot: VpnSnapshot = NetRustState.snapshot.value
        tile.state = if (snapshot.active || NetRustVpnService.isRunning) {
            Tile.STATE_ACTIVE
        } else {
            Tile.STATE_INACTIVE
        }
        tile.label = getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                snapshot.active || NetRustVpnService.isRunning -> "VPN on"
                snapshot.failed -> "VPN error"
                else -> "VPN off"
            }
        }
        tile.updateTile()
    }

    override fun onStopListening() {
        super.onStopListening()
    }

    override fun onDestroy() {
        refreshHandler.removeCallbacksAndMessages(null)
        tileScope.cancel()
        super.onDestroy()
    }
}
