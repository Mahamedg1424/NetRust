package com.netrust.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.TrafficStats
import android.net.VpnService
import android.net.wifi.WifiManager
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.netrust.app.ui.EngineHolder
import com.netrust.app.ui.HotspotStore
import com.netrust.app.ui.NetRustState
import com.netrust.app.ui.PROFILE_SWITCH_FAILURE_MESSAGE
import com.netrust.app.ui.ProfileStore
import com.netrust.app.ui.RoutingStore
import com.netrust.app.ui.SettingsStore
import com.netrust.app.ui.describeThrowable
import com.netrust.app.ui.formatSessionDuration
import com.netrust.app.ui.humanRate
import com.netrust.app.ui.runEngineIo
import com.netrust.app.ui.runFfiIo
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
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
import uniffi.netrust_ffi.NetRustEngine
import uniffi.netrust_ffi.TunnelConfigHashes
import uniffi.netrust_ffi.tunnelConfigHashes
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong
import org.json.JSONArray
import org.json.JSONObject

/**
 * Wi-Fi lock mode for the connected tunnel. API 29+ uses the low-latency lock
 * so Wi-Fi power-save does not add game/UDP jitter; older releases keep the
 * legacy high-performance mode.
 */
@SuppressLint("InlinedApi")
@Suppress("DEPRECATION")
internal fun wifiLockModeForSdk(sdkInt: Int): Int =
    if (sdkInt >= Build.VERSION_CODES.Q) {
        WifiManager.WIFI_MODE_FULL_LOW_LATENCY
    } else {
        WifiManager.WIFI_MODE_FULL_HIGH_PERF
    }

/**
 * Foreground VPN service and the Android side of the engine bridge.
 *
 * The service owns the `VpnService.Builder` lifecycle, passes the detached TUN
 * descriptor to [uniffi.netrust_ffi.NetRustEngine.startVpnWithLifecycle], and exposes
 * `VpnService.protect` through [protectFd] so the engine's outbound sockets
 * bypass the tunnel.
 */
class NetRustVpnService : VpnService(), AndroidVpnHost {
    companion object {
        const val ACTION_START = "com.netrust.app.action.START"
        const val ACTION_STOP = "com.netrust.app.action.STOP"
        const val ACTION_SYNC_HOTSPOT = "com.netrust.app.action.SYNC_HOTSPOT"
        const val ACTION_SYNC_LAN = "com.netrust.app.action.SYNC_LAN"

        private const val EXTRA_PROFILE_JSON = "profile_json"
        private const val EXTRA_PROFILE_ID = "profile_id"
        private const val EXTRA_ROUTING_JSON = "routing_json"
        private const val EXTRA_IPV6_BLOCK = "ipv6_block"
        private const val EXTRA_BLOCK_QUIC = "block_quic"
        private const val EXTRA_START_REASON = "start_reason"
        private const val EXTRA_CONNECTION_MODE = "connection_mode"

        private const val CHANNEL_ID = "netrust-vpn"
        private const val NOTIFICATION_ID = 27
        private const val NOTIFICATION_STOP_REQUEST = 1001
        private const val NOTIFICATION_OPEN_REQUEST = 1002

        private const val MAX_RECONNECT_ATTEMPTS = 5
        private const val MAX_RECONNECT_DELAY_MS = 30_000L
        /** Cadence for compact non-secret stability counters in lifecycle_diag.log. */
        private const val STABILITY_LOG_INTERVAL_MS = 30_000L
        /** Let a physical handoff settle before rebuilding its upstream sockets. */
        private const val NETWORK_SETTLE_MS = 800L
        /** Do not treat one transient network loss as a dead route. */
        private const val NETWORK_LOST_CONFIRM_MS = 1_500L

        /**
         * Upper bound for the engine teardown during a user-visible disconnect.
         * Safely longer than the Rust side's <1 s TUN teardown, so `stopSelf()`
         * can never cancel the service scope before the kernel descriptor (and
         * therefore the system VPN key) is released.
         */
        private const val STOP_TIMEOUT_MS = 3_000L
        private const val NATIVE_STOP_TIMEOUT_MS = 1_500L

        /** Hard bound for one engine/TUN startup before reporting a clean failure. */
        private const val START_TIMEOUT_MS = 15_000L

        /** Let the old listener/TUN sockets leave TIME_WAIT before rebinding. */
        private const val SOCKET_SETTLE_MS = 250L
        /** Bounded wait for a validated, DNS-configured network on boot/cold-start. */
        private const val NETWORK_READY_WAIT_MS = 4_000L
        private const val NETWORK_READY_POLL_MS = 200L

        /**
         * IPv4 route complement used on Android 12 and older while LAN
         * sharing is on. Those releases cannot exclude a route from `0.0.0.0/0`,
         * so the VPN advertises every public block except `10/8`, `172.16/12`,
         * and `192.168/16`; private LAN and hotspot destinations stay on the
         * physical interface. Android 13+ uses `excludeRoute` instead.
         */
        private val PUBLIC_IPV4_ROUTES = arrayOf(
            "0.0.0.0" to 5,
            "8.0.0.0" to 7,
            "11.0.0.0" to 8,
            "12.0.0.0" to 6,
            "16.0.0.0" to 4,
            "32.0.0.0" to 3,
            "64.0.0.0" to 2,
            "128.0.0.0" to 3,
            "160.0.0.0" to 5,
            "168.0.0.0" to 6,
            "172.0.0.0" to 12,
            "172.32.0.0" to 11,
            "172.64.0.0" to 10,
            "172.128.0.0" to 9,
            "173.0.0.0" to 8,
            "174.0.0.0" to 7,
            "176.0.0.0" to 4,
            "192.0.0.0" to 9,
            "192.128.0.0" to 11,
            "192.160.0.0" to 13,
            "192.169.0.0" to 16,
            "192.170.0.0" to 15,
            "192.172.0.0" to 14,
            "192.176.0.0" to 12,
            "192.192.0.0" to 10,
            "193.0.0.0" to 8,
            "194.0.0.0" to 7,
            "196.0.0.0" to 6,
            "200.0.0.0" to 5,
            "208.0.0.0" to 4,
            "224.0.0.0" to 3,
        )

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
        fun startIntent(
            context: Context,
            reason: String = "UserStart",
            mode: BootMode = BootPreferences.lastMode(context),
        ): Intent {
            val routing = RoutingStore.load(context)
            val selected = ProfileStore.selected(context)
            return Intent(context, NetRustVpnService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_PROFILE_JSON, selected?.json.orEmpty())
                .putExtra(EXTRA_PROFILE_ID, selected?.id ?: -1L)
                .putExtra(EXTRA_ROUTING_JSON, routing.policy.toJson())
                .putExtra(EXTRA_IPV6_BLOCK, routing.blockIpv6)
                .putExtra(EXTRA_BLOCK_QUIC, routing.blockQuic)
                .putExtra(EXTRA_START_REASON, reason)
                .putExtra(EXTRA_CONNECTION_MODE, mode.name)
        }

        /**
         * Minimal receiver-to-service handoff. No SharedPreferences, profile,
         * routing, or consent work happens on the broadcast main thread: the
         * service gates and loads everything on its IO scope.
         */
        fun autoConnectIntent(context: Context, reason: String): Intent =
            Intent(context, NetRustVpnService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_START_REASON, reason)

        fun stopIntent(context: Context): Intent =
            Intent(context, NetRustVpnService::class.java).setAction(ACTION_STOP)

        /**
         * Ask a live service to start or stop the hotspot bridge after the
         * Shizuku toggle changed. Never starts the VPN by itself.
         */
        fun hotspotSyncIntent(context: Context): Intent =
            Intent(context, NetRustVpnService::class.java).setAction(ACTION_SYNC_HOTSPOT)

        /**
         * Ask a live service to rebind the mixed listener after the persisted
         * LAN settings changed. Never starts or stops the VPN by itself.
         */
        fun lanSyncIntent(context: Context): Intent =
            Intent(context, NetRustVpnService::class.java).setAction(ACTION_SYNC_LAN)

        /** Remove the foreground notification from outside the service. */
        fun cancelNotification(context: Context) {
            runCatching {
                NotificationManagerCompat.from(context.applicationContext).cancel(NOTIFICATION_ID)
            }
        }

        /**
         * Repository watchdog fallback: the service may already be killed or
         * deadlocked, so clear the process-visible running flag and shade entry
         * without waiting for another start command.
         */
        fun forceStopped(context: Context) {
            isRunning = false
            cancelNotification(context)
            // If the service instance is still alive but wedged, this asks
            // Android to run onDestroy; if it is already gone, it is a no-op.
            runCatching {
                context.applicationContext.stopService(
                    Intent(context.applicationContext, NetRustVpnService::class.java),
                )
            }
        }
    }

    private val coroutineExceptionHandler = CoroutineExceptionHandler { _, error ->
        runCatching {
            NetRustState.log(
                "error",
                "VPN",
                "Background task failed: ${describeThrowable(error)}",
            )
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + coroutineExceptionHandler)

    /** Serializes engine start/stop calls so a stop cannot race a fresh start. */
    private val engineMutex = Mutex()

    /**
     * Serializes whole VPN transitions. A restart queues behind the previous
     * stop, closes the old TUN, settles the sockets for 250 ms, and only then
     * establishes the replacement interface and starts the engine.
     */
    private val vpnMutex = Mutex()

    /** Serializes onStartCommand handlers now that disk-backed work is async. */
    private val commandMutex = Mutex()

    /**
     * Serializes every start/stop state transition. The lock orders the
     * generation bump, `stopping`, `isRunning`, and TUN publication so a start,
     * stop, revoke, or callback can never observe a half-applied transition.
     */
    private val lifecycleLock = Any()

    @Volatile
    private var connectJob: Job? = null
    @Volatile
    private var commandJob: Job? = null
    @Volatile
    private var reconnectJob: Job? = null
    @Volatile
    private var hotspotJob: Job? = null

    /**
     * Monotonic connection generation. Bumped at the start of every accepted
     * start and every stop/revoke, so a stale establish, engine dial, or Rust
     * callback can prove it no longer owns the service.
     */
    private val generation = AtomicLong(0L)

    /** Bumped by every start/stop and by destroy so a queued start cannot revive. */
    private val commandEpoch = AtomicLong(0L)

    @Volatile
    private var stopping = true
    @Volatile
    private var stopInProgress = false
    @Volatile
    private var autoReconnect = true
    @Volatile
    private var fatalError = false
    @Volatile
    private var reconnectAttempts = 0

    /** True between a successful engine start and the next cleanup. */
    @Volatile
    private var engineStarted = false

    /**
     * The `VpnService.Builder.establish()` descriptor of the current session.
     *
     * It is detached into Rust on start, but keeping the ParcelFileDescriptor
     * and closing it on every teardown guarantees Android drops the kernel
     * `tun` interface (and the status-bar VPN key) on the very first stop.
     */
    private var tunInterface: ParcelFileDescriptor? = null

    /** Generation that published [tunInterface]; -1 when no descriptor is owned. */
    private var tunGeneration = -1L

    private var lastProfileJson = ""
    private var lastProfileId = -1L
    private var lastProfileName = ""
    private var lastRoutingJson = ""
    private var lastIpv6Block = true
    private var lastBlockQuic = false
    private var lastAllowLan = false
    private var lastLanPort = SettingsStore.DEFAULT_LAN_PORT
    private var lastLanUsername = ""
    private var lastLanPassword = ""
    private var lastBypassPackages: Set<String> = emptySet()

    /** Canonical tunnel hashes for the currently accepted start request. */
    private var lastConfigHash = ""
    private var lastProfileHash = ""
    private var lastRoutingHash = ""
    private var lastSettingsHash = ""

    /** Monotonic id allocated by the service for each real TUN start. */
    @Volatile
    private var currentSessionId = 0L

    /** Physical handle passed to the native engine for the current route. */
    @Volatile
    private var activeNetworkHandle = 0L

    /** Live physical Network object used for best-effort bindSocket(fd). */
    @Volatile
    private var activePhysicalNetwork: Network? = null

    /** DNS servers last observed on the active physical network. */
    @Volatile
    private var activeDnsServers: List<String> = emptyList()

    private val networkTracker = NetworkChangeTracker(
        settleDelayMs = NETWORK_SETTLE_MS,
        lostConfirmMs = NETWORK_LOST_CONFIRM_MS,
    )
    @Volatile
    private var networkJob: Job? = null
    @Volatile
    private var lastIgnoredNetworkLogAt = 0L

    /** Reason of an automatic boot/Always-on start parked until a network exists. */
    @Volatile
    private var waitingForNetworkReason: String? = null

    /** Safety re-check loop that guards parked automatic starts from missed callbacks. */
    @Volatile
    private var networkWaitJob: Job? = null

    /** Dedicated non-VPN INTERNET request callback that wakes parked boot starts. */
    @Volatile
    private var bootPhysicalNetworkCallback: ConnectivityManager.NetworkCallback? = null

    /** First automatic boot attempt timestamp for bounding startup retries. */
    @Volatile
    private var firstBootAttemptAtMs = 0L
    @Volatile
    private var bootStartReasonLabel = VpnStartIntentPolicy.AUTO_CONNECT_ON_BOOT

    /** Selects the short boot backoff ramp and boot timing diagnostics. */
    @Volatile
    private var bootInitiatedStart = false

    /** One-second meter that publishes live rates and cumulative totals. */
    private var meterJob: Job? = null
    private var meterPrevTx = 0L
    private var meterPrevRx = 0L
    private var meterPrevAt = 0L
    private var meterUploadBps = 0L
    private var meterDownloadBps = 0L
    private var lastStabilityLogAt = 0L
    private var lastNotificationAt = 0L

    /**
     * Wake locks are held only while the tunnel is connected. The counter
     * makes acquisition idempotent when a callback and the connect coroutine
     * both observe the same session; release happens exactly once at zero.
     */
    private val wakeLockRefs = java.util.concurrent.atomic.AtomicInteger(0)
    private val wakeLockGuard = Any()
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    /**
     * Android can move the process between Wi-Fi and cellular while the VPN is
     * live. Only a different physical network handle, or a handle that stayed
     * lost past the confirmation window, reaches the tracker's rebuild path.
     * Capability churn (RSSI, VALIDATED, captive-portal) is recorded as ignored.
     */
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val manager = getSystemService(ConnectivityManager::class.java) ?: return
            val capabilities = manager.getNetworkCapabilities(network)
            val identity = physicalIdentity(network, capabilities) ?: return
            updatePhysicalIpv6Hint(identity)
            val usable = isUsablePhysicalNetwork(capabilities)
            if (usable) {
                activePhysicalNetwork = network
                activeDnsServers = identity.dnsServers
            } else if (activePhysicalNetwork?.networkHandle == network.networkHandle) {
                activePhysicalNetwork = null
            }
            val now = SystemClock.elapsedRealtime()
            recordFirstNetworkIfNeeded(now)
            reconnectAttempts = 0
            if (usable) resumeWaitingAutomaticStart()
            dispatchNetworkDecision(
                networkTracker.onAvailable(identity, now),
            )
        }

        override fun onCapabilitiesChanged(
            network: Network,
            capabilities: NetworkCapabilities,
        ) {
            val identity = physicalIdentity(network, capabilities) ?: return
            updatePhysicalIpv6Hint(identity)
            if (isUsablePhysicalNetwork(capabilities)) {
                activePhysicalNetwork = network
                activeDnsServers = identity.dnsServers
                resumeWaitingAutomaticStart()
            } else if (activePhysicalNetwork?.networkHandle == network.networkHandle) {
                activePhysicalNetwork = null
            }
            dispatchNetworkDecision(
                networkTracker.onCapabilitiesChanged(
                    identity,
                    SystemClock.elapsedRealtime(),
                ),
            )
        }

        override fun onLinkPropertiesChanged(
            network: Network,
            linkProperties: LinkProperties,
        ) {
            val capabilities = getSystemService(ConnectivityManager::class.java)
                ?.getNetworkCapabilities(network)
            val identity = physicalIdentity(network, capabilities, linkProperties) ?: return
            val usable = isUsablePhysicalNetwork(capabilities)
            if (usable) {
                activePhysicalNetwork = network
            } else if (activePhysicalNetwork?.networkHandle == network.networkHandle) {
                activePhysicalNetwork = null
            }
            updatePhysicalIpv6Hint(identity)
            val previousDns = activeDnsServers
            if (usable) activeDnsServers = identity.dnsServers
            val dnsChanged = previousDns.isNotEmpty() && previousDns != identity.dnsServers
            if (dnsChanged && identity.handle == activeNetworkHandle && isRunning &&
                !stopping && connectJob?.isActive != true && reconnectJob?.isActive != true
            ) {
                // The active network's DNS servers changed without a handle
                // change. Force the engine to drop its cached server pin and
                // resolve the tunnel server through the new DNS configuration.
                runCatching {
                    EngineHolder.active()?.notifyNetworkChangedWithHandle(0UL)
                }
                LifecycleDiag.record(
                    this@NetRustVpnService,
                    "network",
                    "NetworkDnsChanged",
                    "handle=${identity.handle} dns_servers=${identity.dnsServers.size}",
                    currentSessionId,
                )
            }
            dispatchNetworkDecision(
                networkTracker.onLinkPropertiesChanged(
                    identity,
                    SystemClock.elapsedRealtime(),
                ),
            )
        }

        override fun onLost(network: Network) {
            if (activePhysicalNetwork?.networkHandle == network.networkHandle) {
                activePhysicalNetwork = null
            }
            dispatchNetworkDecision(
                networkTracker.onLost(network.networkHandle, SystemClock.elapsedRealtime()),
            )
        }
    }

    override fun onCreate() {
        super.onCreate()
        // `TestNetworkManager`, `ITestNetworkManager`, and LinkAddress's
        // package-private constructor are hidden framework APIs. The Shizuku
        // wrapper provides the privilege; HiddenApiBypass only lifts the
        // reflection blocklist for the `android.net` namespace.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching {
                org.lsposed.hiddenapibypass.HiddenApiBypass.addHiddenApiExemptions(
                    "Landroid/net/",
                )
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            createNotificationChannel()
        }
        // Android 8+ requires a foreground service to post within five
        // seconds. Claim the slot before reading profile JSON or establishing
        // the TUN, so a slow disk or a sticky restart cannot ANR the service.
        runCatching {
            startForeground(
                NOTIFICATION_ID,
                buildNotification("NetRust", "Preparing the tunnel"),
            )
        }
        LifecycleDiag.record(this, "service", "ServiceCreate", "service created", currentSessionId)
        captureInitialPhysicalNetwork()
        registerNetworkCallback()
        registerBootPhysicalNetworkCallback()
        EngineHolder.attach(this)
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        // Drop non-essential UI log history and caches under OS pressure. The
        // active tunnel, wake locks, meter job, and native session are untouched.
        NetRustState.trimMemory(level)
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        LifecycleDiag.record(
            this,
            "service",
            "TaskRemoved",
            "task removed; active tunnel and foreground service remain owned by Android",
            currentSessionId,
        )
        super.onTaskRemoved(rootIntent)
    }

    private fun registerNetworkCallback() {
        runCatching {
            val manager = getSystemService(ConnectivityManager::class.java) ?: return
            manager.registerDefaultNetworkCallback(networkCallback)
        }.onFailure { error ->
            NetRustState.log(
                "warn",
                "VPN",
                "Network change monitoring is unavailable: ${describeThrowable(error)}",
            )
        }
    }

    private fun unregisterNetworkCallback() {
        val manager = getSystemService(ConnectivityManager::class.java)
        runCatching { manager?.unregisterNetworkCallback(networkCallback) }
        bootPhysicalNetworkCallback?.let { callback ->
            runCatching { manager?.unregisterNetworkCallback(callback) }
        }
        bootPhysicalNetworkCallback = null
    }

    /**
     * Watches every non-VPN INTERNET-capable network, not just the system
     * default, and never gates on NET_CAPABILITY_VALIDATED. Used only to wake a
     * parked automatic start immediately on the first usable physical network.
     */
    private fun registerBootPhysicalNetworkCallback() {
        if (bootPhysicalNetworkCallback != null) return
        val manager = getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val capabilities = runCatching { manager.getNetworkCapabilities(network) }.getOrNull()
                if (isUsablePhysicalNetwork(capabilities)) onBootPhysicalNetworkUsable(network)
            }

            override fun onCapabilitiesChanged(
                network: Network,
                capabilities: NetworkCapabilities,
            ) {
                if (isUsablePhysicalNetwork(capabilities)) onBootPhysicalNetworkUsable(network)
            }

            override fun onLost(network: Network) {
                if (activePhysicalNetwork?.networkHandle == network.networkHandle) {
                    activePhysicalNetwork = null
                }
            }
        }
        try {
            // `requestNetwork` requires CHANGE_NETWORK_STATE, which the app
            // intentionally does not hold. A regular network callback only
            // needs ACCESS_NETWORK_STATE and still delivers every matching
            // physical network for the boot auto-connect wake-up.
            manager.registerNetworkCallback(request, callback)
            bootPhysicalNetworkCallback = callback
        } catch (error: RuntimeException) {
            LifecycleDiag.record(
                this,
                "boot",
                "BootNetworkCallbackUnavailable",
                describeThrowable(error),
                currentSessionId,
            )
        }
    }

    private fun onBootPhysicalNetworkUsable(network: Network) {
        activePhysicalNetwork = network
        val now = SystemClock.elapsedRealtime()
        recordFirstNetworkIfNeeded(now)
        if (waitingForNetworkReason != null) resumeWaitingAutomaticStart()
    }

    private fun physicalIdentity(
        network: Network,
        capabilities: NetworkCapabilities?,
        linkProperties: LinkProperties? = null,
    ): PhysicalNetworkIdentity? {
        if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) return null
        val manager = getSystemService(ConnectivityManager::class.java)
        val links = linkProperties ?: manager?.getLinkProperties(network) ?: return null
        var transports = 0
        if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) transports = transports or 1
        if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true) transports = transports or 2
        if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true) transports = transports or 4
        if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) == true) transports = transports or 8
        return PhysicalNetworkIdentity(
            handle = network.networkHandle,
            transports = transports,
            interfaceName = links.interfaceName.orEmpty(),
            linkAddresses = links.linkAddresses
                .map { "${it.address.hostAddress}/${it.prefixLength}" }
                .sorted(),
            dnsServers = links.dnsServers.mapNotNull { it.hostAddress }.sorted(),
            hasIpv6 = Ipv6ReachabilityPolicy.hasGlobalIpv6(
                addresses = links.linkAddresses.map { it.address },
                routes = ipv6RoutesFor(links),
            ),
        )
    }

    /**
     * IPv6 route prefixes when `LinkProperties` exposes a non-empty route
     * table, otherwise `null` so reachability falls back to addresses alone.
     * A non-empty route table with only IPv4 routes yields an empty list,
     * which deliberately fails route verification for IPv6 candidates.
     */
    private fun ipv6RoutesFor(links: LinkProperties): List<Ipv6RoutePrefix>? {
        val routes = links.routes
        if (routes.isNullOrEmpty()) return null
        return routes.mapNotNull { route ->
            runCatching {
                val destination = route.destination
                val address = destination.address as? Inet6Address
                val host = address?.hostAddress
                if (host == null) {
                    null
                } else {
                    Ipv6RoutePrefix(host, destination.prefixLength)
                }
            }.getOrNull()
        }
    }

    private fun updatePhysicalIpv6Hint(identity: PhysicalNetworkIdentity) {
        if (identity.handle == activeNetworkHandle) {
            runCatching { EngineHolder.active()?.setPhysicalIpv6Available(identity.hasIpv6) }
        }
    }

    /** Seed the tracker from the pre-VPN physical default network, if any. */
    private fun captureInitialPhysicalNetwork(): Long {
        networkTracker.currentHandle()?.let { return it }
        val manager = getSystemService(ConnectivityManager::class.java) ?: return 0L
        val network = manager.activeNetwork ?: return 0L
        val capabilities = manager.getNetworkCapabilities(network)
        val identity = physicalIdentity(network, capabilities) ?: return 0L
        if (isUsablePhysicalNetwork(capabilities)) {
            activePhysicalNetwork = network
            activeDnsServers = identity.dnsServers
        } else if (activePhysicalNetwork?.networkHandle == network.networkHandle) {
            activePhysicalNetwork = null
        }
        networkTracker.observeInitial(identity)
        recordFirstNetworkIfNeeded(SystemClock.elapsedRealtime())
        return identity.handle
    }

    /**
     * A physical network with INTERNET capability; VALIDATED may arrive later.
     * Checks the default network first, then any usable non-VPN network so an
     * early-boot Ethernet/USB/secondary link is never missed.
     */
    private fun hasUsablePhysicalNetwork(): Boolean {
        val manager = getSystemService(ConnectivityManager::class.java) ?: return false
        val active = manager.activeNetwork
        if (active != null) {
            val capabilities = runCatching { manager.getNetworkCapabilities(active) }.getOrNull()
            if (isUsablePhysicalNetwork(capabilities)) {
                activePhysicalNetwork = active
                return true
            }
        }
        val fallback = runCatching { manager.allNetworks }.getOrNull()?.firstOrNull { candidate ->
            val capabilities = runCatching { manager.getNetworkCapabilities(candidate) }.getOrNull()
            isUsablePhysicalNetwork(capabilities)
        }
        if (fallback != null) {
            activePhysicalNetwork = fallback
            return true
        }
        return false
    }

    private fun isUsablePhysicalNetwork(capabilities: NetworkCapabilities?): Boolean {
        if (capabilities == null) return false
        val wifiAware = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI_AWARE)
        val supportedTransport =
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ||
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) ||
                wifiAware
        val notSuspended =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)
            } else {
                true
            }
        return supportedTransport && NetworkReadinessPolicy.isUsablePhysicalNetwork(
            hasInternet = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
            hasNotVpn = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN),
            hasNotSuspended = notSuspended,
            isVpnTransport = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
            isValidated = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
        )
    }

    private fun hasDialReadyPhysicalNetwork(): Boolean {
        val manager = getSystemService(ConnectivityManager::class.java) ?: return false
        fun ready(candidate: Network): Boolean {
            val capabilities = runCatching { manager.getNetworkCapabilities(candidate) }.getOrNull()
            val links = runCatching { manager.getLinkProperties(candidate) }.getOrNull()
            return isDialReadyPhysicalNetwork(capabilities, links)
        }
        val active = manager.activeNetwork
        if (active != null && ready(active)) {
            activePhysicalNetwork = active
            return true
        }
        val fallback = runCatching { manager.allNetworks }.getOrNull()?.firstOrNull(::ready)
        if (fallback != null) {
            activePhysicalNetwork = fallback
            return true
        }
        return false
    }

    private fun isDialReadyPhysicalNetwork(
        capabilities: NetworkCapabilities?,
        links: LinkProperties?,
    ): Boolean {
        if (capabilities == null || links == null) return false
        val wifiAware = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI_AWARE)
        val supportedTransport =
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ||
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) ||
                wifiAware
        val notSuspended =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)
            } else {
                true
            }
        return supportedTransport && NetworkReadinessPolicy.isReadyForDial(
            hasInternet = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
            hasNotVpn = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN),
            hasNotSuspended = notSuspended,
            isVpnTransport = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
            isValidated = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            hasDnsServers = links.dnsServers.isNotEmpty(),
        )
    }

    /**
     * Boot/cold-start networks can report INTERNET before validation or DNS
     * configuration completes. Wait briefly for a validated network with DNS
     * so the first dial does not burn its timeout on a doomed resolve.
     */
    private suspend fun awaitDialReadyNetwork(token: Long) {
        if (hasDialReadyPhysicalNetwork()) return
        val deadline = SystemClock.elapsedRealtime() + NETWORK_READY_WAIT_MS
        LifecycleDiag.record(
            this,
            "boot",
            "BootWaitingForValidatedNetwork",
            "bounded_wait_ms=$NETWORK_READY_WAIT_MS",
            currentSessionId,
        )
        while (SystemClock.elapsedRealtime() < deadline) {
            if (stopping || token != commandEpoch.get()) return
            delay(NETWORK_READY_POLL_MS)
            if (hasDialReadyPhysicalNetwork()) {
                LifecycleDiag.record(
                    this,
                    "boot",
                    "BootNetworkReady",
                    "validated physical network with DNS is ready",
                    currentSessionId,
                )
                return
            }
        }
        LifecycleDiag.record(
            this,
            "boot",
            "BootNetworkReadyTimeout",
            "proceeding after bounded_wait_ms=$NETWORK_READY_WAIT_MS without validated DNS",
            currentSessionId,
        )
    }

    private fun recordFirstNetworkIfNeeded(now: Long) {
        if (BootTiming.onFirstNetwork(now) &&
            (BootTiming.hasReceiver() || bootInitiatedStart)
        ) {
            LifecycleDiag.record(
                this,
                "boot",
                "FirstNetworkAvailable",
                BootTiming.detail(now),
                currentSessionId,
            )
        }
    }

    /**
     * A boot/Always-on start parked before Wi-Fi/cellular was available starts
     * immediately on the first physical onAvailable callback. No retry budget
     * was spent while waiting, and the backoff counter is reset here.
     */
    private fun resumeWaitingAutomaticStart() {
        val (reason, epoch) = synchronized(lifecycleLock) {
            val pending = waitingForNetworkReason ?: return
            waitingForNetworkReason = null
            reconnectAttempts = 0
            pending to commandEpoch.get()
        }
        val now = SystemClock.elapsedRealtime()
        LifecycleDiag.record(
            this,
            "boot",
            "NetworkAvailableResume",
            "reason=$reason waiting_for_network=cleared backoff_ms=0",
            currentSessionId,
        )
        LifecycleDiag.record(
            this,
            "boot",
            BootPhasePolicy.PHASE_SERVICE_START_REQUESTED,
            BootPhasePolicy.phaseDetail(
                BootPhasePolicy.PHASE_SERVICE_START_REQUESTED,
                now,
                BootTiming.receiverTimestampMs(),
            ) + " reason=$reason",
            currentSessionId,
        )
        launchStartCommand(autoConnectIntent(this, reason), epoch)
    }

    private fun dispatchNetworkDecision(decision: NetworkDecision) {
        when (decision) {
            is NetworkDecision.Pending -> scheduleNetworkPoll(decision.dueElapsedMs)
            is NetworkDecision.Rebind -> applyPhysicalNetworkHandle(decision.handle)
            is NetworkDecision.Lost -> {
                LifecycleDiag.record(
                    this,
                    "network",
                    "NetworkLost",
                    "physical handle=${decision.handle} stayed lost past confirmation",
                    currentSessionId,
                )
                applyPhysicalNetworkHandle(0L)
            }
            is NetworkDecision.Ignored -> {
                if (decision.detail == "same_handle" && shouldRetrySamePhysicalHandle()) {
                    val handle = networkTracker.currentHandle() ?: 0L
                    applyPhysicalNetworkHandle(handle, forceRetry = true)
                } else {
                    val now = SystemClock.elapsedRealtime()
                    if (now - lastIgnoredNetworkLogAt >= 60_000L) {
                        lastIgnoredNetworkLogAt = now
                        LifecycleDiag.record(
                            this,
                            "network",
                            "NetworkCallbackIgnored",
                            decision.detail,
                            currentSessionId,
                        )
                    }
                }
            }
            NetworkDecision.None -> {}
        }
    }

    private fun scheduleNetworkPoll(dueElapsedMs: Long) {
        val delayMs = (dueElapsedMs - SystemClock.elapsedRealtime()).coerceAtLeast(1L)
        networkJob?.cancel()
        networkJob = scope.launch {
            delay(delayMs)
            dispatchNetworkDecision(networkTracker.poll(SystemClock.elapsedRealtime()))
        }
    }

    private fun shouldRetrySamePhysicalHandle(): Boolean {
        val health = runCatching { EngineHolder.active()?.stabilitySnapshot() }.getOrNull()
            ?: return true
        return NetworkReadinessPolicy.shouldRetrySameHandle(
            hasPinnedServerAddress = health.serverPin,
            dialStage = health.dialStage,
            dnsErrors = health.dnsErr.toLong(),
        )
    }

    private fun applyPhysicalNetworkHandle(handle: Long, forceRetry: Boolean = false) {
        synchronized(lifecycleLock) {
            if (stopping || !isRunning || connectJob?.isActive == true ||
                reconnectJob?.isActive == true || lastProfileJson.isBlank()
            ) {
                LifecycleDiag.record(
                    this,
                    "network",
                    "NetworkCallbackIgnored",
                    "handle=$handle without a stable tunnel",
                    currentSessionId,
                )
                return
            }
            if (handle != 0L && handle == activeNetworkHandle) {
                if (!forceRetry && !shouldRetrySamePhysicalHandle()) {
                    LifecycleDiag.record(
                        this,
                        "network",
                        "NetworkCallbackIgnored",
                        "same_handle=$handle",
                        currentSessionId,
                    )
                    return
                }
            }
        }
        val accepted = runCatching {
            EngineHolder.active()?.notifyNetworkChangedWithHandle(handle.toULong()) == true
        }.getOrDefault(false)
        if (accepted) {
            activeNetworkHandle = handle
            networkTracker.currentIdentity()?.let { identity ->
                activeDnsServers = identity.dnsServers
                runCatching { EngineHolder.active()?.setPhysicalIpv6Available(identity.hasIpv6) }
            }
            reconnectAttempts = 0
            LifecycleDiag.record(
                this,
                "network",
                "NetworkHandleChanged",
                "handle=$handle accepted by the native supervisor",
                currentSessionId,
            )
            NetRustState.log(
                "info",
                "VPN",
                "Physical network changed; rebuilding only the upstream transport.",
            )
            updateNotification("Reconnecting…")
            return
        }
        // A lost network with no native route is not a reason to churn the TUN.
        if (handle == 0L) {
            LifecycleDiag.record(
                this,
                "network",
                "NetworkLost",
                "no native route accepted the loss notification",
                currentSessionId,
            )
            return
        }

        // A real handle changed and no committed native route exists (for
        // example the route was already between retries). Replacing the local
        // session is the only safe fallback; it is still a reasoned transition.
        val newSessionId = LifecycleDiag.nextSessionId(this)
        var rebuildToken = 0L
        synchronized(lifecycleLock) {
            if (stopping || !isRunning || connectJob?.isActive == true ||
                reconnectJob?.isActive == true || lastProfileJson.isBlank()
            ) {
                return
            }
            rebuildToken = generation.incrementAndGet()
            isRunning = false
            stopping = false
            reconnectAttempts = 0
            stopInProgress = false
            currentSessionId = newSessionId
            activeNetworkHandle = handle
            closeTunInterface()
            NetRustState.stats(0uL, 0uL, "connecting")
        }
        LifecycleDiag.record(
            this,
            "network",
            "NetworkHandleChanged",
            "handle=$handle native route unavailable; replacing the service session",
            newSessionId,
        )
        reconnectJob?.cancel()
        connectJob?.cancel()
        stopHotspotBridge()
        stopMeter()
        releaseSessionLocks()
        updateNotification("Reconnecting…")
        NetRustTileService.requestTileRefresh(this)
        reconnectJob = scope.launch {
            engineMutex.withLock {
                if (rebuildToken == generation.get()) stopEngine("NetworkHandleChanged")
            }
            delay(SOCKET_SETTLE_MS)
            if (!stopping && rebuildToken == generation.get()) {
                connect(
                    rebuildToken,
                    lastProfileJson,
                    lastRoutingJson,
                    lastIpv6Block,
                    lastBlockQuic,
                    SettingsStore.load(this@NetRustVpnService),
                    "NetworkHandleChanged",
                    newSessionId,
                    handle,
                )
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        val action = intent?.action
        val requestedReason = VpnStartIntentPolicy.startReasonFor(
            action,
            intent?.getStringExtra(EXTRA_START_REASON),
        )
        if (action != null && VpnStartIntentPolicy.isAutomaticStartReason(requestedReason)) {
            val now = SystemClock.elapsedRealtime()
            BootTiming.onServiceStart(now)
            LifecycleDiag.record(
                this,
                "boot",
                "ServiceOnStartCommand",
                "reason=$requestedReason ${BootTiming.detail(now)}",
                currentSessionId,
            )
        }
        if (VpnStartIntentPolicy.isAlwaysOnSystemIntent(action)) {
            // Android's built-in Always-on VPN launches with the framework
            // action and no NetRust extras. This is an explicit policy start,
            // not an unknown sticky intent; the IO command decides from the
            // remembered profile and user-stop suppression.
            launchStartCommand(intent!!)
            return Service.START_STICKY
        }
        if (action == null) {
            // A null intent is what Android redelivers for START_STICKY. It is
            // not a user start and must never rebuild a live tunnel.
            LifecycleDiag.record(
                this,
                "service",
                "IntentNullStickyRestart",
                "null start intent; existing session left untouched",
                currentSessionId,
            )
            val live = synchronized(lifecycleLock) {
                !stopping && (
                    isRunning || connectJob?.isActive == true ||
                        reconnectJob?.isActive == true
                    )
            }
            if (!live) {
                scope.launch {
                    hideForegroundNotification()
                    stopSelf()
                }
                return Service.START_NOT_STICKY
            }
            return Service.START_STICKY
        }
        when (action) {
            ACTION_STOP -> {
                // Notification, Quick Settings tile, and in-app Disconnect all
                // land here: run the one teardown path that always releases the
                // TUN descriptor, so Android removes the status-bar VPN key.
                BootPreferences.setAutoStartSuppressed(this, true)
                synchronized(lifecycleLock) {
                    waitingForNetworkReason = null
                    commandEpoch.incrementAndGet()
                }
                networkWaitJob?.cancel()
                networkWaitJob = null
                commandJob?.cancel()
                scope.launch { stopVpnAndService("UserStop", "ACTION_STOP") }
                return Service.START_NOT_STICKY
            }
            ACTION_SYNC_HOTSPOT -> {
                launchSyncCommand {
                    if (syncActionResult() == Service.START_NOT_STICKY) return@launchSyncCommand
                    // The Settings switch changed while the tunnel is up. Start
                    // or stop only the secondary bridge; the main VPN is untouched.
                    val token = generation.get()
                    if (!stopping && isRunning && token > 0L) {
                        if (HotspotStore.enabled(this)) {
                            startHotspotBridge(token)
                        } else {
                            stopHotspotBridge()
                        }
                    }
                }
                return Service.START_STICKY
            }
            ACTION_SYNC_LAN -> {
                launchSyncCommand {
                    if (syncActionResult() == Service.START_NOT_STICKY) return@launchSyncCommand
                    // Share VPN over Wi-Fi / Hotspot changed while connected.
                    // Rebuild the session so the listener moves between
                    // 127.0.0.1 and 0.0.0.0:<lanPort> without a manual reconnect.
                    syncLanSettings()
                }
                return Service.START_STICKY
            }
            ACTION_START -> {
                launchStartCommand(intent)
                return Service.START_STICKY
            }
            else -> {
                LifecycleDiag.record(
                    this,
                    "service",
                    "ServiceActionIgnored",
                    "unknown_action=$action",
                    currentSessionId,
                )
                val live = synchronized(lifecycleLock) {
                    !stopping && (
                        isRunning || connectJob?.isActive == true ||
                            reconnectJob?.isActive == true
                        )
                }
                if (!live) {
                    scope.launch {
                        hideForegroundNotification()
                        stopSelf()
                    }
                    return Service.START_NOT_STICKY
                }
                return Service.START_STICKY
            }
        }
    }

    /**
     * Queue one explicit start behind earlier commands without bumping the
     * stop epoch. Duplicate starts must not cancel an in-flight start before
     * the canonical-hash check can prove it is a no-op.
     */
    private fun launchStartCommand(intent: Intent, expectedEpoch: Long = commandEpoch.get()) {
        commandJob = scope.launch {
            commandMutex.withLock {
                if (expectedEpoch != commandEpoch.get()) return@withLock
                handleStartCommand(intent, expectedEpoch)
            }
        }
    }

    /**
     * Queue a settings sync behind a start that is still reading disk state,
     * without bumping the start epoch. A sync arriving during startup must not
     * cancel the startup; once the mutex is released it sees the live session
     * (or a newer one) and applies the latest persisted settings.
     */
    private fun launchSyncCommand(block: suspend () -> Unit) {
        scope.launch {
            commandMutex.withLock {
                block()
            }
        }
    }

    /**
     * Handle ACTION_START off the main thread. Store reads, profile/routing
     * JSON parsing, and foreground-notification work all run on the service IO
     * scope; the epoch check prevents a slow start from reviving after STOP.
     */
    private suspend fun handleStartCommand(extras: Intent?, commandToken: Long) {
        val requestedReason = VpnStartIntentPolicy.startReasonFor(
            extras?.action,
            extras?.getStringExtra(EXTRA_START_REASON),
        )
        val automaticStart = VpnStartIntentPolicy.isAutomaticStartReason(requestedReason)
        val requestedMode = extras?.getStringExtra(EXTRA_CONNECTION_MODE)
        val requestedBootMode = requestedMode?.let { BootMode.fromStored(it) }
            ?: BootPreferences.lastMode(this)
        if (requestedReason == VpnStartIntentPolicy.AUTO_CONNECT_ON_BOOT) {
            // A real device boot starts a fresh auto-connect cycle. Always-on
            // starts keep the explicit user Stop suppression from this boot.
            BootPreferences.setAutoStartSuppressed(this, false)
        }
        if (requestedReason == VpnStartIntentPolicy.AUTO_CONNECT_ON_BOOT &&
            !BootPreferences.enabled(this)
        ) {
            finishSkippedAutomaticStart(
                "AutoConnectSkipped",
                "disabled; boot receiver dispatched without waiting",
            )
            return
        }
        val selectedProfile = if (automaticStart) {
            ProfileStore.bootSelected(this)
        } else {
            ProfileStore.selected(this)
        }
        if (automaticStart) {
            if (requestedReason == VpnStartIntentPolicy.ALWAYS_ON_VPN_START) {
                when (
                    AlwaysOnVpnPolicy.decide(
                        selectedProfile != null,
                        BootPreferences.autoStartSuppressed(this),
                    )
                ) {
                    AlwaysOnVpnAction.START -> {}
                    AlwaysOnVpnAction.SKIP_NO_PROFILE -> {
                        finishSkippedAutomaticStart(
                            "AlwaysOnVpnSkipped",
                            "no explicitly remembered profile",
                        )
                        return
                    }
                    AlwaysOnVpnAction.SKIP_USER_STOPPED -> {
                        finishSkippedAutomaticStart(
                            "AlwaysOnVpnSkipped",
                            "user pressed Stop in this boot; waiting for an explicit start",
                        )
                        return
                    }
                }
            }
            if (selectedProfile == null) {
                finishSkippedAutomaticStart(
                    "AutoConnectSkipped",
                    "no explicitly remembered profile",
                )
                return
            }
            if (requestedBootMode == BootMode.TUN && runCatching {
                    VpnService.prepare(this) != null
                }.getOrDefault(true)
            ) {
                LifecycleDiag.record(
                    this,
                    "boot",
                    "AutoConnectNeedsVpnConsent",
                    "reason=$requestedReason TUN needs VPN permission before automatic start",
                    currentSessionId,
                )
                BootNotifications.showVpnConsentNeeded(this)
                startForeground(
                    NOTIFICATION_ID,
                    buildNotification("NetRust · Disconnected", "VPN permission required"),
                )
                finishStop()
                return
            }
            bootInitiatedStart = true
            bootStartReasonLabel = requestedReason
            if (automaticStart && commandToken == commandEpoch.get() && hasUsablePhysicalNetwork()) {
                awaitDialReadyNetwork(commandToken)
                if (commandToken != commandEpoch.get()) return
            }
            if (firstBootAttemptAtMs <= 0L) firstBootAttemptAtMs = SystemClock.elapsedRealtime()
            var waitForNetwork = false
            synchronized(lifecycleLock) {
                if (commandToken == commandEpoch.get() && !hasUsablePhysicalNetwork()) {
                    waitingForNetworkReason = requestedReason
                    waitForNetwork = true
                }
            }
            if (waitForNetwork) {
                val now = SystemClock.elapsedRealtime()
                LifecycleDiag.record(
                    this,
                    "boot",
                    "BootWaitingForNetwork",
                    "reason=$requestedReason no internet-capable physical network; waiting for onAvailable without backoff",
                    currentSessionId,
                )
                LifecycleDiag.record(
                    this,
                    "boot",
                    BootPhasePolicy.PHASE_NETWORK_WAIT,
                    BootPhasePolicy.phaseDetail(
                        BootPhasePolicy.PHASE_NETWORK_WAIT,
                        now,
                        BootTiming.receiverTimestampMs(),
                    ) + " reason=$requestedReason",
                    currentSessionId,
                )
                NetRustState.stats(0uL, 0uL, "connecting")
                updateNotification("Waiting for network…", allowWhileStopping = true)
                startNetworkWaitWatchdog()
                return
            }
            networkWaitJob?.cancel()
            networkWaitJob = null
            recordFirstNetworkIfNeeded(SystemClock.elapsedRealtime())
        } else {
            bootInitiatedStart = false
            firstBootAttemptAtMs = 0L
            networkWaitJob?.cancel()
            networkWaitJob = null
            if (requestedReason == "UserStart") {
                BootPreferences.setAutoStartSuppressed(this, false)
            }
        }
        if (commandToken != commandEpoch.get()) return
        val routing = RoutingStore.load(this)
        val settings = SettingsStore.load(this)
        if (commandToken != commandEpoch.get()) return
        val profileJson = extras?.getStringExtra(EXTRA_PROFILE_JSON)?.takeIf { it.isNotBlank() }
            ?: selectedProfile?.json
        if (profileJson.isNullOrBlank()) {
            // The service was started with startForegroundService(), so it must
            // enter the foreground before it can report the failure.
            startForeground(NOTIFICATION_ID, buildNotification("NetRust · Disconnected", "No profile selected"))
            fail(
                "No profile is selected. Import one on the Profiles tab.",
                generation.get(),
            )
            return
        }
        // Read the store once: every extra lookup below is a disk-backed
        // SharedPreferences parse, and the notification needs the display name.
        val allProfiles = ProfileStore.all(this)
        val profileId = extras?.getLongExtra(EXTRA_PROFILE_ID, -1L)?.takeIf { it > 0L }
            ?.takeIf { id -> allProfiles.any { it.id == id && it.json == profileJson } }
            ?: selectedProfile?.takeIf { it.json == profileJson }?.id
            ?: allProfiles.firstOrNull { it.json == profileJson }?.id
            ?: -1L
        val profileName = allProfiles.firstOrNull { it.id == profileId }
            ?.let { sanitizeDisplayName(it.name) }
            ?: selectedProfile?.let { sanitizeDisplayName(it.name) }
            ?: "Active server"
        val routingJson = extras?.getStringExtra(EXTRA_ROUTING_JSON)
            ?.takeIf { it.isNotBlank() }
            ?: routing.policy.toJson()
        val ipv6LeakBlock = extras?.getBooleanExtra(EXTRA_IPV6_BLOCK, routing.blockIpv6)
            ?: routing.blockIpv6
        val blockQuicUdp = extras?.getBooleanExtra(EXTRA_BLOCK_QUIC, routing.blockQuic)
            ?: routing.blockQuic

        // Only tunnel-affecting parameters participate. Display fields, profile
        // ids, routing-rule labels, and inactive rules are normalized away by
        // the Rust fingerprint, so reopening the app cannot look like a change.
        val hashes = runFfiIo {
            tunnelConfigHashes(
                profileJson,
                routingJson,
                settings.primaryDns,
                settings.secondaryDns,
                settings.mtu.toUShort(),
                ipv6LeakBlock,
                blockQuicUdp,
                settings.bypassPackages.sorted(),
                settings.allowLan,
                settings.lanPort.coerceIn(
                    SettingsStore.MIN_LAN_PORT,
                    SettingsStore.MAX_LAN_PORT,
                ).toUShort(),
                settings.lanUsername,
                settings.lanPassword,
            )
        }?.getOrNull()
        if (hashes == null) {
            val live = synchronized(lifecycleLock) {
                !stopping && (
                    isRunning || connectJob?.isActive == true ||
                        reconnectJob?.isActive == true
                    )
            }
            LifecycleDiag.record(
                this,
                "service",
                "ConfigHashFailed",
                "canonical tunnel hash unavailable; existing session left untouched",
                currentSessionId,
            )
            NetRustState.log(
                "error",
                "VPN",
                "Could not verify the tunnel configuration; keeping the current session.",
            )
            if (!live) {
                fail("Could not verify the tunnel configuration.", generation.get(), "FatalCrash")
            }
            return
        }

        // One serialized transition decides duplicate, replacement, or fresh
        // start. Bumping the generation invalidates every older establish,
        // dial, and callback before the new attempt touches the engine.
        var duplicateStart = false
        var acceptedReason = "UserStart"
        var acceptedDetail = "session_start"
        var sessionId = 0L
        var networkHandle = networkTracker.currentHandle() ?: captureInitialPhysicalNetwork()
        val token = synchronized(lifecycleLock) {
            if (commandToken != commandEpoch.get()) return
            val live = !stopping && (
                isRunning || connectJob?.isActive == true ||
                    reconnectJob?.isActive == true
                )
            val previousIdentity = if (lastConfigHash.isBlank()) {
                null
            } else {
                TunnelStartIdentity(lastConfigHash, lastBypassPackages)
            }
            val sameSession = TunnelSessionPolicy.shouldIgnoreDuplicate(
                live,
                previousIdentity,
                TunnelStartIdentity(hashes.combined, settings.bypassPackages),
            )
            if (sameSession) {
                duplicateStart = true
                0L
            } else {
                val candidateSessionId = LifecycleDiag.nextSessionId(this)
                val changed = buildList {
                    if (!live) {
                        add("new_session")
                    } else {
                        if (hashes.profile != lastProfileHash) add("profile")
                        if (hashes.routing != lastRoutingHash) add("routing")
                        if (hashes.settings != lastSettingsHash ||
                            settings.bypassPackages != lastBypassPackages
                        ) {
                            add("settings")
                        }
                    }
                }
                acceptedReason = if (live) "ConfigChanged" else requestedReason
                acceptedDetail = if (live) {
                    "changed=" + changed.joinToString(",").ifBlank { "config_hash" }
                } else if (requestedReason == VpnStartIntentPolicy.AUTO_CONNECT_ON_BOOT) {
                    "boot_auto_connect"
                } else if (requestedReason == VpnStartIntentPolicy.ALWAYS_ON_VPN_START) {
                    "always_on_vpn_start"
                } else {
                    "session_start"
                }
                sessionId = candidateSessionId
                val next = generation.incrementAndGet()
                reconnectJob?.cancel()
                connectJob?.cancel()
                isRunning = false
                stopping = false
                reconnectAttempts = 0
                stopInProgress = false
                lastProfileJson = profileJson
                lastProfileId = profileId
                lastProfileName = profileName
                lastRoutingJson = routingJson
                lastIpv6Block = ipv6LeakBlock
                lastBlockQuic = blockQuicUdp
                lastAllowLan = settings.allowLan
                lastLanPort = settings.lanPort
                lastLanUsername = settings.lanUsername
                lastLanPassword = settings.lanPassword
                lastBypassPackages = settings.bypassPackages
                lastConfigHash = hashes.combined
                lastProfileHash = hashes.profile
                lastRoutingHash = hashes.routing
                lastSettingsHash = hashes.settings
                currentSessionId = candidateSessionId
                activeNetworkHandle = networkHandle
                BootPreferences.setLastMode(this, requestedBootMode)
                NetRustState.stats(0uL, 0uL, "connecting")
                // Publish the foreground notification while the epoch check and
                // lifecycle state are still serialized. A concurrent STOP then
                // either observes the new epoch before this point or hides the
                // notification after this transition releases the lock.
                startForeground(
                    NOTIFICATION_ID,
                    buildNotification("Connecting…", "Starting the tunnel"),
                )
                next
            }
        }
        if (duplicateStart) {
            LifecycleDiag.record(
                this,
                "service",
                "DuplicateStartIgnored",
                "same canonical tunnel hash; duplicate start suppressed",
                currentSessionId,
            )
            NetRustState.log("info", "VPN", "Ignoring a duplicate ACTION_START for the active session.")
            return
        }

        NetRustTileService.requestTileRefresh(this)
        connect(
            token,
            profileJson,
            routingJson,
            ipv6LeakBlock,
            blockQuicUdp,
            settings,
            acceptedReason,
            sessionId,
            networkHandle,
            acceptedDetail,
        )
    }

    /**
     * Keep the service sticky for a live sync action, but do not leave a
     * synthetic foreground notification behind when the intent arrived after
     * the tunnel had already gone away.
     */
    private fun syncActionResult(): Int {
        if (!stopping && !isRunning && connectJob?.isActive != true &&
            reconnectJob?.isActive != true
        ) {
            hideForegroundNotification()
            stopSelf()
            return Service.START_NOT_STICKY
        }
        return Service.START_STICKY
    }

    /** Leave no foreground notification or stale engine state after an automatic skip. */
    private fun finishSkippedAutomaticStart(reason: String, detail: String) {
        waitingForNetworkReason = null
        networkWaitJob?.cancel()
        networkWaitJob = null
        LifecycleDiag.record(this, "boot", reason, detail, currentSessionId)
        NetRustState.log("info", "BOOT", "$reason: $detail")
        // The receiver/system may have launched us with startForegroundService;
        // satisfy that contract before stopping even though no tunnel started.
        startForeground(
            NOTIFICATION_ID,
            buildNotification("NetRust · Disconnected", detail),
        )
        finishStop()
    }

    /** Build the descriptor, then hand it and the selected policy to Rust. */
    private fun connect(
        token: Long,
        profileJson: String,
        routingJson: String,
        ipv6LeakBlock: Boolean,
        blockQuicUdp: Boolean,
        settings: com.netrust.app.ui.AppSettings,
        reason: String = "UserStart",
        sessionId: Long = currentSessionId,
        networkHandle: Long = 0L,
        detail: String = "session_start",
    ) {
        connectJob?.cancel()
        fatalError = false
        connectJob = scope.launch {
            vpnMutex.withLock {
                autoReconnect = settings.autoReconnect
                if (stopping || token != generation.get()) return@launch
                LifecycleDiag.record(
                    this@NetRustVpnService,
                    "service",
                    reason,
                    "$detail token=$token network_handle=$networkHandle",
                    sessionId,
                )
                // A restart must fully release the previous listener and TUN before
                // Android lets the replacement bind the same port. The engine stop
                // is signalled first so a dial that is still in flight aborts.
                val hadPreviousSession = synchronized(lifecycleLock) {
                    engineStarted || tunInterface != null
                }
                if (hadPreviousSession) {
                    releaseSessionLocks()
                    NetRustState.log(
                        "info",
                        "VPN",
                        "Releasing the previous tunnel and listener before rebinding.",
                    )
                    if (token == generation.get()) {
                        runCatching {
                            EngineHolder.active()?.stopVpnWithReason(reason)
                        }
                    }
                    engineMutex.withLock {
                        if (token == generation.get()) stopEngine(reason)
                    }
                    closeTunInterface()
                    delay(SOCKET_SETTLE_MS)
                }
                if (stopping || token != generation.get()) return@launch
                var effectiveNetworkHandle = networkHandle
                if (effectiveNetworkHandle == 0L) {
                    effectiveNetworkHandle =
                        networkTracker.currentHandle() ?: captureInitialPhysicalNetwork()
                }
                val builder = this@NetRustVpnService.Builder()
                    .setSession("NetRust")
                    .setMtu(settings.mtu)
                    .addAddress("10.0.0.2", 32)
                    .addDnsServer(settings.primaryDns)
                    .addDnsServer(settings.secondaryDns)
                    .addDisallowedApplication(packageName)
                // Keep private LAN/hotspot destinations on the physical interface
                // while LAN sharing is on so client devices reach the listener.
                // Android 13 added excludeRoute; older releases advertise the
                // public-address complement instead of a blanket 0.0.0.0/0 route.
                if (settings.allowLan && Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                    PUBLIC_IPV4_ROUTES.forEach { (host, bits) -> builder.addRoute(host, bits) }
                } else {
                    builder.addRoute("0.0.0.0", 0)
                }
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
                // Android 13+ can keep the whole default route and carve out the
                // private ranges explicitly.
                if (settings.allowLan && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    listOf("10.0.0.0" to 8, "172.16.0.0" to 12, "192.168.0.0" to 16).forEach { (host, bits) ->
                        runCatching {
                            builder.excludeRoute(IpPrefix(InetAddress.getByName(host), bits))
                        }
                    }
                }

                val descriptor = establishSingleFlight(builder, token) ?: run {
                    // A stop/replacement won the race: its path owns the UI and
                    // teardown, so do not report a spurious establish failure.
                    if (stopping || token != generation.get() || !isActive) return@launch
                    fail("Android refused to establish the VPN interface.", token, "FatalCrash")
                    return@launch
                }

                val engine = try {
                    EngineHolder.engine()
                } catch (error: Throwable) {
                    closeTrackedTun(descriptor)
                    fail(describeThrowable(error), token, "FatalCrash")
                    return@launch
                }

                var descriptorDetached = false
                var descriptorClosed = false
                var startedHere = false
                val failoverProfiles = if (settings.autoFailover) {
                    withContext(Dispatchers.IO) {
                        ProfileStore.all(this@NetRustVpnService)
                    }.filter { it.id in settings.autoFailoverIds }
                        .sortedBy { settings.autoFailoverIds.indexOf(it.id) }
                        .map { it.json }
                } else {
                    emptyList()
                }
                val splitDnsJson = JSONArray().apply {
                    settings.splitDnsRules.forEach { rule ->
                        put(
                            JSONObject()
                                .put("enabled", rule.enabled)
                                .put("pattern", rule.pattern.trim())
                                .put("server", rule.server.trim()),
                        )
                    }
                }.toString()
                try {
                    engineMutex.withLock {
                        // A stop or newer start may have landed while the interface
                        // was prepared. The descriptor is still ours until detach.
                        if (!isActive || stopping || token != generation.get()) {
                            closeTrackedTun(descriptor)
                            descriptorClosed = true
                            return@launch
                        }
                        // Release any session left behind by a replaced profile/policy.
                        if (engineStarted) {
                            stopEngine(reason)
                        }
                        val fd = try {
                            descriptor.detachFd()
                        } catch (error: Exception) {
                            // A stop closed the descriptor between the generation
                            // check and detach; that path owns teardown now.
                            closeTrackedTun(descriptor)
                            descriptorClosed = true
                            return@launch
                        }
                        descriptorDetached = true
                        // Kotlin no longer owns this descriptor: Rust wrapped the fd
                        // immediately and closes it on every start/stop path.
                        synchronized(lifecycleLock) {
                            if (tunInterface === descriptor) {
                                tunInterface = null
                                tunGeneration = -1L
                            }
                        }
                        val startupWatchdog = scope.launch {
                            delay(START_TIMEOUT_MS)
                            if (!engineStarted && !stopping && token == generation.get()) {
                                val timeoutMessage =
                                    "VPN startup timed out after " +
                                        (START_TIMEOUT_MS / 1000) +
                                        " seconds; the local proxy listener did not become ready."
                                if (!handleBootStartupFailure(timeoutMessage, token)) {
                                    fail(timeoutMessage, token, "FatalCrash")
                                }
                            }
                        }
                        try {
                            engine.setPhysicalIpv6Available(
                                networkTracker.currentIdentity()?.hasIpv6 ?: true,
                            )
                            engine.setLatencyMode(settings.latencyMode)
                            engine.setSplitDnsRules(splitDnsJson)
                            engine.setAutoFailoverProfiles(failoverProfiles)
                            engine.startVpnWithLifecycle(
                                profileJson,
                                routingJson,
                                fd,
                                settings.primaryDns,
                                settings.secondaryDns,
                                settings.mtu.toUShort(),
                                ipv6LeakBlock,
                                blockQuicUdp,
                                settings.allowLan,
                                settings.lanPort.coerceIn(
                                    SettingsStore.MIN_LAN_PORT,
                                    SettingsStore.MAX_LAN_PORT,
                                ).toUShort(),
                                settings.lanUsername,
                                settings.lanPassword,
                                reason,
                                effectiveNetworkHandle.toULong(),
                            )
                            startedHere = true
                            engineStarted = true
                        } catch (error: FfiException) {
                            // A stop that landed during the dial shows up as a
                            // cancellation; the stop path already owns the UI.
                            if (token != generation.get()) return@launch
                            val message = error.message ?: "The engine could not start the tunnel."
                            if (!handleBootStartupFailure(message, token)) {
                                fail(message, token, "FatalCrash")
                            }
                            return@launch
                        } catch (error: Throwable) {
                            if (token != generation.get()) return@launch
                            val message = describeThrowable(error)
                            if (!handleBootStartupFailure(message, token)) {
                                fail(message, token, "FatalCrash")
                            }
                            return@launch
                        } finally {
                            startupWatchdog.cancel()
                        }
                    }

                    // A stop or a newer start may have landed while the engine was
                    // starting; so may a stop that set `stopping` without a job
                    // cancellation being observed yet. Never publish "connected"
                    // for a session that is already being torn down.
                    if (!isActive || stopping || token != generation.get()) {
                        // The coroutine is cancelled here, so a plain suspension
                        // would throw before cleanup runs; NonCancellable keeps the
                        // engine teardown reachable.
                        withContext(NonCancellable) {
                            engineMutex.withLock {
                                if (startedHere && (token == generation.get() || stopping)) {
                                    stopEngine(reason)
                                }
                            }
                        }
                        return@launch
                    }

                    val published = synchronized(lifecycleLock) {
                        if (stopping || token != generation.get()) {
                            false
                        } else {
                            isRunning = true
                            reconnectAttempts = 0
                            activeNetworkHandle = effectiveNetworkHandle
                            NetRustState.stats(0uL, 0uL, "connected")
                            true
                        }
                    }
                    if (!published) {
                        withContext(NonCancellable) {
                            engineMutex.withLock {
                                if (startedHere && (token == generation.get() || stopping)) {
                                    stopEngine(reason)
                                }
                            }
                        }
                        return@launch
                    }

                    lastNotificationAt = 0L
                    acquireSessionLocks(token)
                    ProfileStore.markConnected(this@NetRustVpnService, lastProfileId)
                    NetRustState.setActiveProfile(lastProfileId)
                    updateNotification()
                    startMeter(token)
                    if (HotspotStore.enabled(this@NetRustVpnService)) {
                        startHotspotBridge(token, settings)
                    }
                    NetRustTileService.requestTileRefresh(this@NetRustVpnService)
                } finally {
                    // Before detachFd the descriptor is ours to close; afterwards the
                    // engine owns the native fd.
                    if (!descriptorDetached && !descriptorClosed) {
                        closeTrackedTun(descriptor)
                    }
                }
            }
        }
    }

    /**
     * Keep the CPU and Wi-Fi radio available for a connected tunnel.
     *
     * Doze can otherwise freeze the process between long-lived proxy reads,
     * which looks exactly like a dropped session when the user returns.
     */
    private fun acquireSessionLocks(token: Long) {
        synchronized(wakeLockGuard) {
            if (stopping || token != generation.get()) return
            if (wakeLockRefs.incrementAndGet() > 1) return
            runCatching {
                val power = getSystemService(PowerManager::class.java) ?: return@runCatching
                wakeLock = power
                    .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "NetRust:VpnKeepAlive")
                    .apply {
                        setReferenceCounted(false)
                        acquire()
                    }
            }.onFailure { error ->
                NetRustState.log(
                    "warn",
                    "VPN",
                    "CPU wake lock unavailable: ${describeThrowable(error)}",
                )
            }
            runCatching {
                val wifi = applicationContext.getSystemService(WifiManager::class.java)
                    ?: return@runCatching
                wifiLock = wifi
                    .createWifiLock(wifiLockModeForSdk(Build.VERSION.SDK_INT), "netrust:wifi")
                    .apply {
                        setReferenceCounted(false)
                        acquire()
                    }
            }.onFailure { error ->
                NetRustState.log(
                    "debug",
                    "VPN",
                    "Wi-Fi lock unavailable: ${describeThrowable(error)}",
                )
            }
        }
    }

    private fun releaseSessionLocks() {
        synchronized(wakeLockGuard) {
            if (wakeLockRefs.get() == 0) return
            if (wakeLockRefs.decrementAndGet() > 0) return
            runCatching {
                wifiLock?.takeIf { it.isHeld }?.release()
            }
            wifiLock = null
            runCatching {
                wakeLock?.takeIf { it.isHeld }?.release()
            }
            wakeLock = null
        }
    }

    /**
     * Poll the shared engine counters once per second and publish smoothed
     * rates to the Home cards and the notification.
     *
     * The FFI snapshot is cumulative and survives coalesced traffic events.
     * When it still reports zero while connected (an outbound that has not
     * counted its first byte yet), fall back to the process UID counters minus
     * the baseline captured at meter start.
     */
    private fun startMeter(token: Long) {
        meterJob?.cancel()
        meterPrevTx = 0L
        meterPrevRx = 0L
        meterPrevAt = 0L
        meterUploadBps = 0L
        meterDownloadBps = 0L
        meterJob = scope.launch {
            val uid = Process.myUid()
            val baselineTx = TrafficStats.getUidTxBytes(uid)
            val baselineRx = TrafficStats.getUidRxBytes(uid)
            while (isActive && token == generation.get() && !stopping) {
                delay(1_000L)
                if (token != generation.get() || stopping) break
                val snapshot = runEngineIo { it.trafficSnapshot() }?.getOrNull()
                var tx = snapshot?.txBytes?.toLong() ?: 0L
                var rx = snapshot?.rxBytes?.toLong() ?: 0L
                if (tx == 0L && rx == 0L) {
                    val uidTx = TrafficStats.getUidTxBytes(uid)
                    val uidRx = TrafficStats.getUidRxBytes(uid)
                    if (uidTx >= 0 && baselineTx >= 0) tx = (uidTx - baselineTx).coerceAtLeast(0L)
                    if (uidRx >= 0 && baselineRx >= 0) rx = (uidRx - baselineRx).coerceAtLeast(0L)
                }
                val now = SystemClock.elapsedRealtime()
                val elapsed = if (meterPrevAt == 0L) {
                    1.0
                } else {
                    (now - meterPrevAt).coerceAtLeast(1L) / 1000.0
                }
                val instantUp = ((tx - meterPrevTx).coerceAtLeast(0L) / elapsed).toLong()
                val instantDown = ((rx - meterPrevRx).coerceAtLeast(0L) / elapsed).toLong()
                val smoothUp = if (meterPrevAt == 0L) {
                    instantUp
                } else {
                    (0.65 * instantUp + 0.35 * meterUploadBps).toLong()
                }
                val smoothDown = if (meterPrevAt == 0L) {
                    instantDown
                } else {
                    (0.65 * instantDown + 0.35 * meterDownloadBps).toLong()
                }
                meterPrevTx = tx
                meterPrevRx = rx
                meterPrevAt = now
                meterUploadBps = smoothUp.coerceAtLeast(0L)
                meterDownloadBps = smoothDown.coerceAtLeast(0L)
                if (token != generation.get() || stopping) break
                if (NetRustState.snapshot.value.state != "connected") break
                NetRustState.traffic(tx, rx, meterUploadBps, meterDownloadBps)
                if (now - lastStabilityLogAt >= STABILITY_LOG_INTERVAL_MS) {
                    lastStabilityLogAt = now
                    runEngineIo { it.stabilitySnapshot() }?.getOrNull()?.let { health ->
                        NetRustState.stability(
                            health.activeUdp.toLong(),
                            health.udpQueueDrops.toLong() + health.droppedFlowsFull.toLong(),
                        )
                        LifecycleDiag.record(
                            this@NetRustVpnService,
                            "stability",
                            "PeriodicHealth",
                            "last_err_class=${health.lastErrClass} " +
                                "protect_fail=${health.protectFail} bind_fail=${health.bindFail} " +
                                "dns_err=${health.dnsErr} dns_timeout=${health.dnsTimeout} " +
                                "reconnect_count=${health.reconnectCount} " +
                                "route_rebuild_count=${health.routeRebuildCount} " +
                                "enetunreach_count=${health.enetunreachCount} " +
                                "direct_v6_unreach=${health.directV6Unreach} " +
                                "ws_ping_timeout=${health.wsPingTimeout} " +
                                "stream_timeout=${health.streamTimeout} " +
                                "half_open_reset=${health.halfOpenReset} " +
                                "active_flows=${health.activeFlows} " +
                                "dropped_flows_full=${health.droppedFlowsFull} " +
                                "backoff_ms=${health.backoffMs} mtu=${health.mtu} " +
                                "active_tcp=${health.activeTcp} " +
                                "active_udp=${health.activeUdp} " +
                                "udp_queue_drops=${health.udpQueueDrops} " +
                                "accept_overflow=${health.acceptOverflow} " +
                                "max_active_udp_flows=${health.maxActiveUdpFlows} " +
                                "max_active_tcp_flows=${health.maxActiveTcpFlows} " +
                                "tcp_read_buffer_bytes=${health.tcpReadBufferBytes} " +
                                "tcp_max_unacked_bytes=${health.tcpMaxUnackedBytes} " +
                                "udp_err=${health.udpErr} " +
                                "quic_drop=${health.quicDrop} " +
                                "tun_write_err=${health.tunWriteErr} " +
                                "dial_family=${health.dialFamily} " +
                                "dial_stage=${health.dialStage}",
                            currentSessionId,
                        )
                    }
                }
                // The meter and Compose read the same StateFlow; publish the
                // shade entry on the same 1 s cadence as the on-screen rates.
                updateNotification(speedUpdate = true)
            }
        }
    }

    private fun stopMeter() {
        meterJob?.cancel()
        meterJob = null
        meterPrevTx = 0L
        meterPrevRx = 0L
        meterPrevAt = 0L
        meterUploadBps = 0L
        meterDownloadBps = 0L
    }

    /**
     * Start the Shizuku test-network bridge for the live engine.
     *
     * Shizuku must be alive, authorized, and Android must be 11+. Any failure
     * is logged and leaves the main VPN connected; the Settings card keeps the
     * Retry / Grant Permission affordance visible.
     */
    private fun startHotspotBridge(
        token: Long,
        settings: com.netrust.app.ui.AppSettings? = null,
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            NetRustState.publishHotspot(false)
            NetRustState.log(
                "warn",
                "HOTSPOT",
                "Shizuku hotspot requires Android 11 or newer.",
            )
            return
        }
        if (stopping || !isRunning || token != generation.get()) return
        hotspotJob?.cancel()
        hotspotJob = scope.launch {
            try {
                if (stopping || !isRunning || token != generation.get()) return@launch
                val dnsSettings = settings ?: SettingsStore.load(this@NetRustVpnService)
                if (ShizukuHotspotManager.isActive) {
                    NetRustState.publishHotspot(
                        true,
                        "Hotspot Bridge: Active (No Proxy)",
                    )
                    return@launch
                }
                val binderAlive = runCatching {
                    rikka.shizuku.Shizuku.pingBinder()
                }.getOrDefault(false)
                if (!binderAlive) {
                    NetRustState.publishHotspot(false)
                    NetRustState.log(
                        "warn",
                        "HOTSPOT",
                        "Shizuku / Nightzuku service is stopped. Start it, " +
                            "then retry the hotspot bridge.",
                    )
                    return@launch
                }
                val engine = EngineHolder.active()
                    ?: error("The native engine is not available.")
                val port = engine.activeListenerPort().toInt()
                check(port > 0) { "The local proxy listener is not ready yet." }
                ShizukuHotspotManager.start(
                    this@NetRustVpnService,
                    port,
                    dnsSettings.primaryDns,
                    dnsSettings.secondaryDns,
                )
            } catch (error: Throwable) {
                NetRustState.publishHotspot(false)
                NetRustState.log(
                    "warn",
                    "HOTSPOT",
                    "Hotspot bridge not started: ${describeThrowable(error)}",
                )
            }
        }
    }

    /** Stop only the secondary hotspot bridge, keeping the VPN connected. */
    private fun stopHotspotBridge() {
        hotspotJob?.cancel()
        hotspotJob = null
        // The Shizuku teardown calls native hotspot stop (bounded at 500 ms)
        // and a privileged binder. Keep both off the main thread so a Cancel
        // tap never waits on hotspot cleanup.
        scope.launch(Dispatchers.IO) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                runCatching { ShizukuHotspotManager.stop() }
            }
        }
    }

    /** Last-resort hotspot cleanup after the service scope has been cancelled. */
    private fun stopHotspotBridgeDetached() {
        hotspotJob?.cancel()
        hotspotJob = null
        Thread(
            {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    runCatching { ShizukuHotspotManager.stop() }
                }
            },
            "netrust-hotspot-stop",
        ).start()
    }

    /**
     * The single teardown path for a user-visible disconnect.
     *
     * Ordering is deliberate: bump the generation and publish Disconnecting,
     * cancel the meter, remove the shade entry, and close the Kotlin TUN
     * descriptor immediately so blocked native reads unblock. Native teardown
     * then runs on the service's IO scope under a hard timeout, and the final
     * main-thread step resets the shared state and calls `stopSelf`. The
     * generation/stopping guard prevents a late meter or callback from
     * resurrecting the notification or the UI.
    */
    @Synchronized
    private fun stopVpnAndService(
        reason: String = "UserStop",
        detail: String = "",
    ) {
        waitingForNetworkReason = null
        networkWaitJob?.cancel()
        networkWaitJob = null
        LifecycleDiag.record(
            this,
            "service",
            reason,
            detail.ifBlank { "stop requested" },
            currentSessionId,
        )
        commandEpoch.incrementAndGet()
        commandJob?.cancel()
        // Release CPU/Wi-Fi first so a wedged native teardown cannot keep the
        // device awake after the user asked to disconnect.
        releaseSessionLocks()
        // A notification tap, in-app tap, and onRevoke can arrive back-to-back.
        // A duplicate must still guarantee the repository leaves Disconnecting
        // and the service disappears, even if the first native teardown wedged.
        if (stopInProgress) {
            finishStop()
            return
        }
        stopInProgress = true
        // Publish the stop before touching the engine: every stale coroutine
        // observes the new generation, and the UI reflects the disconnect
        // immediately instead of waiting for the tunnel teardown. The lock
        // orders this reset against a start or callback publishing "connected".
        var previousGeneration = 0L
        val token = synchronized(lifecycleLock) {
            previousGeneration = generation.get()
            val next = generation.incrementAndGet()
            stopping = true
            isRunning = false
            // The lock also covers establish(), so a descriptor published by a
            // racing start is closed here before onStartCommand returns. This
            // unblocks any native Direct L3 bridge read/write right away.
            closeTunInterface(previousGeneration)
            NetRustState.stats(0uL, 0uL, "disconnecting")
            next
        }
        // Cancel the speed/notification producer before removing the shade
        // entry so an in-flight tick can never re-post it.
        reconnectJob?.cancel()
        connectJob?.cancel()
        stopHotspotBridge()
        stopMeter()
        hideForegroundNotification()
        NetRustState.armDisconnectWatchdog(this)
        NetRustTileService.requestTileRefresh(this)
        scope.launch {
            try {
                withContext(NonCancellable) {
                    // `stopVpn` is now lock-free on the native side, but keep a
                    // separate thread anyway: a stalled JNI call must never
                    // keep this coroutine (and the UI) on Disconnecting.
                    if (token == generation.get()) {
                        engineStarted = false
                        stopNativeBounded(EngineHolder.active(), reason)
                    }
                    // After detachFd the kernel fd is Rust-owned; this also
                    // covers the pre-detach establish window.
                    closeTunInterface(previousGeneration)
                }
            } finally {
                // Guaranteed UI reset even when the bounded native stop timed
                // out or threw. Only the generation that owns the teardown may
                // finish it; a newer start resets stopInProgress and wins.
                withContext(NonCancellable) {
                    withContext(Dispatchers.Main) {
                        val stillOwner = synchronized(lifecycleLock) {
                            token == generation.get() && stopping
                        }
                        if (stillOwner) finishStop()
                    }
                }
            }
        }
    }

    /** Bounded, non-blocking native stop; the JNI call runs off-coroutine. */
    private suspend fun stopNativeBounded(engine: NetRustEngine?, reason: String) {
        if (engine == null) return
        val done = CompletableDeferred<Unit>()
        val started = runCatching {
            Thread(
                {
                    try {
                        runCatching { engine.stopVpnWithReason(reason) }
                    } finally {
                        done.complete(Unit)
                    }
                },
                "netrust-stop-vpn",
            ).start()
        }.isSuccess
        if (!started) {
            done.complete(Unit)
            return
        }
        withTimeoutOrNull(NATIVE_STOP_TIMEOUT_MS) { done.await() }
    }

    /** Final, idempotent UI/service reset used by the stop path and watchdog. */
    private fun finishStop() {
        NetRustState.reset()
        // Do not retain profile/routing JSON (credentials) after the session
        // that needed it has fully stopped.
        lastProfileJson = ""
        lastProfileName = ""
        lastRoutingJson = ""
        // The LAN credentials are only needed by a live/reconnecting session.
        // Do not keep them on a service that has already published Disconnected.
        lastLanUsername = ""
        lastLanPassword = ""
        lastBypassPackages = emptySet()
        lastConfigHash = ""
        lastProfileHash = ""
        lastRoutingHash = ""
        lastSettingsHash = ""
        activeNetworkHandle = 0L
        currentSessionId = 0L
        waitingForNetworkReason = null
        bootInitiatedStart = false
        networkJob?.cancel()
        networkJob = null
        networkWaitJob?.cancel()
        networkWaitJob = null
        NetRustTileService.requestTileRefresh(this)
        hideForegroundNotification()
        stopSelf()
    }

    /** Remove the foreground notification without waiting for native teardown. */
    private fun hideForegroundNotification() {
        // Both calls are binder-backed and safe off the main thread. Do them
        // inline so a delayed post can never remove a replacement session's
        // freshly posted notification.
        runCatching { stopForeground(Service.STOP_FOREGROUND_REMOVE) }
        runCatching {
            NotificationManagerCompat.from(this).cancel(NOTIFICATION_ID)
        }
    }

    /**
     * Rebuild a live session after the persisted LAN settings changed.
     *
     * The mixed listener's bind address is fixed when the engine starts, so the
     * only way to move between `127.0.0.1` and `0.0.0.0:<lanPort>` (or change
     * credentials) without a manual reconnect is a replacement session. The
     * generation bump invalidates the old meter, callbacks, and connect job;
     * the engine is stopped before the replacement TUN is established.
     */
    private suspend fun canonicalHashes(
        profileJson: String,
        routingJson: String,
        ipv6LeakBlock: Boolean,
        blockQuicUdp: Boolean,
        settings: com.netrust.app.ui.AppSettings,
    ): TunnelConfigHashes? = runFfiIo {
        tunnelConfigHashes(
            profileJson,
            routingJson,
            settings.primaryDns,
            settings.secondaryDns,
            settings.mtu.toUShort(),
            ipv6LeakBlock,
            blockQuicUdp,
            settings.bypassPackages.sorted(),
            settings.allowLan,
            settings.lanPort.coerceIn(
                SettingsStore.MIN_LAN_PORT,
                SettingsStore.MAX_LAN_PORT,
            ).toUShort(),
            settings.lanUsername,
            settings.lanPassword,
        )
    }?.getOrNull()

    private suspend fun syncLanSettings() {
        val settings = SettingsStore.load(this)
        var profileJson = ""
        var routingJson = ""
        var ipv6LeakBlock = true
        var blockQuicUdp = false
        var live = false
        var oldAllowLan = false
        var oldLanPort = 0
        var oldLanUsername = ""
        var oldLanPassword = ""
        synchronized(lifecycleLock) {
            val changed = settings.allowLan != lastAllowLan ||
                settings.lanPort != lastLanPort ||
                settings.lanUsername != lastLanUsername ||
                settings.lanPassword != lastLanPassword
            if (!changed) return
            live = !stopping && lastProfileJson.isNotBlank() &&
                (isRunning || connectJob?.isActive == true)
            profileJson = lastProfileJson
            routingJson = lastRoutingJson
            ipv6LeakBlock = lastIpv6Block
            blockQuicUdp = lastBlockQuic
            oldAllowLan = lastAllowLan
            oldLanPort = lastLanPort
            oldLanUsername = lastLanUsername
            oldLanPassword = lastLanPassword
        }
        if (!live || profileJson.isBlank()) {
            synchronized(lifecycleLock) {
                lastAllowLan = settings.allowLan
                lastLanPort = settings.lanPort
                lastLanUsername = settings.lanUsername
                lastLanPassword = settings.lanPassword
                lastBypassPackages = settings.bypassPackages
            }
            return
        }

        val hashes = canonicalHashes(
            profileJson,
            routingJson,
            ipv6LeakBlock,
            blockQuicUdp,
            settings,
        )
        if (hashes == null) {
            LifecycleDiag.record(
                this,
                "service",
                "ConfigHashFailed",
                "LAN settings changed but canonical hash is unavailable; session kept",
                currentSessionId,
            )
            NetRustState.log(
                "error",
                "VPN",
                "Could not verify changed LAN settings; keeping the current session.",
            )
            return
        }
        val candidateSessionId = LifecycleDiag.nextSessionId(this)
        var token = 0L
        var sessionId = 0L
        synchronized(lifecycleLock) {
            if (stopping || lastProfileJson.isBlank() ||
                !(isRunning || connectJob?.isActive == true)
            ) {
                return
            }
            // A new start or network replacement may have moved the snapshot
            // while the canonical hash was being computed.
            if (lastProfileHash != hashes.profile ||
                lastRoutingHash != hashes.routing
            ) {
                return
            }
            lastAllowLan = settings.allowLan
            lastLanPort = settings.lanPort
            lastLanUsername = settings.lanUsername
            lastLanPassword = settings.lanPassword
            lastBypassPackages = settings.bypassPackages
            lastConfigHash = hashes.combined
            lastSettingsHash = hashes.settings
            if (oldAllowLan == settings.allowLan && oldLanPort == settings.lanPort &&
                oldLanUsername == settings.lanUsername &&
                oldLanPassword == settings.lanPassword
            ) {
                return
            }
            val next = generation.incrementAndGet()
            sessionId = candidateSessionId
            currentSessionId = candidateSessionId
            stopping = false
            isRunning = false
            stopInProgress = false
            reconnectAttempts = 0
            closeTunInterface()
            NetRustState.stats(0uL, 0uL, "connecting")
            token = next
        }
        if (token == 0L) return
        LifecycleDiag.record(
            this,
            "service",
            "LanSettingsChanged",
            "listener rebind after explicit LAN settings change",
            sessionId,
        )
        NetRustState.log(
            "info",
            "VPN",
            "LAN sharing changed; rebinding the local proxy listener.",
        )
        connectJob?.cancel()
        reconnectJob?.cancel()
        stopHotspotBridge()
        stopMeter()
        updateNotification("Reconfiguring LAN sharing…")
        NetRustTileService.requestTileRefresh(this)
        scope.launch {
            if (token != generation.get() || stopping) return@launch
            // connect() runs under vpnMutex, stops the old engine, closes the
            // old TUN, waits for the 250 ms socket settle, then establishes.
            connect(
                token,
                profileJson,
                routingJson,
                ipv6LeakBlock,
                blockQuicUdp,
                settings,
                "LanSettingsChanged",
                sessionId,
                networkTracker.currentHandle() ?: activeNetworkHandle,
                "listener_rebind",
            )
        }
    }

    /** Safety recheck so a missed network callback can never park a boot start indefinitely. */
    private fun startNetworkWaitWatchdog() {
        networkWaitJob?.cancel()
        val startedAt = SystemClock.elapsedRealtime()
        networkWaitJob = scope.launch {
            while (!stopping && waitingForNetworkReason != null) {
                val elapsedWait = SystemClock.elapsedRealtime() - startedAt
                delay(BootRetryPolicy.networkWaitRecheckDelayMs(elapsedWait))
                if (stopping || waitingForNetworkReason == null) break
                if (hasUsablePhysicalNetwork()) {
                    resumeWaitingAutomaticStart()
                    break
                }
            }
        }
    }

    /**
     * Boot-time radio/DNS/endpoint readiness can lag behind `BOOT_COMPLETED`.
     * Retry engine-start failures briefly with the 1s/2s/4s boot ramp instead of
     * calling terminal [fail] and leaving the phone offline until manual restart.
     * Returns false when the caller must run normal terminal teardown.
     */
    private fun handleBootStartupFailure(message: String, token: Long): Boolean {
        val now = SystemClock.elapsedRealtime()
        val sinceFirst = if (firstBootAttemptAtMs > 0L) {
            now - firstBootAttemptAtMs
        } else {
            Long.MAX_VALUE
        }
        val retryToken: Long? = synchronized(lifecycleLock) {
            if (token != generation.get()) return false
            if (reconnectJob?.isActive == true) {
                // A watchdog retry already owns this startup generation.
                return true
            }
            if (!BootRetryPolicy.canRetryBootEngineFailure(
                    bootInitiatedStart = bootInitiatedStart,
                    fatalError = fatalError,
                    stopping = stopping,
                    elapsedSinceFirstAttemptMs = sinceFirst,
                )
            ) {
                return false
            }
            reconnectAttempts += 1
            isRunning = false
            generation.incrementAndGet()
        }
        val attemptGeneration = retryToken ?: return false
        val delayMs = reconnectDelayMs(reconnectAttempts.coerceAtLeast(1))
        val nextSessionId = LifecycleDiag.nextSessionId(this)
        LifecycleDiag.record(
            this,
            "boot",
            "BootStartupRetry",
            "attempt=$reconnectAttempts delay_ms=$delayMs cause=${message.take(96)} " +
                BootPhasePolicy.phaseDetail("BootStartupRetry", now, BootTiming.receiverTimestampMs()),
            nextSessionId,
        )
        NetRustState.stats(0uL, 0uL, "connecting")
        updateNotification("Retrying connection…", allowWhileStopping = true)
        val reasonLabel = bootStartReasonLabel
        reconnectJob = scope.launch {
            closeTunInterface()
            delay(delayMs)
            engineMutex.withLock {
                if (attemptGeneration == generation.get() && !stopping) {
                    stopEngine("BootStartupRetry")
                }
            }
            if (!stopping && attemptGeneration == generation.get()) {
                connect(
                    attemptGeneration,
                    lastProfileJson,
                    lastRoutingJson,
                    lastIpv6Block,
                    lastBlockQuic,
                    SettingsStore.load(this@NetRustVpnService),
                    reasonLabel,
                    nextSessionId,
                    networkTracker.currentHandle() ?: activeNetworkHandle,
                    "boot_startup_retry_$reconnectAttempts",
                )
            }
        }
        return true
    }

    private fun fail(
        message: String,
        expectedGeneration: Long,
        reason: String = "FatalCrash",
    ) {
        LifecycleDiag.record(
            this,
            "service",
            reason,
            message,
            currentSessionId,
        )
        var previousGeneration = 0L
        val token = synchronized(lifecycleLock) {
            // A newer start may already own the service; a stale failure from
            // the replaced session must not tear that one down.
            if (generation.get() != expectedGeneration) return
            previousGeneration = generation.get()
            val next = generation.incrementAndGet()
            stopping = true
            isRunning = false
            reconnectAttempts = 0
            closeTunInterface(previousGeneration)
            next
        }
        reconnectJob?.cancel()
        connectJob?.cancel()
        releaseSessionLocks()
        stopHotspotBridge()
        stopMeter()
        NetRustState.log("error", "VPN", message)
        NetRustState.stats(0uL, 0uL, "error")
        updateNotification(message, allowWhileStopping = true)
        NetRustTileService.requestTileRefresh(this)
        // Same repository escape hatch as a user disconnect: if the mutex
        // waits below wedge past the watchdog bound, the UI still lands on
        // Disconnected instead of sitting on the failure state.
        NetRustState.armDisconnectWatchdog(this)
        scope.launch {
            withContext(NonCancellable) {
                try {
                    if (token == generation.get()) {
                        engineStarted = false
                        stopNativeBounded(EngineHolder.active(), reason)
                    }
                    withTimeoutOrNull(STOP_TIMEOUT_MS + 1_000L) {
                        vpnMutex.withLock {
                            engineMutex.withLock {
                                if (token == generation.get()) {
                                    stopEngine(reason)
                                }
                            }
                            closeTunInterface(previousGeneration)
                        }
                    }
                    closeTunInterface(previousGeneration)
                    // Keep the failure visible briefly; the watchdog above
                    // bounds the total wait if anything here wedges.
                    delay(1500)
                } finally {
                    // Guaranteed reset for the generation that owns this
                    // failure, even when a block above threw or timed out.
                    // A newer start owns the service and wins silently.
                    if (token == generation.get()) {
                        NetRustState.reset()
                        NetRustTileService.requestTileRefresh(this@NetRustVpnService)
                        withContext(Dispatchers.Main) {
                            if (token != generation.get()) return@withContext
                            closeTunInterface(previousGeneration)
                            runCatching { stopForeground(Service.STOP_FOREGROUND_REMOVE) }
                            stopSelf()
                        }
                    }
                }
            }
        }
    }

    override fun onRevoke() {
        commandEpoch.incrementAndGet()
        commandJob?.cancel()
        // Another VPN replaced this one: Android may already have closed the
        // interface, but the engine, notification, and service lifetime still
        // need the same serialized teardown as a user Disconnect.
        NetRustState.log("warn", "VPN", "Another VPN app replaced NetRust's tunnel.")
        scope.launch {
            stopVpnAndService("VpnRevoked", "Another VPN app replaced the tunnel")
        }
    }

    /**
     * Stops the engine session and releases its TUN descriptor. The caller must
     * hold [engineMutex]; the engine's stop is idempotent, so this is safe when
     * no session was started.
     */
    private fun stopEngine(reason: String = "UpstreamError") {
        engineStarted = false
        runCatching { EngineHolder.active()?.stopVpnWithReason(reason) }
    }

    /**
     * Close the Kotlin-side `tun` descriptor for [expectedGeneration].
     *
     * Before `detachFd()` this closes the descriptor Android assigned to the
     * tunnel, which immediately removes `tun0` and the status-bar VPN key.
     * After `detachFd()` the PFD wrapper is invalid and Rust owns the kernel fd;
     * [stopEngine]/[stopVpnAndService] closes that one. Passing a generation
     * prevents a stale stop from closing a descriptor a newer start published.
     */
    private fun closeTunInterface(expectedGeneration: Long? = null) {
        synchronized(lifecycleLock) {
            if (expectedGeneration != null && tunGeneration != expectedGeneration) return
            runCatching { tunInterface?.close() }
            tunInterface = null
            tunGeneration = -1L
        }
    }

    /** Close a descriptor that is still owned by this `connect()` attempt. */
    private fun closeTrackedTun(descriptor: ParcelFileDescriptor) {
        synchronized(lifecycleLock) {
            runCatching { descriptor.close() }
            if (tunInterface === descriptor) {
                tunInterface = null
                tunGeneration = -1L
            }
        }
    }

    /**
     * Create the one TUN interface this service may own.
     *
     * Runs under [lifecycleLock] so a consent-result duplicate or a stop can
     * never race [VpnService.Builder.establish]: the returned descriptor is
     * published only when [token] is still current, otherwise it is closed
     * immediately instead of leaking a kernel `tun0` or stealing the key.
     */
    private fun establishSingleFlight(
        builder: VpnService.Builder,
        token: Long,
    ): ParcelFileDescriptor? = synchronized(lifecycleLock) {
        // A stop/replacement already owns teardown; never open a new tun.
        if (stopping || token != generation.get()) return@synchronized null
        // Android only shows one VPN key per app: close the previous
        // descriptor before establishing its replacement.
        closeTunInterface()
        val descriptor = try {
            builder.establish()
        } catch (error: Exception) {
            NetRustState.log(
                "error",
                "VPN",
                "VpnService.Builder.establish() failed: " + describeThrowable(error),
            )
            null
        }
        if (descriptor == null) {
            null
        } else if (stopping || token != generation.get()) {
            // Defensive: a stop or newer start that landed while establish()
            // was running must not leave an untracked descriptor behind.
            runCatching { descriptor.close() }
            null
        } else {
            tunInterface = descriptor
            tunGeneration = token
            descriptor
        }
    }

    /**
     * True while callbacks belong to the session this service currently owns.
     *
     * A stopping or replaced session must never write [NetRustState] again:
     * otherwise a late `connected`/`connecting` event can resurrect the UI to
     * "Connected" after the tunnel is already gone.
     */
    private fun isLiveCallback(): Boolean =
        generation.get() > 0L &&
            !stopping &&
            (isRunning || engineStarted || connectJob?.isActive == true ||
                reconnectJob?.isActive == true)

    override fun onDestroy() {
        LifecycleDiag.record(
            this,
            "service",
            "ServiceOnDestroy",
            "Android is destroying NetRustVpnService",
            currentSessionId,
        )
        commandEpoch.incrementAndGet()
        commandJob?.cancel()
        synchronized(lifecycleLock) {
            generation.incrementAndGet()
            stopping = true
            isRunning = false
            closeTunInterface()
            NetRustState.reset()
        }
        unregisterNetworkCallback()
        networkJob?.cancel()
        networkJob = null
        networkWaitJob?.cancel()
        networkWaitJob = null
        releaseSessionLocks()
        reconnectJob?.cancel()
        connectJob?.cancel()
        // The test network outlives this Service object otherwise, leaving a
        // dead upstream on the tethering stack after the VPN key disappears.
        stopHotspotBridgeDetached()
        stopMeter()
        NetRustTileService.requestTileRefresh(this)
        runCatching { stopForeground(Service.STOP_FOREGROUND_REMOVE) }
        runCatching {
            NotificationManagerCompat.from(this).cancel(NOTIFICATION_ID)
        }
        // Do not keep profile/routing JSON (which contains credentials) alive
        // with a destroyed Service instance.
        lastProfileJson = ""
        lastProfileName = ""
        lastRoutingJson = ""
        lastLanUsername = ""
        lastLanPassword = ""
        lastBypassPackages = emptySet()
        lastConfigHash = ""
        lastProfileHash = ""
        lastRoutingHash = ""
        lastSettingsHash = ""
        activeNetworkHandle = 0L
        currentSessionId = 0L
        waitingForNetworkReason = null
        bootInitiatedStart = false
        // Clear the callback delegate eagerly; Rust/JNA must never pin a
        // destroyed service (it holds only a WeakReference already).
        EngineHolder.detach(this)
        hideForegroundNotification()
        // Never join a native teardown on the main thread. The service is
        // already destroyed; `stopVpn` is idempotent and runs on its own short
        // worker so a wedged socket cannot hang ActivityManager.
        EngineHolder.active()?.let { engine ->
            Thread(
                {
                    runCatching { engine.stopVpnWithReason("ServiceOnDestroy") }
                },
                "netrust-service-destroy",
            ).start()
        }
        scope.cancel()
        // The service is already being destroyed; this only makes the intent
        // explicit if a start raced destruction and revived the instance.
        stopSelf()
        super.onDestroy()
    }

    override fun onLifecycle(scope: String, reason: String, detail: String) {
        if (!isLiveCallback()) return
        LifecycleDiag.record(
            this,
            "engine:$scope",
            reason,
            detail,
            currentSessionId,
        )
        if (reason != "WakeClockJumpIgnored" && reason != "NetworkCallbackIgnored") {
            NetRustState.log("info", "VPN", "Lifecycle $reason: ${detail.take(160)}")
        }
        when (reason) {
            "ProfileSwitching" -> {
                // The shared switching target was set by the UI before the
                // FFI request; show it immediately in the ongoing shade entry.
                updateNotification(force = true)
            }
            "ProfileSwitched" -> {
                val target = NetRustState.switchingProfile.value
                NetRustState.completeProfileSwitch(target?.id, target?.name)
                if (target != null) {
                    lastProfileId = target.id
                    lastProfileName = target.name
                    runCatching {
                        ProfileStore.all(this@NetRustVpnService)
                            .firstOrNull { it.id == target.id }
                            ?.let { lastProfileJson = it.json }
                    }
                    ProfileStore.markConnected(this@NetRustVpnService, target.id)
                    NetRustState.setActiveProfile(target.id)
                }
                updateNotification(force = true)
            }
            "ProfileSwitchFailed" -> {
                val target = NetRustState.switchingProfile.value
                NetRustState.failProfileSwitch(target?.id)
                updateNotification(
                    overrideText = PROFILE_SWITCH_FAILURE_MESSAGE,
                    force = true,
                )
            }
        }
    }

    // --- AndroidVpnHost -----------------------------------------------------

    /** Called by netrust-core for every outbound socket it dials. */
    override fun protectFd(fd: Int): Boolean = protect(fd)

    /**
     * Best-effort physical-network binding after protect(fd). On dual-SIM /
     * VoLTE handoffs protect() alone can leave a socket on an interface with
     * no route; bindSocket pins it to the live non-VPN network.
     */
    override fun bindFd(fd: Int): Boolean {
        val network = activePhysicalNetwork ?: return false
        return runCatching {
            // fromFd(fd) duplicates the raw descriptor. Closing the PFD with
            // use() closes only that duplicate; netrust-core's original fd
            // remains open and bound to activePhysicalNetwork.
            ParcelFileDescriptor.fromFd(fd).use { descriptor ->
                network.bindSocket(descriptor.fileDescriptor)
            }
            true
        }.getOrDefault(false)
    }

    /**
     * Resolve the tunnel server through the active physical network's DNS
     * configuration before the engine falls back to public-resolver UDP.
     * Called from a Rust worker thread; Android's resolver is blocking.
     */
    override fun resolveIpv4(host: String): List<String> {
        val manager = getSystemService(ConnectivityManager::class.java)
        val network = activePhysicalNetwork ?: run {
            val active = manager?.activeNetwork
            if (active != null &&
                isUsablePhysicalNetwork(manager?.getNetworkCapabilities(active))
            ) {
                activePhysicalNetwork = active
                active
            } else {
                null
            }
        } ?: return emptyList()
        return runCatching {
            network.getAllByName(host)
                .filterIsInstance<Inet4Address>()
                .mapNotNull { it.hostAddress }
                .distinct()
        }.getOrDefault(emptyList())
    }

    override fun onLog(level: String, tag: String, message: String) {
        // Drop logs from a stopping or replaced session so teardown messages
        // cannot outlive the reset or feed the reconnect loop.
        synchronized(lifecycleLock) {
            if (!isLiveCallback()) return
            NetRustState.log(level, tag, message)
            // Remember fatal engine errors so the reconnect loop can give up.
            if (level == "error" && FATAL_LOG_MARKERS.any { message.contains(it, ignoreCase = true) }) {
                fatalError = true
            }
        }
    }

    override fun onStats(bytesUp: ULong, bytesDown: ULong, state: String) {
        // The stop path already told the UI "disconnected". Late callbacks from
        // the session being torn down must not flip it back to "connected" or
        // restart the reconnect loop while the service is leaving. Re-check
        // under [lifecycleLock] so a stop that lands right now still wins.
        if (!isLiveCallback()) return
        // A non-connected event ends the live meter immediately. The engine
        // callback can race the meter coroutine, so stop it before publishing
        // the new state instead of after.
        if (state != "connected") stopMeter()
        val accepted = synchronized(lifecycleLock) {
            if (!isLiveCallback()) {
                false
            } else {
                NetRustState.stats(bytesUp, bytesDown, state)
                if (state == "connected") isRunning = true
                true
            }
        }
        if (!accepted) return
        when (state) {
            "connected" -> {
                reconnectAttempts = 0
                if (bootInitiatedStart) {
                    val elapsed = SystemClock.elapsedRealtime()
                    if (BootTiming.onConnected(elapsed)) {
                        LifecycleDiag.record(
                            this,
                            "boot",
                            "BootConnected",
                            BootTiming.detail(elapsed),
                            currentSessionId,
                        )
                        LifecycleDiag.record(
                            this,
                            "boot",
                            BootPhasePolicy.PHASE_CONNECTED,
                            BootPhasePolicy.phaseDetail(
                                BootPhasePolicy.PHASE_CONNECTED,
                                elapsed,
                                BootTiming.receiverTimestampMs(),
                            ),
                            currentSessionId,
                        )
                    }
                }
                if (meterJob?.isActive != true && !stopping) {
                    startMeter(generation.get())
                }
                updateNotification()
                NetRustTileService.requestTileRefresh(this)
            }
            "reconnecting" -> {
                // The Rust supervisor is rebuilding only the upstream
                // transport; keep the VpnService, TUN descriptor, wake lock,
                // and shared state owned by this service.
                updateNotification("Rebuilding the upstream session…")
                NetRustTileService.requestTileRefresh(this)
            }
            "error" -> {
                // A reconnect job already owns this failure. A repeated terminal
                // callback must not enter the "give up" branch below and stop
                // the service while that reconnect is still pending.
                if (reconnectJob?.isActive == true) return
                isRunning = false
                releaseSessionLocks()
                // Stop trusting this session's callbacks immediately: a late
                // "connected" from the dying engine must not republish the
                // tunnel before the reconnect loop replaces it.
                engineStarted = false
                // The secondary bridge points at a listener that is going
                // away; the reconnect path starts a fresh one on success.
                stopHotspotBridge()
                // Stop the launch coroutine before it can report "connected"
                // after the engine has already failed.
                connectJob?.cancel()
                if (autoReconnect && !stopping && !fatalError &&
                    reconnectAttempts < MAX_RECONNECT_ATTEMPTS &&
                    lastProfileJson.isNotBlank() && reconnectJob?.isActive != true
                ) {
                    reconnectAttempts += 1
                    val delayMs = reconnectDelayMs(reconnectAttempts)
                    val nextSessionId = LifecycleDiag.nextSessionId(this)
                    currentSessionId = nextSessionId
                    LifecycleDiag.record(
                        this,
                        "service",
                        "UpstreamError",
                        "engine error callback; reconnect attempt " +
                            "$reconnectAttempts/$MAX_RECONNECT_ATTEMPTS " +
                            "in ${delayMs / 1000}s",
                        nextSessionId,
                    )
                    NetRustState.log(
                        "warn",
                        "VPN",
                        "Engine stopped; reconnect attempt " +
                            "$reconnectAttempts/$MAX_RECONNECT_ATTEMPTS in ${delayMs / 1000}s.",
                    )
                    NetRustState.stats(0uL, 0uL, "connecting")
                    updateNotification("Reconnecting…")
                    val token = generation.get()
                    reconnectJob = scope.launch {
                        engineMutex.withLock {
                            if (token == generation.get()) {
                                stopEngine("UpstreamError")
                            }
                        }
                        delay(delayMs)
                        if (!stopping && token == generation.get()) {
                            connect(
                                token,
                                lastProfileJson,
                                lastRoutingJson,
                                lastIpv6Block,
                                lastBlockQuic,
                                SettingsStore.load(this@NetRustVpnService),
                                "UpstreamError",
                                nextSessionId,
                                networkTracker.currentHandle() ?: activeNetworkHandle,
                                "error_reconnect_attempt_$reconnectAttempts",
                            )
                        }
                    }
                } else {
                    val detail = if (fatalError) {
                        "A configuration or authentication error stopped the tunnel"
                    } else {
                        "The tunnel stopped unexpectedly"
                    }
                    updateNotification(detail)
                    val token = generation.get()
                    scope.launch {
                        delay(1500)
                        // A newer start may have revived the service meanwhile;
                        // never tear down a session this error did not own.
                        if (token != generation.get() || isRunning) return@launch
                        // Reuse the full stop path so the TUN descriptor,
                        // notification, tile, and service lifetime are all
                        // released by one serialized transition.
                        stopVpnAndService("UpstreamError", detail)
                    }
                }
            }
            "disconnected" -> {
                isRunning = false
                releaseSessionLocks()
                NetRustState.setActiveProfile(null)
                updateNotification()
                NetRustTileService.requestTileRefresh(this)
            }
            else -> updateNotification()
        }
    }

    /** Boot retries ramp 1s -> 2s -> 4s; normal sessions keep the longer cap. */
    private fun reconnectDelayMs(attempt: Int): Long =
        BootReconnectBackoff.delayMs(attempt, bootInitiatedStart)

    // --- Notification -------------------------------------------------------

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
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
    private fun updateNotification(
        overrideText: String? = null,
        speedUpdate: Boolean = false,
        allowWhileStopping: Boolean = false,
        force: Boolean = false,
    ) {
        val snapshot = NetRustState.snapshot.value
        // A late meter tick must never resurrect the shade entry after the
        // service has removed it. Explicit error text is allowed through so the
        // user sees why the tunnel is about to disappear.
        if (speedUpdate && (stopping || !isRunning || snapshot.state != "connected")) return
        if (stopping && !allowWhileStopping) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val now = SystemClock.elapsedRealtime()
        if (!force && !speedUpdate && overrideText == null && now - lastNotificationAt < 1_000L) return
        lastNotificationAt = now
        val switching = NetRustState.switchingProfile.value
        val title = if (snapshot.state == "connected" && switching != null) {
            "NetRust · Switching"
        } else when (snapshot.state) {
            "connected" -> "NetRust · Connected"
            "connecting" -> "NetRust · Connecting"
            "reconnecting" -> "NetRust · Reconnecting"
            "disconnecting" -> "NetRust · Disconnecting"
            "error" -> "NetRust · Error"
            else -> "NetRust · Disconnected"
        }
        val detail = overrideText ?: when {
            snapshot.state == "connected" && switching != null ->
                "Switching to ${sanitizeDisplayName(switching.name)}…"
            snapshot.state == "connected" -> connectedDetail()
            else -> when (snapshot.state) {
            "connecting" -> "Starting the tunnel"
            "reconnecting" -> "Rebuilding the upstream session"
            "disconnecting" -> "Closing the tunnel"
            "error" -> "The tunnel stopped unexpectedly"
            else -> "No active tunnel"
            }
        }
        runCatching {
            NotificationManagerCompat.from(this).notify(
                NOTIFICATION_ID,
                buildNotification(title, detail),
            )
        }
    }

    /** Server, live rates, and monotonic session uptime for the shade. */
    private fun connectedDetail(): String {
        val snapshot = NetRustState.snapshot.value
        val server = sanitizeDisplayName(lastProfileName).ifBlank { "Active server" }
        val duration = formatSessionDuration(snapshot.sessionUptimeSeconds())
        return "$server · ↓ ${humanRate(snapshot.downloadBytesPerSecond)}" +
            " · ↑ ${humanRate(snapshot.uploadBytesPerSecond)} · $duration"
    }

    private fun buildNotification(title: String, detail: String): Notification {
        // Explicit, immutable intents with distinct request codes: the stop
        // action survives service recreation and can never collide with the
        // content intent. Both CONNECTING (Cancel) and CONNECTED (Disconnect)
        // land on the same serialized ACTION_STOP teardown.
        val disconnect = PendingIntent.getService(
            this,
            NOTIFICATION_STOP_REQUEST,
            stopIntent(this),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val open = PendingIntent.getActivity(
            this,
            NOTIFICATION_OPEN_REQUEST,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val actionLabel = if (NetRustState.snapshot.value.state == "connected") {
            getString(R.string.notification_disconnect)
        } else {
            getString(R.string.notification_cancel)
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_vpn)
            .setContentTitle(title)
            .setContentText(detail)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .addAction(0, actionLabel, disconnect)
            .build()
    }
}
