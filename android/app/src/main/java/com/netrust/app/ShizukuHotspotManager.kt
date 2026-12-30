package com.netrust.app

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkAddress
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.annotation.RequiresApi
import com.netrust.app.ui.EngineHolder
import com.netrust.app.ui.NetRustState
import rikka.shizuku.Shizuku
import rikka.shizuku.ShizukuBinderWrapper
import rikka.shizuku.SystemServiceHelper
import java.net.InetAddress

/**
 * Creates Android's hidden test TUN through Shizuku and attaches it to the
 * secondary Rust Direct L3 bridge bridge.
 *
 * Android's tethering stack accepts a network created by
 * `ITestNetworkManager` as a hotspot upstream. The binder returned by
 * `ServiceManager.getService("test_network")` is wrapped in
 * [ShizukuBinderWrapper], so every transaction runs in Shizuku's shell-UID
 * process even though this app has no privileged permission of its own.
 *
 * The class is intentionally independent of [NetRustVpnService]: the primary
 * VPN can stay connected while the hotspot bridge starts or stops.
 */
@RequiresApi(Build.VERSION_CODES.R)
object ShizukuHotspotManager {
    private const val TAG = "HOTSPOT"
    private const val TEST_TUN_ADDRESS = "10.215.173.1"
    private const val TEST_TUN_PREFIX = 30
    private const val AVAILABILITY_TIMEOUT_MS = 8_000L
    private const val AVAILABILITY_POLL_MS = 100L
    private const val TRANSPORT_TEST_FALLBACK = 7

    private val lock = Any()
    private var managerClass: Class<*>? = null
    private var manager: Any? = null
    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var testNetwork: Network? = null
    private var testPfd: ParcelFileDescriptor? = null
    private var lifetimeToken: Binder? = null
    private var interfaceName: String? = null

    @Volatile
    var isActive: Boolean = false
        private set

    /**
     * Build `testtun0`, register it as a test upstream, and hand its detached
     * descriptor to [com.netrust.app.ui.EngineHolder].
     *
     * [socksPort] must be the engine's live mixed-listener port. [primaryDns]
     * and [secondaryDns] are the Settings resolvers; Direct L3 bridge forwards
     * intercepted DNS-over-TCP to the primary and records the secondary.
     *
     * Throws [IllegalStateException] with a user-readable reason when the
     * Shizuku-compatible manager (Shizuku, Nightzuku, Sui, or a fork) is
     * unavailable or the platform rejects the test network.
     */
    fun start(context: Context, socksPort: Int, primaryDns: String, secondaryDns: String) {
        synchronized(lock) {
            if (isActive) return
            check(Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                "Shizuku hotspot requires Android 11 or newer"
            }
            check(Shizuku.pingBinder()) {
                "Shizuku / Nightzuku service is stopped. Start it, then try again."
            }
            check(
                Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED,
            ) {
                "Shizuku / Nightzuku permission is required for the hotspot bridge."
            }

            val app = context.applicationContext
            val cm = app.getSystemService(ConnectivityManager::class.java)
                ?: error("ConnectivityManager is unavailable")
            val testBinder = SystemServiceHelper.getSystemService("test_network")
                ?: error("This Android build does not expose the test_network service")
            val wrapped = ShizukuBinderWrapper(testBinder)
            val itnmClass = Class.forName("android.net.ITestNetworkManager")
            val stubClass = Class.forName("android.net.ITestNetworkManager\$Stub")
            val proxy = stubClass
                .getMethod("asInterface", IBinder::class.java)
                .invoke(null, wrapped)
            val tnmClass = Class.forName("android.net.TestNetworkManager")
            val testManager = tnmClass
                .getDeclaredConstructor(itnmClass)
                .apply { isAccessible = true }
                .newInstance(proxy)

            val tun = try {
                val address = buildLinkAddress(TEST_TUN_ADDRESS, TEST_TUN_PREFIX)
                val addresses = java.lang.reflect.Array.newInstance(
                    LinkAddress::class.java,
                    1,
                )
                java.lang.reflect.Array.set(addresses, 0, address)
                val create = tnmClass.getMethod("createTunInterface", addresses.javaClass)
                create.invoke(testManager, addresses)
                    ?: error("createTunInterface returned no interface")
            } catch (error: Throwable) {
                throw IllegalStateException(
                    "Android refused to create testtun0: ${describe(error)}",
                    error,
                )
            }

            val name = try {
                tun.javaClass.getMethod("getInterfaceName").invoke(tun) as String
            } catch (error: Throwable) {
                throw IllegalStateException(
                    "testtun0 has no interface name: ${describe(error)}",
                    error,
                )
            }
            val descriptor = try {
                tun.javaClass.getMethod("getFileDescriptor").invoke(tun) as ParcelFileDescriptor
            } catch (error: Throwable) {
                throw IllegalStateException(
                    "testtun0 has no descriptor: ${describe(error)}",
                    error,
                )
            }

            managerClass = tnmClass
            manager = testManager
            connectivityManager = cm
            interfaceName = name
            // Own the descriptor before setup so any later failure closes it.
            testPfd = descriptor

            try {
                // Register before setup so the availability callback cannot
                // miss a network that becomes ready immediately.
                val transportTest = runCatching {
                    NetworkCapabilities::class.java.getField("TRANSPORT_TEST").getInt(null)
                }.getOrDefault(TRANSPORT_TEST_FALLBACK)
                val request = NetworkRequest.Builder()
                    .addTransportType(transportTest)
                    .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                val callback = object : ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(network: Network) {
                        if (cm.getLinkProperties(network)?.interfaceName == name) {
                            testNetwork = network
                        }
                    }

                    override fun onLost(network: Network) {
                        if (testNetwork == network) testNetwork = null
                    }
                }
                networkCallback = callback
                cm.registerNetworkCallback(request, callback)

                val token = Binder()
                lifetimeToken = token
                // The two-argument overload passes null LinkProperties, which
                // leaves the test network without DNS servers for the
                // tethering stack to advertise. Supply the Settings resolvers
                // through the LinkProperties overload instead.
                val linkProperties = LinkProperties()
                linkProperties.interfaceName = name
                // `addDnsServer` is a SystemApi method, so it is absent from
                // the public SDK stubs and must be invoked reflectively.
                val addDnsServer = runCatching {
                    LinkProperties::class.java.getMethod(
                        "addDnsServer",
                        InetAddress::class.java,
                    )
                }.getOrNull()
                if (addDnsServer != null) {
                    listOf(primaryDns, secondaryDns)
                        .map { it.trim() }
                        .filter { it.isNotEmpty() }
                        .forEach { resolver ->
                            runCatching {
                                addDnsServer.invoke(
                                    linkProperties,
                                    InetAddress.getByName(resolver),
                                )
                            }
                        }
                }
                tnmClass
                    .getMethod(
                        "setupTestNetwork",
                        LinkProperties::class.java,
                        java.lang.Boolean.TYPE,
                        IBinder::class.java,
                    )
                    .invoke(testManager, linkProperties, true, token)

                waitForNetwork(cm, name)
                val engine = EngineHolder.engine()
                val fd = descriptor.detachFd()
                testPfd = null
                engine.startHotspotTun(fd, socksPort.toUShort(), primaryDns, secondaryDns)
                isActive = true
                NetRustState.publishHotspot(
                    true,
                    "Hotspot Bridge: Active (No Proxy)",
                )
                NetRustState.log(
                    "info",
                    TAG,
                    "Shizuku test network $name is the hotspot upstream; " +
                        "traffic is bridged through the VPN.",
                )
            } catch (error: Throwable) {
                NetRustState.log("error", TAG, "Hotspot bridge failed: ${describe(error)}")
                stopLocked()
                throw if (error is IllegalStateException) {
                    error
                } else {
                    IllegalStateException("Hotspot bridge failed: ${describe(error)}", error)
                }
            }
        }
    }

    /** Stop the bridge, tear down the test network, and release every handle. */
    fun stop() {
        synchronized(lock) {
            if (manager == null && networkCallback == null && testPfd == null && !isActive) {
                return
            }
            stopLocked()
        }
    }

    private fun stopLocked() {
        runCatching { EngineHolder.active()?.stopHotspotTun() }
        isActive = false

        networkCallback?.let { callback ->
            runCatching { connectivityManager?.unregisterNetworkCallback(callback) }
        }
        networkCallback = null

        val testManager = manager
        val classRef = managerClass
        val network = testNetwork ?: interfaceName?.let { iface ->
            connectivityManager?.allNetworks?.firstOrNull { candidate ->
                connectivityManager?.getLinkProperties(candidate)?.interfaceName == iface
            }
        }
        if (network != null && testManager != null && classRef != null) {
            runCatching {
                classRef
                    .getMethod("teardownTestNetwork", Network::class.java)
                    .invoke(testManager, network)
            }
        }
        testNetwork = null

        runCatching { testPfd?.close() }
        testPfd = null
        manager = null
        managerClass = null
        connectivityManager = null
        lifetimeToken = null
        interfaceName = null
        NetRustState.publishHotspot(false)
    }

    private fun waitForNetwork(cm: ConnectivityManager, name: String) {
        val deadline = SystemClock.elapsedRealtime() + AVAILABILITY_TIMEOUT_MS
        while (SystemClock.elapsedRealtime() < deadline) {
            if (testNetwork != null) return
            val found = cm.allNetworks.firstOrNull { candidate ->
                cm.getLinkProperties(candidate)?.interfaceName == name
            }
            if (found != null) {
                testNetwork = found
                return
            }
            Thread.sleep(AVAILABILITY_POLL_MS)
        }
        error("test network $name did not become available")
    }

    @SuppressLint("PrivateApi", "DiscouragedPrivateApi")
    private fun buildLinkAddress(address: String, prefixLength: Int): LinkAddress {
        val constructor = LinkAddress::class.java.getDeclaredConstructor(
            InetAddress::class.java,
            java.lang.Integer.TYPE,
        )
        constructor.isAccessible = true
        return constructor.newInstance(InetAddress.getByName(address), prefixLength)
    }

    private fun describe(error: Throwable): String {
        val cause = generateSequence(error) { it.cause }.last()
        val message = cause.message?.trim().orEmpty()
        return if (message.isEmpty()) cause.javaClass.simpleName else message
    }
}
