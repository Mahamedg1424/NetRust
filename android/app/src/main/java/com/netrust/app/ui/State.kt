package com.netrust.app.ui

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONArray
import org.json.JSONObject
import uniffi.netrust_ffi.AndroidVpnHost
import uniffi.netrust_ffi.NetRustEngine
import java.util.Locale

/** Connection snapshot shared by the service, the tile, and Compose. */
data class VpnSnapshot(
    val state: String = "disconnected",
    val bytesUp: Long = 0L,
    val bytesDown: Long = 0L,
) {
    val connected: Boolean get() = state == "connected"
    val busy: Boolean get() = state == "connecting"
    val failed: Boolean get() = state == "error"
}

/** Process-wide observable state. Rust callbacks write; Compose collects. */
object NetRustState {
    private val _snapshot = MutableStateFlow(VpnSnapshot())
    val snapshot: StateFlow<VpnSnapshot> = _snapshot.asStateFlow()

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs.asStateFlow()

    fun stats(bytesUp: ULong, bytesDown: ULong, state: String) {
        _snapshot.value = VpnSnapshot(
            state = state,
            bytesUp = bytesUp.toLong(),
            bytesDown = bytesDown.toLong(),
        )
    }

    fun log(level: String, tag: String, message: String) {
        // Messages come from netrust-core, which never logs credentials.
        val line = "${level.uppercase(Locale.US)} $tag: $message"
        _logs.update { previous -> (previous + line).takeLast(150) }
    }

    fun reset() {
        _snapshot.value = VpnSnapshot()
    }
}

/** Turn any throwable (including JNA [Error]s) into one readable line. */
fun describeThrowable(error: Throwable): String {
    val parts = generateSequence(error) { it.cause }
        .take(4)
        .map { cause ->
            val message = cause.message?.trim().orEmpty()
            if (message.isEmpty()) cause.javaClass.name else "${cause.javaClass.name}: $message"
        }
        .distinct()
        .toList()
    return parts.joinToString(" <- ")
}

/**
 * Owns the single [NetRustEngine] of this process.
 *
 * `netrust-core` installs one process-wide socket protector, so hosts must not
 * create more than one engine. Callbacks are forwarded to the currently
 * attached [AndroidVpnHost] (the foreground service); without an attachment the
 * engine still runs and only the UI state/logs are updated.
 */
object EngineHolder {
    private const val TAG = "NetRustEngine"

    @Volatile
    private var instance: NetRustEngine? = null

    @Volatile
    private var loadFailure: Throwable? = null

    private object ForwardingHost : AndroidVpnHost {
        @Volatile
        var delegate: AndroidVpnHost? = null

        override fun protectFd(fd: Int): Boolean {
            // No established VPN means the socket needs no protection.
            return delegate?.protectFd(fd) ?: true
        }

        override fun onLog(level: String, tag: String, message: String) {
            val host = delegate
            if (host != null) host.onLog(level, tag, message) else NetRustState.log(level, tag, message)
        }

        override fun onStats(bytesUp: ULong, bytesDown: ULong, state: String) {
            val host = delegate
            if (host != null) host.onStats(bytesUp, bytesDown, state) else NetRustState.stats(bytesUp, bytesDown, state)
        }
    }

    fun engine(): NetRustEngine {
        instance?.let { return it }
        return synchronized(this) {
            instance?.let { return it }
            loadFailure?.let { failure ->
                throw IllegalStateException(
                    "NetRust native engine unavailable: ${describeThrowable(failure)}",
                    failure,
                )
            }
            try {
                // `netrust_ffi` depends on the NDK C++ runtime because of
                // BoringSSL. Preload it so a missing/mismatched library fails
                // with a clear message instead of a bare dlopen error.
                try {
                    System.loadLibrary("c++_shared")
                } catch (error: Throwable) {
                    Log.w(TAG, "libc++_shared.so preload failed: ${describeThrowable(error)}")
                }
                System.loadLibrary("netrust_ffi")
                NetRustEngine(ForwardingHost).also { instance = it }
            } catch (error: Throwable) {
                loadFailure = error
                val detail = "NetRust native engine unavailable: ${describeThrowable(error)}"
                Log.e(TAG, detail, error)
                throw IllegalStateException(detail, error)
            }
        }
    }

    fun active(): NetRustEngine? = instance

    fun attach(host: AndroidVpnHost) {
        ForwardingHost.delegate = host
    }

    fun detach(host: AndroidVpnHost) {
        if (ForwardingHost.delegate === host) {
            ForwardingHost.delegate = null
        }
    }
}

/** One imported profile. [json] is the normalized UniFFI profile JSON. */
data class SavedProfile(
    val id: Long,
    val name: String,
    val json: String,
    val latencyMs: Int? = null,
)

/** Persistent profile list; credentials stay in app-private storage. */
object ProfileStore {
    private const val PREFS = "netrust_profiles"
    private const val KEY_PROFILES = "profiles"
    private const val KEY_SELECTED = "selected"

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    @Synchronized
    fun all(context: Context): List<SavedProfile> {
        val raw = prefs(context).getString(KEY_PROFILES, null) ?: return emptyList()
        return runCatching {
            val array = JSONArray(raw)
            buildList {
                for (index in 0 until array.length()) {
                    val item = array.getJSONObject(index)
                    add(
                        SavedProfile(
                            id = item.getLong("id"),
                            name = item.optString("name", "Profile"),
                            json = item.getString("json"),
                            latencyMs = if (item.has("latency")) item.getInt("latency") else null,
                        ),
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    @Synchronized
    private fun write(context: Context, profiles: List<SavedProfile>) {
        val array = JSONArray()
        profiles.forEach { profile ->
            array.put(
                JSONObject()
                    .put("id", profile.id)
                    .put("name", profile.name)
                    .put("json", profile.json)
                    .apply { profile.latencyMs?.let { put("latency", it) } },
            )
        }
        prefs(context).edit().putString(KEY_PROFILES, array.toString()).apply()
    }

    @Synchronized
    fun add(context: Context, profileJson: String): SavedProfile {
        val parsed = JSONObject(profileJson)
        val name = parsed.optString("name").trim().ifEmpty {
            val address = parsed.optString("address")
            if (address.isEmpty()) "Imported profile" else address
        }
        val profile = SavedProfile(
            id = System.currentTimeMillis(),
            name = name,
            json = profileJson,
        )
        val profiles = all(context) + profile
        write(context, profiles)
        select(context, profile.id)
        return profile
    }

    @Synchronized
    fun remove(context: Context, id: Long) {
        write(context, all(context).filterNot { it.id == id })
        if (prefs(context).getLong(KEY_SELECTED, -1L) == id) {
            prefs(context).edit().remove(KEY_SELECTED).apply()
        }
    }

    @Synchronized
    fun select(context: Context, id: Long) {
        prefs(context).edit().putLong(KEY_SELECTED, id).apply()
    }

    @Synchronized
    fun setLatency(context: Context, id: Long, latencyMs: Int?) {
        write(context, all(context).map { if (it.id == id) it.copy(latencyMs = latencyMs) else it })
    }

    fun selected(context: Context): SavedProfile? {
        val id = prefs(context).getLong(KEY_SELECTED, -1L)
        return all(context).firstOrNull { it.id == id } ?: all(context).firstOrNull()
    }

    fun selectedJson(context: Context): String? = selected(context)?.json
}

/** Default outbound strategy plus the ordered rule list. */
data class RouteRule(
    val id: Long,
    val enabled: Boolean,
    val name: String,
    val matchType: String,
    val pattern: String,
    val action: String,
)

data class RoutingPolicy(
    val defaultAction: String = "proxy_auto",
    val rules: List<RouteRule> = emptyList(),
) {
    fun toJson(): String {
        val array = JSONArray()
        rules.forEach { rule ->
            array.put(
                JSONObject()
                    .put("id", rule.id)
                    .put("enabled", rule.enabled)
                    .put("name", rule.name)
                    .put("match_type", rule.matchType)
                    .put("pattern", rule.pattern)
                    .put("action", rule.action),
            )
        }
        return JSONObject()
            .put("default_action", defaultAction)
            .put("rules", array)
            .toString()
    }

    fun nextRuleId(): Long = (rules.maxOfOrNull { it.id } ?: 0L) + 1L

    companion object {
        fun fromJson(raw: String?): RoutingPolicy {
            if (raw.isNullOrBlank()) return RoutingPolicy()
            return runCatching {
                val root = JSONObject(raw)
                val array = root.optJSONArray("rules") ?: JSONArray()
                val rules = buildList {
                    for (index in 0 until array.length()) {
                        val item = array.getJSONObject(index)
                        add(
                            RouteRule(
                                id = item.optLong("id", index + 1L),
                                enabled = item.optBoolean("enabled", true),
                                name = item.optString("name"),
                                matchType = item.optString("match_type", "domain_suffix"),
                                pattern = item.optString("pattern"),
                                action = item.optString("action", "proxy_auto"),
                            ),
                        )
                    }
                }
                RoutingPolicy(
                    defaultAction = root.optString("default_action", "proxy_auto"),
                    rules = rules,
                )
            }.getOrDefault(RoutingPolicy())
        }
    }
}

/** Routing policy and TUN toggles persisted for the next service start. */
data class RoutingSettings(
    val policy: RoutingPolicy = RoutingPolicy(),
    val blockIpv6: Boolean = true,
    val blockQuic: Boolean = false,
)

object RoutingStore {
    private const val PREFS = "netrust_routing"
    private const val KEY_POLICY = "policy"
    private const val KEY_IPV6 = "block_ipv6"
    private const val KEY_QUIC = "block_quic"

    fun load(context: Context): RoutingSettings {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return RoutingSettings(
            policy = RoutingPolicy.fromJson(prefs.getString(KEY_POLICY, null)),
            blockIpv6 = prefs.getBoolean(KEY_IPV6, true),
            blockQuic = prefs.getBoolean(KEY_QUIC, false),
        )
    }

    fun save(context: Context, settings: RoutingSettings) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_POLICY, settings.policy.toJson())
            .putBoolean(KEY_IPV6, settings.blockIpv6)
            .putBoolean(KEY_QUIC, settings.blockQuic)
            .apply()
    }

    fun savePolicy(context: Context, policy: RoutingPolicy) {
        save(context, load(context).copy(policy = policy))
    }
}

/** User-facing labels for the engine's routing vocabulary. */
fun actionLabel(action: String): String = when (action) {
    "proxy_auto" -> "Auto (tunnel)"
    "proxy_ipv4_only" -> "Force IPv4"
    "proxy_ipv6_only" -> "Force IPv6"
    "direct" -> "Direct"
    "block" -> "Block"
    else -> action
}

fun matchLabel(matchType: String): String = when (matchType) {
    "domain_suffix" -> "Domain suffix"
    "domain_exact" -> "Exact domain"
    "domain_keyword" -> "Domain keyword"
    "ip_cidr" -> "IP / CIDR"
    else -> matchType
}

/** Compact byte and rate formatting for counters and notifications. */
fun humanBytes(value: Long): String {
    if (value < 1024) return "$value B"
    val units = listOf("KB", "MB", "GB", "TB")
    var scaled = value.toDouble()
    var unit = -1
    while (scaled >= 1024.0 && unit < units.lastIndex) {
        scaled /= 1024.0
        unit++
    }
    return String.format(Locale.US, "%.1f %s", scaled, units[unit])
}

fun humanRate(bytesPerSecond: Long): String = "${humanBytes(bytesPerSecond.coerceAtLeast(0L))}/s"
