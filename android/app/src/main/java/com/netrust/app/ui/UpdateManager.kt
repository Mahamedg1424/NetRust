package com.netrust.app.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import com.netrust.app.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import uniffi.netrust_ffi.DownloadProgress
import uniffi.netrust_ffi.UpdateCheck
import uniffi.netrust_ffi.checkForUpdateChannel
import uniffi.netrust_ffi.downloadVerifiedUpdateWithProgress
import uniffi.netrust_ffi.githubReleasesUrl
import uniffi.netrust_ffi.githubRepoUrl
import uniffi.netrust_ffi.telegramChannelUrl
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/**
 * State of the in-app APK update flow.
 *
 * Stable and nightly channels share this state. Background checks are
 * throttled to once per six hours; manual checks and explicit channel toggles
 * always bypass the throttle. Downloads never touch the VPN tunnel.
 */
data class UpdateUiState(
    val checking: Boolean = false,
    val checked: Boolean = false,
    val available: Boolean = false,
    val latestVersion: String = "",
    val latestVersionCode: Long = 0L,
    val changelog: String = "",
    val mandatory: Boolean = false,
    val downloadUrl: String = "",
    val sha256: String = "",
    val channel: String = "stable",
    val statusMessage: String = "",
    val releaseUrl: String = "",
    val progress: Int? = null,
    val downloadedBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val readyPath: String? = null,
    val error: String? = null,
    val dialogVisible: Boolean = false,
    val bannerDismissed: Boolean = false,
    val skippedVersion: String? = null,
    val receiveNightly: Boolean =
        !BuildConfig.LEGACY_EDITION && UpdatePolicy.defaultReceiveNightly(BuildConfig.VERSION_NAME),
) {
    val downloading: Boolean get() = progress != null
    val upToDate: Boolean
        get() = checked && !checking && !available && error == null && !statusMessage.startsWith("Skipped")
}

/** Process-wide Android updater backed by the Rust manifest/SHA-256 code. */
object UpdateManager {
    private const val PREFS = "netrust_update_prefs"
    private const val KEY_NIGHTLY_SET = "receive_nightly_set"
    private const val KEY_NIGHTLY = "receive_nightly"
    private const val KEY_SKIPPED = "skipped_version"
    private const val KEY_LAST_CHECK = "last_check_ms"

    private val _state = MutableStateFlow(UpdateUiState())
    val state: StateFlow<UpdateUiState> = _state.asStateFlow()

    private val autoCheckStarted = AtomicBoolean(false)
    private val cancelRequested = AtomicBoolean(false)
    @Volatile
    private var pendingInstallPath: String? = null
    @Volatile
    private var verifiedDigest: String? = null

    /** Official channel URL exposed by netrust-ffi. */
    fun telegramUrl(): String = runCatching { telegramChannelUrl() }.getOrDefault("")

    /** Public repository URL exposed by netrust-ffi. */
    fun repoUrl(): String = runCatching { githubRepoUrl() }
        .getOrDefault("https://github.com/Mahamedg1424/NetRust")

    /** Releases page used as a manual fallback on rate limits. */
    fun releasesUrl(): String = runCatching { githubReleasesUrl() }
        .getOrDefault("https://github.com/Mahamedg1424/NetRust/releases")

    /** Validate external links before handing them to the browser. */
    fun openExternal(context: Context, url: String): Boolean {
        val trimmed = url.trim()
        if (!trimmed.startsWith("https://") || trimmed != url || trimmed.length < 9) {
            return false
        }
        if (trimmed.any { it.isWhitespace() || it.isISOControl() } || trimmed.contains('\\')) {
            return false
        }
        val uri = runCatching { Uri.parse(trimmed) }.getOrNull() ?: return false
        if (uri.scheme != "https" || uri.host.isNullOrBlank() || uri.userInfo != null) {
            return false
        }
        if (uri.encodedAuthority?.contains('@') == true) {
            return false
        }
        val port = uri.port
        if (port != -1 && port != 443) {
            return false
        }
        return runCatching {
            val intent = Intent(Intent.ACTION_VIEW, uri)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
            true
        }.getOrDefault(false)
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun storedNightly(context: Context): Boolean? {
        val prefs = prefs(context)
        return if (prefs.getBoolean(KEY_NIGHTLY_SET, false)) {
            prefs.getBoolean(KEY_NIGHTLY, false)
        } else {
            null
        }
    }

    private fun effectiveNightly(context: Context): Boolean =
        !BuildConfig.LEGACY_EDITION &&
            UpdatePolicy.effectiveReceiveNightly(BuildConfig.VERSION_NAME, storedNightly(context))

    /** Restore persisted toggle, skipped version, and throttle timestamp. */
    fun restore(context: Context) {
        val prefs = prefs(context)
        val legacy = BuildConfig.LEGACY_EDITION
        _state.update {
            it.copy(
                receiveNightly = if (legacy) false else effectiveNightly(context),
                skippedVersion = prefs.getString(KEY_SKIPPED, null)?.takeIf(String::isNotBlank),
                statusMessage = if (legacy) {
                    UpdatePolicy.LEGACY_MANUAL_UPDATE_NOTE
                } else {
                    it.statusMessage
                },
            )
        }
    }

    /** Run the launch check at most once per process and once per six hours. */
    suspend fun ensureAutoCheck(context: Context) {
        restore(context)
        if (!UpdatePolicy.supportsInAppUpdates(BuildConfig.LEGACY_EDITION)) return
        if (!autoCheckStarted.compareAndSet(false, true)) return
        val lastCheck = prefs(context).getLong(KEY_LAST_CHECK, 0L)
        if (!UpdatePolicy.shouldAutoCheck(System.currentTimeMillis(), lastCheck)) {
            return
        }
        check(context, manual = false)
    }

    /**
     * Fetch manifests for the active channel and compare them with
     * BuildConfig.VERSION_NAME. Nightly mode asks netrust-core to compare
     * nightly.json against latest.json so a final stable release upgrades a
     * nightly installation without ever downgrading.
     */
    suspend fun check(context: Context, manual: Boolean = false) {
        if (!UpdatePolicy.supportsInAppUpdates(BuildConfig.LEGACY_EDITION)) {
            restore(context)
            return
        }
        if (_state.value.checking || _state.value.downloading) return
        val receiveNightly = when (
            UpdatePolicy.updateChannelFor(BuildConfig.LEGACY_EDITION, effectiveNightly(context))
        ) {
            "nightly" -> true
            "stable" -> false
            else -> {
                restore(context)
                return
            }
        }
        val skipped = prefs(context).getString(KEY_SKIPPED, null)
        _state.update {
            it.copy(
                checking = true,
                checked = false,
                error = null,
                available = false,
                progress = null,
                readyPath = null,
                bannerDismissed = false,
                receiveNightly = receiveNightly,
                skippedVersion = skipped,
            )
        }
        try {
            val target = UpdatePolicy.assetTargetForAbis(Build.SUPPORTED_ABIS.toList())
            val result: UpdateCheck = withContext(Dispatchers.IO) {
                checkForUpdateChannel(
                    BuildConfig.VERSION_NAME,
                    BuildConfig.VERSION_CODE.toULong(),
                    receiveNightly,
                    target,
                )
            }
            val offer = UpdatePolicy.shouldOfferUpdate(
                result.updateAvailable,
                result.latestVersion,
                skipped,
                manual,
            )
            val suppressed = result.updateAvailable && !offer
            val status = UpdatePolicy.statusForResult(
                result.updateAvailable,
                result.statusMessage,
                result.latestVersion,
                suppressed,
            )
            prefs(context).edit()
                .putLong(KEY_LAST_CHECK, System.currentTimeMillis())
                .apply()
            _state.update {
                it.copy(
                    checking = false,
                    checked = true,
                    available = offer,
                    latestVersion = result.latestVersion,
                    latestVersionCode = result.latestVersionCode.toLong(),
                    changelog = result.changelog,
                    mandatory = result.mandatory,
                    downloadUrl = result.downloadUrl,
                    sha256 = result.sha256,
                    channel = result.channel,
                    statusMessage = status,
                    releaseUrl = result.releaseUrl,
                    dialogVisible = manual && offer,
                    bannerDismissed = if (offer) false else it.bannerDismissed,
                    error = null,
                )
            }
            if (offer) {
                NetRustState.log(
                    "info",
                    "UPDATE",
                    "Version " + result.latestVersion + " (" + result.channel +
                        ") is available (running " + result.currentVersion + ")",
                )
            }
        } catch (error: Throwable) {
            val message = describeThrowable(error)
            _state.update {
                it.copy(
                    checking = false,
                    checked = false,
                    available = false,
                    progress = null,
                    statusMessage = if (manual) message else "",
                    error = if (manual) message else null,
                    dialogVisible = false,
                )
            }
            if (manual) {
                NetRustState.log("warn", "UPDATE", "Update check failed: $message")
            } else {
                NetRustState.log("debug", "UPDATE", "Automatic update check failed: $message")
            }
        }
    }

    /**
     * Persist the explicit channel choice. Call [check] afterwards to refresh;
     * an already-set choice is never replaced by the build's smart default.
     */
    fun setReceiveNightly(context: Context, enabled: Boolean) {
        if (!UpdatePolicy.supportsInAppUpdates(BuildConfig.LEGACY_EDITION)) return
        prefs(context).edit()
            .putBoolean(KEY_NIGHTLY_SET, true)
            .putBoolean(KEY_NIGHTLY, enabled)
            .apply()
        _state.update { it.copy(receiveNightly = enabled) }
        NetRustState.log("info", "UPDATE", "Update channel: " + if (enabled) "nightly" else "stable")
    }

    /** Suppress background prompts for this exact version across restarts. */
    fun skipVersion(context: Context) {
        val version = _state.value.latestVersion
        if (version.isBlank()) return
        prefs(context).edit().putString(KEY_SKIPPED, version).apply()
        _state.update {
            it.copy(
                available = false,
                dialogVisible = false,
                bannerDismissed = true,
                skippedVersion = version,
                statusMessage = "Skipped v$version",
            )
        }
    }

    /** Abort an in-flight streamed download; the Rust worker deletes parts. */
    fun cancelDownload() {
        if (_state.value.downloading) {
            cancelRequested.set(true)
            _state.update { it.copy(error = "Cancelling...") }
        }
    }

    /** Download the APK with live progress and verify it through Rust. */
    suspend fun download(context: Context) {
        if (!UpdatePolicy.supportsInAppUpdates(BuildConfig.LEGACY_EDITION)) return
        val snapshot = _state.value
        if (!snapshot.available || snapshot.downloading || snapshot.readyPath != null) {
            return
        }
        val directory = File(context.cacheDir, "updates")
        val apk = withContext(Dispatchers.IO) {
            if (!directory.isDirectory && !directory.mkdirs()) {
                null
            } else {
                // Scoped FileProvider cache: remove stale APKs from previous
                // attempts so only the fresh verified artifact remains.
                directory.listFiles()
                    ?.filter { it.isFile && it.name.endsWith(".apk") }
                    ?.forEach { it.delete() }
                val safeVersion = snapshot.latestVersion.filter {
                    it.isLetterOrDigit() || it == '.' || it == '-' || it == '_'
                }
                File(directory, "netrust-$safeVersion.apk")
            }
        }
        if (apk == null) {
            _state.update { it.copy(error = "Could not create the update folder.") }
            return
        }
        verifiedDigest = null
        cancelRequested.set(false)
        _state.update {
            it.copy(
                progress = 0,
                downloadedBytes = 0L,
                totalBytes = 0L,
                readyPath = null,
                error = null,
            )
        }
        try {
            withContext(Dispatchers.IO) {
                downloadVerifiedUpdateWithProgress(
                    snapshot.downloadUrl,
                    snapshot.sha256,
                    apk.absolutePath,
                    object : DownloadProgress {
                        override fun onProgress(downloaded: ULong, total: ULong) {
                            val downloadedBytes = downloaded.toLong()
                            val totalBytes = total.toLong()
                            val percent = if (totalBytes > 0L) {
                                ((downloadedBytes * 100L) / totalBytes).toInt().coerceIn(0, 100)
                            } else {
                                0
                            }
                            _state.update {
                                it.copy(
                                    progress = percent,
                                    downloadedBytes = downloadedBytes,
                                    totalBytes = totalBytes,
                                )
                            }
                        }

                        override fun isCancelled(): Boolean = cancelRequested.get()
                    },
                )
            }
            if (cancelRequested.get()) {
                apk.delete()
                _state.update {
                    it.copy(progress = null, error = null, statusMessage = "Download cancelled")
                }
                return
            }
            _state.update {
                it.copy(progress = null, readyPath = apk.absolutePath, dialogVisible = true)
            }
            NetRustState.log("info", "UPDATE", "Update downloaded and verified")
            // Hash the file off the main thread once; install() reuses this
            // digest instead of reading the APK again on the UI thread.
            verifiedDigest = withContext(Dispatchers.IO) { streamingSha256(apk) }
            install(context, apk, snapshot.sha256)
        } catch (error: Throwable) {
            verifiedDigest = null
            apk.delete()
            val message = describeThrowable(error)
            val cancelled = cancelRequested.get()
            _state.update {
                it.copy(
                    progress = null,
                    error = if (cancelled) null else message,
                    statusMessage = if (cancelled) "Download cancelled" else "Update download failed",
                    dialogVisible = !cancelled,
                )
            }
            NetRustState.log(
                if (cancelled) "info" else "error",
                "UPDATE",
                if (cancelled) "Update download cancelled" else "Update download failed: $message",
            )
        }
    }

    private fun streamingSha256(file: File): String? = runCatching {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()

    /**
     * Gate a verified APK through the install-permission state machine.
     *
     * Missing permission routes to ACTION_MANAGE_UNKNOWN_APP_SOURCES and
     * remembers the APK; MainActivity.onResume calls [resumePendingInstall]
     * once the user returns. A digest mismatch never reaches the installer.
     */
    fun install(context: Context, apk: File, expectedSha256: String) {
        if (!UpdatePolicy.supportsInAppUpdates(BuildConfig.LEGACY_EDITION)) return
        val cached = verifiedDigest
        val digest = if (apk.isFile) {
            if (cached != null && cached.equals(expectedSha256, ignoreCase = true)) {
                cached
            } else {
                streamingSha256(apk)
            }
        } else {
            null
        }
        val digestMatches = digest != null &&
            expectedSha256.length == 64 &&
            digest.equals(expectedSha256, ignoreCase = true)
        val canInstall = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.packageManager.canRequestPackageInstalls()
        } else {
            true
        }
        when (UpdatePolicy.installGate(apk.isFile, canInstall, digestMatches)) {
            UpdateInstallGate.MISSING_APK -> {
                pendingInstallPath = null
                _state.update { it.copy(error = "The downloaded update is missing.") }
            }
            UpdateInstallGate.NOT_VERIFIED -> {
                pendingInstallPath = null
                verifiedDigest = null
                apk.delete()
                _state.update {
                    it.copy(
                        readyPath = null,
                        error = "Update SHA-256 verification failed. The file was deleted.",
                    )
                }
                NetRustState.log("error", "UPDATE", "APK SHA-256 mismatch; deleted")
            }
            UpdateInstallGate.NEEDS_PERMISSION -> {
                pendingInstallPath = apk.absolutePath
                _state.update {
                    it.copy(
                        readyPath = apk.absolutePath,
                        error = "Allow NetRust to install unknown apps, then return to install.",
                    )
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    val intent = Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + context.packageName),
                    ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    runCatching { context.startActivity(intent) }
                        .onFailure {
                            _state.update {
                                it.copy(error = "Open Settings and allow installs from NetRust.")
                            }
                        }
                }
            }
            UpdateInstallGate.READY -> {
                pendingInstallPath = null
                launchInstaller(context, apk)
            }
        }
    }

    /** Retry a pending install after returning from the permission settings page. */
    fun resumePendingInstall(context: Context) {
        if (!UpdatePolicy.supportsInAppUpdates(BuildConfig.LEGACY_EDITION)) return
        val path = pendingInstallPath ?: return
        val apk = File(path)
        val expected = _state.value.sha256
        if (!apk.isFile || expected.length != 64) {
            pendingInstallPath = null
            return
        }
        // Do not bounce straight back to Settings if the user returned
        // without granting the unknown-sources permission.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            return
        }
        install(context, apk, expected)
    }

    private fun launchInstaller(context: Context, apk: File) {
        _state.update { it.copy(error = null) }
        try {
            val uri = FileProvider.getUriForFile(
                context,
                context.packageName + ".fileprovider",
                apk,
            )
            val intent = Intent(Intent.ACTION_VIEW)
                .setDataAndType(uri, "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
        } catch (error: Throwable) {
            _state.update { it.copy(error = describeThrowable(error)) }
        }
    }

    fun dismissDialog() {
        if (_state.value.mandatory) return
        _state.update { it.copy(dialogVisible = false) }
    }

    /** Hide the top banner without changing the available update. */
    fun dismissBanner() {
        _state.update { it.copy(bannerDismissed = true) }
    }

    fun showDialog() {
        if (_state.value.available) {
            _state.update { it.copy(dialogVisible = true) }
        } else if (_state.value.readyPath != null) {
            _state.update { it.copy(dialogVisible = true) }
        }
    }

    /** Short error text for the dialog/card. */
    private fun describeThrowable(error: Throwable): String {
        val raw = generateSequence(error) { it.cause }
            .mapNotNull { it.message }
            .firstOrNull { it.isNotBlank() }
            ?: "Update failed. Check your connection and try again."
        val concise = raw
            .substringAfter("update failed: ", raw)
            .substringAfter("Update failed: ", raw)
            .lineSequence()
            .firstOrNull()
            ?.trim()
            .orEmpty()
        return when {
            concise.isEmpty() -> "Update failed. Check your connection and try again."
            concise.contains("rate limit", ignoreCase = true) ->
                "GitHub rate limit reached. Use the Releases button to download manually."
            concise.contains("SHA-256", ignoreCase = true) ->
                "Update SHA-256 verification failed. The file was deleted."
            concise.length > 180 -> concise.take(177) + "..."
            else -> concise
        }
    }
}
