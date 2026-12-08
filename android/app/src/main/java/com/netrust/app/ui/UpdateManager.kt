package com.netrust.app.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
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
import uniffi.netrust_ffi.checkForUpdate
import uniffi.netrust_ffi.downloadVerifiedUpdateWithProgress
import uniffi.netrust_ffi.telegramChannelUrl
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/**
 * State of the in-app APK update flow.
 *
 * The release manifest is fetched silently on launch. Only the version,
 * changelog, and download progress are surfaced; repository URLs never reach
 * the UI and download failures are reduced to a short message.
 */
data class UpdateUiState(
    val checking: Boolean = false,
    val checked: Boolean = false,
    val available: Boolean = false,
    val latestVersion: String = "",
    val changelog: String = "",
    val mandatory: Boolean = false,
    val downloadUrl: String = "",
    val sha256: String = "",
    val progress: Int? = null,
    val downloadedBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val readyPath: String? = null,
    val error: String? = null,
    val dialogVisible: Boolean = false,
    val bannerDismissed: Boolean = false,
)

/** Process-wide Android updater backed by the Rust manifest/SHA-256 code. */
object UpdateManager {
    private val _state = MutableStateFlow(UpdateUiState())
    val state: StateFlow<UpdateUiState> = _state.asStateFlow()

    private val autoCheckStarted = AtomicBoolean(false)

    /** Official channel URL exposed by netrust-ffi. */
    fun telegramUrl(): String = runCatching { telegramChannelUrl() }
        .getOrDefault("https://t.me/net_rust")

    /** Run the launch check once per process without blocking the UI thread. */
    suspend fun ensureAutoCheck(context: Context) {
        if (!autoCheckStarted.compareAndSet(false, true)) return
        check(context, automatic = true)
    }

    /**
     * Fetch the manifest and compare it with BuildConfig.VERSION_NAME.
     *
     * Automatic checks stay silent on failure; a manual check reports the
     * short error in the About card.
     */
    suspend fun check(context: Context, automatic: Boolean = false) {
        if (_state.value.checking) return
        _state.update {
            it.copy(
                checking = true,
                checked = false,
                error = null,
                available = false,
                progress = null,
                readyPath = null,
                bannerDismissed = false,
            )
        }
        try {
            val result = withContext(Dispatchers.IO) {
                checkForUpdate(BuildConfig.VERSION_NAME)
            }
            _state.update {
                it.copy(
                    checking = false,
                    checked = true,
                    available = result.updateAvailable,
                    latestVersion = result.latestVersion,
                    changelog = result.changelog,
                    mandatory = result.mandatory,
                    downloadUrl = result.downloadUrl,
                    sha256 = result.sha256,
                    dialogVisible = !automatic && result.updateAvailable,
                    bannerDismissed = if (result.updateAvailable) false else it.bannerDismissed,
                    error = null,
                )
            }
            if (result.updateAvailable) {
                NetRustState.log(
                    "info",
                    "UPDATE",
                    "Version " + result.latestVersion +
                        " is available (running " + result.currentVersion + ")",
                )
            }
        } catch (error: Throwable) {
            val message = describeThrowable(error)
            _state.update {
                it.copy(
                    checking = false,
                    checked = false,
                    available = false,
                    error = if (automatic) null else message,
                    dialogVisible = false,
                )
            }
            if (automatic) {
                NetRustState.log("debug", "UPDATE", "Automatic update check failed: $message")
            } else {
                NetRustState.log("warn", "UPDATE", "Update check failed: $message")
            }
        }
    }

    /** Download the APK with live progress and verify it through Rust. */
    suspend fun download(context: Context) {
        val snapshot = _state.value
        if (!snapshot.available || snapshot.progress != null || snapshot.readyPath != null) {
            return
        }
        val directory = File(context.cacheDir, "updates")
        if (!directory.exists() && !directory.mkdirs()) {
            _state.update { it.copy(error = "Could not create the update folder.") }
            return
        }
        val apk = File(directory, "netrust-update.apk")
        runCatching { apk.delete() }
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
                    },
                )
            }
            _state.update {
                it.copy(progress = null, readyPath = apk.absolutePath, dialogVisible = true)
            }
            NetRustState.log("info", "UPDATE", "Update downloaded and verified")
            install(context, apk)
        } catch (error: Throwable) {
            val message = describeThrowable(error)
            _state.update {
                it.copy(progress = null, error = message, dialogVisible = true)
            }
            NetRustState.log("error", "UPDATE", "Update download failed: $message")
        }
    }

    /**
     * Hand a verified APK to the package installer.
     *
     * When the user has not allowed this source, Android settings opens so the
     * permission can be granted before tapping Install again.
     */
    fun install(context: Context, apk: File) {
        if (!apk.isFile) {
            _state.update { it.copy(error = "The downloaded update is missing.") }
            return
        }
        if (!context.packageManager.canRequestPackageInstalls()) {
            _state.update {
                it.copy(
                    readyPath = apk.absolutePath,
                    error = "Allow NetRust to install unknown apps, then tap Install again.",
                )
            }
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
            return
        }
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
        }
    }
}
