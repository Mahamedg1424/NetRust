package com.netrust.app

import android.app.ActivityManager
import android.content.Context
import android.os.Build
import android.os.Process
import android.os.SystemClock
import androidx.annotation.Keep
import androidx.annotation.RequiresApi
import org.json.JSONObject
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.concurrent.Executors
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * Kept in its own class so API 24/25 never resolve java.nio.file classes:
 * the object is only touched inside an SDK_INT >= O branch.
 */
@Keep
private object Api26FileMove {
    @RequiresApi(Build.VERSION_CODES.O)
    fun replace(tmp: File, target: File): Boolean = runCatching {
        Files.move(
            tmp.toPath(),
            target.toPath(),
            StandardCopyOption.REPLACE_EXISTING,
        )
    }.isSuccess
}

/**
 * Atomic replace on API 26+, falling back to a bounded rename on API 24/25.
 * Pure apart from the injected callbacks, so JVM tests can exercise both paths.
 */
internal fun replaceDiagFile(
    sdkInt: Int,
    atomicMove: () -> Boolean,
    renameFallback: () -> Boolean,
): Boolean {
    if (sdkInt >= Build.VERSION_CODES.O) {
        if (runCatching(atomicMove).getOrDefault(false)) return true
    }
    return runCatching(renameFallback).getOrDefault(false)
}

/**
 * Small, persistent lifecycle trail used to prove why a tunnel transitioned.
 *
 * The trail deliberately lives in app-private storage instead of logcat: it
 * survives a process kill and is readable from the Logs/Diagnostics export.
 * Writes are serialized on one daemon thread and the file is capped at both
 * 200 lines and 64 KiB, so long background sessions cannot grow it without
 * bound. Never pass profile JSON, credentials, or URIs into this ring.
 */
object LifecycleDiag {
    private const val FILE_NAME = "lifecycle_diag.log"
    private const val PREFS = "netrust_lifecycle"
    private const val KEY_SESSION = "session_counter"
    private const val MAX_LINES = 200
    private const val MAX_BYTES = 64 * 1024
    private const val MAX_DETAIL_CHARS = 512
    private const val MAX_PENDING_WRITES = 256
    private val URI_PATTERN = Regex("""[A-Za-z][A-Za-z0-9+.-]*://\S+""")
    private val UUID_PATTERN =
        Regex("""\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b""")
    private val SECRET_ASSIGNMENT_PATTERN = Regex(
        """(?i)\b(?:password|passwd|passphrase|secret|token|credential|uuid|authorization|private[_-]?key|auth[_-]?key|api[_-]?key|apikey)\s*[=:]\s*\S+""",
    )
    private val BEARER_PATTERN = Regex("""(?i)\bbearer\s+\S+""")

    private val executor = boundedDiagExecutor(MAX_PENDING_WRITES)
    private val writeLock = Any()
    private val sessionGuard = Any()
    private val sessionCounter = AtomicLong(0L)
    private val sessionStarts = ConcurrentHashMap<Long, Long>()

    @Volatile
    private var initialized = false
    @Volatile
    private var appContext: Context? = null

    /** Record process startup and the last three OS process-exit records once. */
    fun initialize(context: Context) {
        synchronized(writeLock) {
            if (initialized) return
            initialized = true
        }
        val app = context.applicationContext
        appContext = app
        // SharedPreferences and the persistent trail are disk-backed. Both are
        // initialized on the diagnostics worker, never on Application.onCreate's
        // main thread.
        executor.execute {
            ensureSessionCounter(app)
            append(app, "process", "ProcessStart", "pid=${Process.myPid()}", 0L)
            appendExitReasons(app)
        }
    }

    /** Monotonically increasing id persisted across process death. */
    fun nextSessionId(context: Context): Long {
        val app = context.applicationContext
        synchronized(sessionGuard) {
            ensureSessionCounter(app)
            val current = sessionCounter.get().coerceAtLeast(0L)
            val next = if (current == Long.MAX_VALUE) 1L else current + 1L
            sessionCounter.set(next)
            sessionStarts[next] = SystemClock.elapsedRealtime()
            if (sessionStarts.size > 64) {
                val oldest = next - 64L
                val expired = sessionStarts.keys.filter { it < oldest }
                expired.forEach { sessionStarts.remove(it) }
            }
            runCatching {
                app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .edit()
                    .putLong(KEY_SESSION, next)
                    .apply()
            }
            return next
        }
    }

    /**
     * Append one lifecycle event. Safe to call from any thread; no file I/O or
     * JSON encoding happens on the caller thread.
     */
    fun record(
        context: Context,
        scope: String,
        reason: String,
        detail: String = "",
        sessionId: Long = 0L,
    ) {
        val app = context.applicationContext
        executor.execute { append(app, scope, reason, detail, sessionId) }
    }

    /** Record from process-wide callbacks that do not carry a Context. */
    fun record(scope: String, reason: String, detail: String = "", sessionId: Long = 0L) {
        val context = appContext ?: return
        record(context, scope, reason, detail, sessionId)
    }

    /** Read the bounded trail for the Logs/Diagnostics export (call off-main). */
    fun tail(context: Context, maxLines: Int = MAX_LINES): String {
        val file = File(context.applicationContext.filesDir, FILE_NAME)
        return synchronized(writeLock) {
            runCatching {
                if (!file.exists()) {
                    ""
                } else {
                    file.readLines()
                    .filter { it.isNotBlank() }
                    .takeLast(maxLines.coerceIn(1, MAX_LINES))
                    .joinToString("\n")
                }
            }.getOrDefault("")
        }
    }

    private fun ensureSessionCounter(context: Context) {
        synchronized(sessionGuard) {
            if (sessionCounter.get() != 0L) return
            val persisted = runCatching {
                context.applicationContext
                    .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .getLong(KEY_SESSION, 0L)
            }.getOrDefault(0L)
            sessionCounter.set(persisted.coerceAtLeast(0L))
        }
    }

    private fun append(
        context: Context,
        scope: String,
        reason: String,
        detail: String,
        sessionId: Long,
    ) {
        val file = File(context.filesDir, FILE_NAME)
        val line = JSONObject()
            .put("wall_ms", System.currentTimeMillis())
            .put("elapsed_ms", SystemClock.elapsedRealtime())
            .put("pid", Process.myPid())
            .put("session_id", sessionId)
            .put("uptime_ms", sessionUptimeMs(sessionId))
            .put("scope", scope)
            .put("reason", reason)
            .put("detail", sanitizeDetail(detail))
            .toString()
        synchronized(writeLock) {
            runCatching {
                val existing = if (file.exists()) {
                    file.readLines(Charsets.UTF_8).filter { it.isNotBlank() }
                } else {
                    emptyList()
                }
                val content = boundedDiagContent(existing, line)
                val tmp = File(context.filesDir, "$FILE_NAME.tmp")
                tmp.writeText(content, Charsets.UTF_8)
                val moved = replaceDiagFile(
                    sdkInt = Build.VERSION.SDK_INT,
                    atomicMove = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        { Api26FileMove.replace(tmp, file) }
                    } else {
                        { false }
                    },
                    renameFallback = { tmp.renameTo(file) },
                )
                if (!moved) {
                    runCatching { file.writeText(content, Charsets.UTF_8) }
                    tmp.delete()
                }
            }
        }
    }

    private fun appendExitReasons(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        val manager = context.getSystemService(ActivityManager::class.java) ?: return
        val exitReasons = runCatching {
            manager.getHistoricalProcessExitReasons(context.packageName, 0, 3)
        }.getOrDefault(emptyList())
        for (info in exitReasons) {
            val detail = runCatching {
                "reason=${info.reason} status=${info.status} importance=${info.importance} " +
                    "pss=${info.pss} rss=${info.rss} timestamp=${info.timestamp} " +
                    "description=${info.description ?: ""}"
            }.getOrDefault("unavailable")
            append(context, "process", "ProcessExitInfo", detail, 0L)
        }
    }

    private fun byteSize(lines: List<String>): Int =
        lines.sumOf { it.toByteArray(Charsets.UTF_8).size + 1 }

    /**
     * Render the bounded JSON-lines ring with an explicit newline after every
     * record. Keeping this pure makes the newline/truncation contract
     * testable without touching disk or Android framework classes.
     */
    internal fun boundedDiagContent(
        existingLines: List<String>,
        line: String,
        maxLines: Int = MAX_LINES,
        maxBytes: Int = MAX_BYTES,
    ): String {
        val cleaned = existingLines.filter { it.isNotBlank() } +
            line.replace('\n', ' ').replace('\r', ' ')
        val bounded = cleaned
            .takeLast(maxLines.coerceAtLeast(1))
            .toMutableList()
        while (bounded.size > 1 && byteSize(bounded) > maxBytes) {
            bounded.removeAt(0)
        }
        return bounded.joinToString("\n") + "\n"
    }

    private fun sessionUptimeMs(sessionId: Long): Long {
        if (sessionId <= 0L) return 0L
        val started = sessionStarts[sessionId] ?: return 0L
        return (SystemClock.elapsedRealtime() - started).coerceAtLeast(0L)
    }

    internal fun sanitizeDetail(value: String): String {
        val bounded = value.take(MAX_DETAIL_CHARS * 4)
        val redacted = URI_PATTERN.replace(bounded, "[redacted]")
            .let { UUID_PATTERN.replace(it, "[redacted]") }
            .let { SECRET_ASSIGNMENT_PATTERN.replace(it, "[redacted]") }
            .let { BEARER_PATTERN.replace(it, "[redacted]") }
        val singleLine = redacted.replace('\n', ' ').replace('\r', ' ')
        if (singleLine.length <= MAX_DETAIL_CHARS) return singleLine
        val cut = singleLine.take(MAX_DETAIL_CHARS)
        val boundary = cut.lastIndexOf(' ')
        return if (boundary > 0) cut.substring(0, boundary) else cut
    }
}

/**
 * Single-thread serialized writer with a hard bound on queued tasks. Under a
 * callback storm the oldest pending task is discarded rather than growing an
 * unbounded LinkedBlockingQueue in RAM or blocking the caller thread.
 */
internal fun boundedDiagExecutor(queueCapacity: Int): ThreadPoolExecutor {
    val factory = Executors.defaultThreadFactory()
    return ThreadPoolExecutor(
        1,
        1,
        0L,
        TimeUnit.MILLISECONDS,
        LinkedBlockingQueue(queueCapacity.coerceAtLeast(1)),
        { runnable -> factory.newThread(runnable).apply { name = "netrust-lifecycle-diag"; isDaemon = true } },
        ThreadPoolExecutor.DiscardOldestPolicy(),
    )
}
