package com.netrust.app.ui

/**
 * Bounded single-profile probe telemetry shared by Home and Profiles pings.
 *
 * This mirrors the desktop core `ProbeWindow` semantics:
 * - successful RTT samples stay in an 8-entry rolling window;
 * - JITTER is the mean absolute difference between consecutive successful
 *   samples and is `null` until at least two successful samples exist;
 * - LOSS is the whole percentage of failed attempts over every attempt in the
 *   current profile/session window, rounded half up, and is `null` before the
 *   first attempt;
 * - every attempt, including a timeout/error represented by `null`, increments
 *   the attempt count, and every failure increments the failure count.
 *
 * The state is synchronized because probes finish on coroutine workers while
 * service state and traffic callbacks publish on other threads. Every reset
 * advances an epoch so an in-flight probe from the previous server can never
 * bleed into the new server's window.
 */
class ProbeTelemetry {
    data class Snapshot(
        val jitterMs: Int? = null,
        val lossPct: Int? = null,
        val probeProfileId: Long? = null,
    )

    private val recentLatencyMs = ArrayDeque<Int>()
    private var attempts = 0L
    private var failures = 0L
    private var epoch = 0L
    private var boundProfileId: Long? = null
    private var lastConnectionState = "disconnected"

    @Synchronized
    fun currentEpoch(): Long = epoch

    @Synchronized
    fun snapshot(): Snapshot = snapshotLocked()

    /**
     * Bind a manual probe to [profileId] and return the epoch its result must
     * carry. Switching to another profile clears the previous server's window
     * before the probe starts.
     */
    @Synchronized
    fun beginProbe(profileId: Long?): Long {
        val normalized = profileId?.takeIf { it > 0L }
        if (normalized != null && boundProfileId != normalized) {
            if (boundProfileId != null || attempts > 0L || recentLatencyMs.isNotEmpty()) {
                resetLocked()
            }
            boundProfileId = normalized
        }
        return epoch
    }

    /**
     * Record one real probe outcome. A stale [epoch] (the profile changed or
     * the session ended while the probe was in flight) is ignored completely.
     */
    @Synchronized
    fun record(profileId: Long?, latencyMs: Int?, epoch: Long): Snapshot {
        if (epoch != this.epoch) return snapshotLocked()
        val normalized = profileId?.takeIf { it > 0L }
        if (normalized != null && boundProfileId != normalized) {
            if (boundProfileId != null || attempts > 0L || recentLatencyMs.isNotEmpty()) {
                resetLocked()
            }
            boundProfileId = normalized
        }
        attempts += 1L
        if (latencyMs != null) {
            val sample = latencyMs.coerceAtLeast(0)
            if (recentLatencyMs.size >= MAX_SAMPLES) recentLatencyMs.removeFirst()
            recentLatencyMs.addLast(sample)
        } else {
            failures += 1L
        }
        return snapshotLocked()
    }

    /**
     * Apply a connection-state transition. Disconnects, errors, reconnect
     * rebuilds, and fresh connect attempts clear the old server's window; a
     * repeated same-state callback never clears live samples.
     */
    @Synchronized
    fun onConnectionState(state: String): Snapshot {
        val previous = lastConnectionState
        lastConnectionState = state
        if (state != previous && shouldResetForState(previous, state)) {
            resetLocked()
        }
        return snapshotLocked()
    }

    /** Reset when the active profile identity changes (or clears). */
    @Synchronized
    fun onActiveProfileChanged(profileId: Long?): Snapshot {
        val normalized = profileId?.takeIf { it > 0L }
        if (normalized != boundProfileId) {
            resetLocked()
            boundProfileId = normalized
        }
        return snapshotLocked()
    }

    /** A live hot-switch always starts a clean window for the target server. */
    @Synchronized
    fun onHotSwitch(profileId: Long?): Snapshot {
        resetLocked()
        boundProfileId = profileId?.takeIf { it > 0L }
        return snapshotLocked()
    }

    /** Clear a service-owned session, including the last connection state. */
    @Synchronized
    fun onServiceReset(): Snapshot {
        lastConnectionState = "disconnected"
        resetLocked()
        return snapshotLocked()
    }

    @Synchronized
    fun reset(): Snapshot {
        resetLocked()
        return snapshotLocked()
    }

    private fun resetLocked() {
        recentLatencyMs.clear()
        attempts = 0L
        failures = 0L
        boundProfileId = null
        epoch += 1L
    }

    private fun snapshotLocked(): Snapshot {
        val jitter = if (recentLatencyMs.size < 2) {
            null
        } else {
            var total = 0L
            var count = 0L
            var previous: Int? = null
            for (sample in recentLatencyMs) {
                previous?.let { last ->
                    total += kotlin.math.abs(sample.toLong() - last.toLong())
                    count += 1L
                }
                previous = sample
            }
            if (count > 0L) {
                (total / count).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            } else {
                null
            }
        }
        val loss = if (attempts == 0L) {
            null
        } else {
            ((failures * 100L + attempts / 2L) / attempts).coerceIn(0L, 100L).toInt()
        }
        return Snapshot(
            jitterMs = jitter,
            lossPct = loss,
            probeProfileId = boundProfileId,
        )
    }

    private fun shouldResetForState(previous: String, next: String): Boolean = when (next) {
        "disconnected", "error", "disconnecting", "reconnecting" -> true
        "connecting" -> previous != "connecting"
        "connected" -> previous != "connected" &&
            previous != "connecting" &&
            previous != "reconnecting"
        else -> false
    }

    companion object {
        const val MAX_SAMPLES = 8
    }
}

/** Format a jitter sample using the Home tile's compact Obsidian style. */
fun formatProbeJitter(jitterMs: Int?): String =
    jitterMs?.takeIf { it >= 0 }?.let { "$it ms" } ?: "—"

/** Format a loss percentage using the Home tile's compact Obsidian style. */
fun formatProbeLoss(lossPct: Int?): String =
    lossPct?.coerceIn(0, 100)?.let { "$it%" } ?: "—"
