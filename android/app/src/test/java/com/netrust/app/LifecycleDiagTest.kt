package com.netrust.app

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LifecycleDiagTest {
    @Test
    fun periodicHealthKeepsLastErrClassWithThreeDigitCounters() {
        val detail = "last_err_class=upstream_error protect_fail=123 bind_fail=456 " +
            "dns_err=789 dns_timeout=999 reconnect_count=111 route_rebuild_count=222 " +
            "enetunreach_count=333 direct_v6_unreach=444 ws_ping_timeout=555 " +
            "stream_timeout=666 half_open_reset=777 active_flows=888 " +
            "dropped_flows_full=999 backoff_ms=1000 mtu=1500 active_tcp=123 " +
            "active_udp=456 udp_err=789 quic_drop=111 tun_write_err=222 " +
            "dial_family=v4 dial_stage=handshake"
        val sanitized = LifecycleDiag.sanitizeDetail(detail)
        assertTrue("detail stays bounded: ${sanitized.length}", sanitized.length <= 512)
        assertTrue(
            "last_err_class must remain intact: $sanitized",
            sanitized.contains("last_err_class=upstream_error"),
        )
        assertTrue(sanitized, sanitized.contains("direct_v6_unreach=444"))
        assertTrue(sanitized, sanitized.contains("dial_stage=handshake"))
    }

    @Test
    fun boundedDiagExecutorDropsOldestInsteadOfGrowingOrBlockingCaller() {
        val executor = boundedDiagExecutor(queueCapacity = 4)
        val release = CountDownLatch(1)
        val started = CountDownLatch(1)
        try {
            executor.execute {
                started.countDown()
                release.await()
            }
            assertTrue("worker started", started.await(2, TimeUnit.SECONDS))
            val ran = AtomicInteger(0)
            repeat(50) {
                executor.execute { ran.incrementAndGet() }
            }
            // Queue never exceeds 4 entries and the caller never ran a task.
            assertTrue("queued tasks bounded: ${executor.queue.size}", executor.queue.size <= 4)
            assertEquals(0, ran.get())
            release.countDown()
            executor.shutdown()
            assertTrue("executor drained", executor.awaitTermination(5, TimeUnit.SECONDS))
            assertTrue("newest tasks still ran", ran.get() in 1..4)
        } finally {
            release.countDown()
            executor.shutdownNow()
        }
    }

    @Test
    fun boundedDiagContentKeepsEveryJsonRecordOnItsOwnLine() {
        val existing = listOf("""{"wall_ms":1,"detail":"first"}""")
        val next = """{"wall_ms":2,"detail":"second"}"""
        val content = LifecycleDiag.boundedDiagContent(
            existingLines = existing,
            line = next,
            maxLines = 200,
            maxBytes = 64 * 1024,
        )
        assertTrue("content is newline-terminated: $content", content.endsWith("\n"))
        val lines = content.lines().filter { it.isNotBlank() }
        assertEquals(2, lines.size)
        assertEquals(existing[0], lines[0])
        assertEquals(next, lines[1])
        assertTrue("records stay separated by a newline", content.contains("}\n{"))

        val bounded = LifecycleDiag.boundedDiagContent(
            existingLines = existing + next,
            line = """{"wall_ms":3,"detail":"third"}""",
            maxLines = 2,
            maxBytes = 64 * 1024,
        )
        val boundedLines = bounded.lines().filter { it.isNotBlank() }
        assertEquals(2, boundedLines.size)
        assertEquals(next, boundedLines[0])
        assertTrue("truncation keeps a trailing newline", bounded.endsWith("\n"))

        val sanitizedLine = LifecycleDiag.boundedDiagContent(
            existingLines = emptyList(),
            line = "{\"detail\":\"embedded\nnewline\"}",
            maxLines = 200,
            maxBytes = 64 * 1024,
        )
        assertEquals(1, sanitizedLine.lines().filter { it.isNotBlank() }.size)
    }

    @Test
    fun detailTruncationStopsAtAWholeFieldBoundary() {
        val detail = (1..200).joinToString(" ") { "counter$it=$it" }
        val sanitized = LifecycleDiag.sanitizeDetail(detail)
        assertTrue("detail stays bounded: ${sanitized.length}", sanitized.length <= 512)
        assertTrue(
            "truncation keeps complete key=value fields: $sanitized",
            sanitized.split(" ").all { it.substringAfter("=", "").isNotEmpty() },
        )
    }
}
