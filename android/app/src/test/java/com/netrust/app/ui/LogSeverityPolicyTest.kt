package com.netrust.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LogSeverityPolicyTest {
    @Test
    fun countsBracketedLowercaseAndPlainPrefixesWithOneSharedClassifier() {
        val logs = listOf(
            "[debug] CORE: dial detail",
            "[info] CORE: connected",
            "[warn] CORE: retrying",
            "[error] CORE: network unreachable",
            "DEBUG CORE: plain debug",
            "INFO CORE: plain info",
            "WARN CORE: plain warn",
            "ERROR CORE: plain error",
            "2026-12-22 02:13:33.123 [error] CORE: timestamped",
            "plain line without severity",
        )
        val counts = LogSeverityPolicy.counts(logs)
        assertEquals(10, counts["ALL"])
        assertEquals(2, counts["DEBUG"])
        assertEquals(2, counts["INFO"])
        assertEquals(2, counts["WARN"])
        assertEquals(3, counts["ERROR"])
        assertTrue(LogSeverityPolicy.matches("[debug] CORE: detail", "DEBUG"))
        assertTrue(LogSeverityPolicy.matches("ERROR CORE: failed", "ERROR"))
        assertFalse(LogSeverityPolicy.matches("INFO CORE: error text", "ERROR"))
        assertFalse(LogSeverityPolicy.matches("plain line", "DEBUG"))
    }
}
