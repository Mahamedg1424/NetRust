package com.netrust.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FreeNodesErrorFormatterTest {
    private val reportedBug =
        "uniffi.netrust_ffi.FfiException\$FreeNodes: free nodes error: " +
            "no free nodes could be loaded: V2Nodes server list page 1: " +
            "could not read the feed response: Try again (os error 11)"

    @Test
    fun stripsUniffiAndRustPrefixesAndMapsErrno11ToCleanTimeoutCopy() {
        val result = formatFreeNodesError(reportedBug)
        assertEquals("Couldn't load free nodes", result.title)
        assertTrue(result.isTimeout)
        assertEquals(
            "Feed request timed out. Try another source, check Sources, or retry.",
            result.message,
        )
        for (forbidden in listOf("uniffi", "FfiException", "free nodes error:", "os error 11", "Try again")) {
            assertFalse("leaked $forbidden in ${result.message}", result.message.contains(forbidden, ignoreCase = true))
        }
        assertFalse(result.technical.startsWith("uniffi."))
        assertFalse(result.technical.contains("free nodes error:"))
    }

    @Test
    fun handlesDescribeThrowableCauseChainFormat() {
        val chain = "uniffi.netrust_ffi.FfiException\$FreeNodes: free nodes error: " +
            "all enabled free-node sources failed or timed out <- java.lang.RuntimeException: timed out"
        val result = formatFreeNodesError(chain)
        assertTrue(result.isTimeout)
        assertFalse(result.message.contains("RuntimeException"))
        assertFalse(result.message.contains("<-"))
    }

    @Test
    fun mapsGatewayAndConnectionErrorsToFriendlyGuidance() {
        val gateway = formatFreeNodesError("FfiException: free nodes error: feed server returned HTTP 503 Service Unavailable")
        assertFalse(gateway.isTimeout)
        assertEquals("Feed servers are temporarily unavailable. Try again shortly or check Sources.", gateway.message)

        val offline = formatFreeNodesError("uniffi.netrust_ffi.FfiException\$FreeNodes: could not connect to the feed host")
        assertEquals("Could not reach the feed servers. Check your internet connection, then retry.", offline.message)
        assertEquals("Couldn't load free nodes", offline.title)
    }

    @Test
    fun protocolChipAndSkippedSourcesHelpersStayCompact() {
        assertEquals("SS", protocolChipLabel("Shadowsocks"))
        assertEquals("VLESS", protocolChipLabel("VLESS"))
        assertEquals("All", protocolChipLabel("All"))
        assertNull(skippedSourcesBanner(emptyList()))
        assertNotNull(skippedSourcesBanner(listOf("Feed A", "Feed B")))
        val many = skippedSourcesBanner((1..6).map { "Source $it" }).orEmpty()
        assertTrue(many.contains("+3 more"))
    }
}
