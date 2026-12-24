package com.netrust.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DisplayNameSanitizerTest {
    @Test
    fun stripsEmbeddedProxyUrisAndCredentials() {
        val dirty = "YFZ 840 @Outline_Vpnvless://00000000-0000-4000-8000-000000000001@node1.example.com:443?security=reality#Node1ss://YWVzLTEyOC1nY206dGVzdA@node2.example.com:8388#Node2"
        val clean = sanitizeDisplayName(dirty)
        assertEquals("YFZ 840 @Outline_Vpn", clean)
        assertFalse(clean.contains("vless://"))
        assertFalse(clean.contains("ss://"))
        assertFalse(clean.contains("00000000-0000-4000-8000-000000000001"))
        assertFalse(clean.contains("YWVzLTEyOC1nY206dGVzdA"))
    }

    @Test
    fun collapsesWhitespaceAndPreservesArabicAndEmoji() {
        assertEquals("سيرفر الرياض 🚀", sanitizeDisplayName("  سيرفر\tالرياض\n🚀  "))
    }

    @Test
    fun keepsHttpLinksInsideRemarks() {
        assertEquals("Name https://example.com", sanitizeDisplayName("Name https://example.com"))
        assertEquals("Name http://example.com", sanitizeDisplayName("Name http://example.com"))
    }

    @Test
    fun truncatesOnCodePointBoundaryWithEllipsis() {
        val long = "سيرفر 🚀 ".repeat(20)
        val bounded = sanitizeDisplayName(long)
        assertTrue(bounded.endsWith("..."))
        assertEquals(MAX_DISPLAY_NAME_CHARS, bounded.codePointCount(0, bounded.length))
        assertTrue(bounded.contains("سيرفر"))
        assertTrue(bounded.contains("🚀"))
        assertFalse(bounded.contains("\uFFFD"))
    }
}
