package com.netrust.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProfileUiPolicyTest {
    @Test
    fun groupChipUsesCaretAndNeverDownloadArrow() {
        assertEquals("Default ▾", groupChipLabel("Default"))
        assertEquals("Work ▾", groupChipLabel("  Work  "))
        assertFalse(groupChipLabel("Default").contains('↓'))
        assertFalse(groupChipLabel("Default").lowercase().contains("download"))
        assertTrue(groupChipLabel("Very Long Group Name That Keeps Going And Going").length <= 30)
    }

    @Test
    fun everyProfileActionSurvivesRedesignInExpectedPlacement() {
        val quick = profileQuickActions()
        val overflow = profileOverflowActions()
        assertEquals(listOf(ProfileCardAction.Ping), quick)
        assertEquals(
            listOf(
                ProfileCardAction.ShowQr,
                ProfileCardAction.ExportNr,
                ProfileCardAction.Edit,
                ProfileCardAction.Delete,
            ),
            overflow,
        )
        assertEquals(ProfileCardAction.entries.toSet(), profileCardActions().toSet())
        assertFalse(overflow.contains(ProfileCardAction.Ping))
        assertEquals(ProfileCardAction.Delete, overflow.last())
        assertTrue(ProfileCardAction.Delete.isDestructive)
        assertFalse(ProfileCardAction.ShowQr.isDestructive)
        assertTrue(overflow.indexOf(ProfileCardAction.Delete) > overflow.indexOf(ProfileCardAction.Edit))
    }

    @Test
    fun headerAndImportSheetActionsCoverAllImportAndArchivePaths() {
        assertEquals(
            listOf("New group", "Import .nr", "Export .nr", "Export Group .nr"),
            profileHeaderActions().filter { it != ProfileHeaderAction.CreateProfile }.map { it.label },
        )
        assertEquals(
            listOf("Paste link / batch", "Scan QR code", "Import QR image", "Import .nr archive"),
            importSheetMethods().map { it.label },
        )
        assertEquals("Supported: vless:// vmess:// trojan:// ss:// socks5://", PROFILE_IMPORT_CAPTION)
    }

    @Test
    fun displayLabelsAndEndpointsAreSanitized() {
        assertEquals("1 server", serverCountLabel(1))
        assertEquals("3 servers", serverCountLabel(3))
        assertEquals("VLESS", profileProtocolPill("Vless"))
        assertEquals("WS", profileTransportPill("Ws"))
        assertEquals("gRPC", profileTransportPill("Grpc"))
        assertEquals("TLS", profileSecurityPill("Tls"))
        assertEquals("REALITY", profileSecurityPill("Reality"))
        assertNull(profileSecurityPill("None"))
        assertNull(profileSecurityPill(""))
        assertEquals("example.com:443", sanitizeProfileEndpoint("user:secret@example.com/path?x=1", 443))
        assertEquals("[2001:db8::1]:443", sanitizeProfileEndpoint("2001:db8::1", 443))
        assertEquals("example.com:8443", sanitizeProfileEndpoint("exa\u0007mple.com", 8443))
        assertEquals("90 ms", profileLatencyLabel(90))
        assertEquals("—", profileLatencyLabel(null))
    }
}
