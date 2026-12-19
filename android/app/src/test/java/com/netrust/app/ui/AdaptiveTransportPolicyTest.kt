package com.netrust.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AdaptiveTransportPolicyTest {
    @Test
    fun `Trojan offers TCP WS and XHTTP while other protocols keep the full list`() {
        assertEquals(listOf("Tcp", "Ws", "Xhttp"), AdaptiveTransportPolicy.transportChoices("Trojan"))
        assertTrue(AdaptiveTransportPolicy.transportChoices("Vless").contains("Grpc"))
    }

    @Test
    fun `Trojan WS preserves the selected plaintext or TLS security`() {
        assertEquals("None", AdaptiveTransportPolicy.effectiveSecurity("Trojan", "Ws", "None"))
        assertEquals("Tls", AdaptiveTransportPolicy.effectiveSecurity("Trojan", "Ws", "Tls"))
        assertEquals("Xhttp", AdaptiveTransportPolicy.effectiveTransport("Trojan", "Xhttp"))
        assertEquals("Ws", AdaptiveTransportPolicy.effectiveTransport("Trojan", "Ws"))
    }

    @Test
    fun `Trojan TCP forces TLS and unknown transports fall back to TCP`() {
        assertEquals("Tls", AdaptiveTransportPolicy.effectiveSecurity("Trojan", "Tcp", "None"))
        assertEquals("Tcp", AdaptiveTransportPolicy.effectiveTransport("Trojan", "Grpc"))
    }

    @Test
    fun `WS fields are kept for WS and cleared for every other transport`() {
        assertEquals(
            WsFields("cdn.example.com", "/ws?ed=2048"),
            AdaptiveTransportPolicy.wsFieldsFor("Ws", " cdn.example.com ", " /ws?ed=2048 "),
        )
        assertEquals(WsFields("", ""), AdaptiveTransportPolicy.wsFieldsFor("Tcp", "cdn", "/ws"))
        assertEquals(WsFields("", ""), AdaptiveTransportPolicy.wsFieldsFor("Xhttp", "cdn", "/ws"))
        assertTrue(AdaptiveTransportPolicy.shouldClearWsFields("Ws", "Tcp"))
        assertTrue(AdaptiveTransportPolicy.shouldClearWsFields("Ws", "Xhttp"))
        assertFalse(AdaptiveTransportPolicy.shouldClearWsFields("Ws", "Ws"))
        assertFalse(AdaptiveTransportPolicy.shouldClearWsFields("Tcp", "Ws"))
    }
}
