package com.netrust.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class ProxyUriSplitterTest {
    @Test
    fun splitsConcatenatedUrisAfterRemarksWithoutWhitespace() {
        val text = "vless://00000000-0000-4000-8000-000000000001@node1.example.com:443?security=tls#Node1vless://00000000-0000-4000-8000-000000000002@node2.example.com:443?security=tls#Node2ss://YWVzLTEyOC1nY206dGVzdA@node3.example.com:8388#Node3"
        val links = splitProxyLinks(text)
        assertEquals(3, links.size)
        assertEquals("Node1", links[0].substringAfterLast('#'))
        assertEquals("Node2", links[1].substringAfterLast('#'))
        assertEquals("Node3", links[2].substringAfterLast('#'))
    }

    @Test
    fun splitsCaseInsensitivelyAndKeepsHttpRemarkLinks() {
        val upper = "VLESS://00000000-0000-4000-8000-000000000001@node1.example.com:443#Upper1SS://YWVzLTEyOC1nY206dGVzdA@node2.example.com:8388#Upper2"
        assertEquals(2, splitProxyLinks(upper).size)
        val remark = "vless://00000000-0000-4000-8000-000000000001@node1.example.com:443#Name https://example.com"
        val links = splitProxyLinks(remark)
        assertEquals(1, links.size)
        assertEquals("Name https://example.com", links[0].substringAfterLast('#'))
    }

    @Test
    fun doesNotSplitSchemeLikeQueryValues() {
        val text = "vless://00000000-0000-4000-8000-000000000001@node1.example.com:443?security=tls&type=tcp&path=vless://foo#Query"
        val links = splitProxyLinks(text)
        assertEquals(1, links.size)
        assertFalse(links[0].contains("#Queryvless://"))
    }
}
