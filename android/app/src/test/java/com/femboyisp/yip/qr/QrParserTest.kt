package com.femboyisp.yip.qr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class QrParserTest {

    @Test
    fun testParseDirectJsonTicket() {
        val json = """{"name":"Femboy Mesh","network_id":"net-42","route_mode":"ExitNode","endpoint":"198.51.100.1:51820"}"""
        val result = QrParser.parseTicket(json)

        assertTrue(result is QrTicketResult.Success)
        val ticket = (result as QrTicketResult.Success).ticket
        assertEquals("Femboy Mesh", ticket.name)
        assertEquals("net-42", ticket.networkId)
        assertEquals("ExitNode", ticket.routeMode)
        assertEquals("198.51.100.1:51820", ticket.endpoint)

        val profile = ticket.toProfile()
        assertEquals("Femboy Mesh", profile.name)
        assertEquals("net-42", profile.networkId)
        assertEquals("198.51.100.1:51820", profile.endpoint)
    }

    @Test
    fun testParseBase64Ticket() {
        val json = """{"name":"Alpha Net","network_id":"net-alpha","route_mode":"MeshOnly","endpoint":"10.0.0.1:51820"}"""
        val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray())

        val result = QrParser.parseTicket(b64)
        assertTrue(result is QrTicketResult.Success)
        val ticket = (result as QrTicketResult.Success).ticket
        assertEquals("Alpha Net", ticket.name)
        assertEquals("net-alpha", ticket.networkId)
        assertEquals("MeshOnly", ticket.routeMode)
        assertEquals("10.0.0.1:51820", ticket.endpoint)
    }

    @Test
    fun testParseYipUriWithTicketParam() {
        val json = """{"name":"Secure Ring","network_id":"ring-01","route_mode":"SplitTunnel","endpoint":"vpn.ring.net:51820"}"""
        val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray())
        val uri = "yip://ticket?ticket=$b64"

        val result = QrParser.parseTicket(uri)
        assertTrue(result is QrTicketResult.Success)
        val ticket = (result as QrTicketResult.Success).ticket
        assertEquals("Secure Ring", ticket.name)
        assertEquals("ring-01", ticket.networkId)
        assertEquals("SplitTunnel", ticket.routeMode)
        assertEquals("vpn.ring.net:51820", ticket.endpoint)
    }

    @Test
    fun testParseYipUriWithQueryParams() {
        val uri = "yip://join?name=FallbackNet&net=net-99&mode=SplitTunnel&endpoint=10.0.0.1:1234"

        val result = QrParser.parseTicket(uri)
        assertTrue(result is QrTicketResult.Success)
        val ticket = (result as QrTicketResult.Success).ticket
        assertEquals("FallbackNet", ticket.name)
        assertEquals("net-99", ticket.networkId)
        assertEquals("SplitTunnel", ticket.routeMode)
        assertEquals("10.0.0.1:1234", ticket.endpoint)
    }

    @Test
    fun testParseEmptyAndInvalidPayloads() {
        val emptyResult = QrParser.parseTicket("")
        assertTrue(emptyResult is QrTicketResult.Error)

        val whitespaceResult = QrParser.parseTicket("   ")
        assertTrue(whitespaceResult is QrTicketResult.Error)

        val invalidResult = QrParser.parseTicket("invalid:not-base64-or-json!")
        assertTrue(invalidResult is QrTicketResult.Error)

        val missingNetResult = QrParser.parseTicket("""{"name":"Incomplete"}""")
        assertTrue(missingNetResult is QrTicketResult.Error)
    }
}
