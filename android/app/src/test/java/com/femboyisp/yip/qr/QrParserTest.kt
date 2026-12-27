package com.femboyisp.yip.qr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class QrParserTest {

    @Test
    fun testParseDirectJsonTicket() {
        val json = """{"name":"Femboy Mesh","network_id":"net-42","route_mode":"ExitNode","endpoint":"198.51.100.1:443","overlay_ipv6":"fd00:7969:70::42/64"}"""
        val result = QrParser.parseTicket(json)

        assertTrue(result is QrTicketResult.Success)
        val ticket = (result as QrTicketResult.Success).ticket
        assertEquals("Femboy Mesh", ticket.name)
        assertEquals("net-42", ticket.networkId)
        assertEquals("ExitNode", ticket.routeMode)
        assertEquals("198.51.100.1:443", ticket.endpoint)
        assertEquals("fd00:7969:70::42/64", ticket.overlayIp)

        val profile = ticket.toProfile()
        assertEquals("Femboy Mesh", profile.name)
        assertEquals("net-42", profile.networkId)
        assertEquals("198.51.100.1:443", profile.endpoint)
        assertEquals("fd00:7969:70::42/64", profile.overlayIp)
    }

    @Test
    fun testParseBase64Ticket() {
        val json = """{"name":"Alpha Net","network_id":"net-alpha","route_mode":"MeshOnly","endpoint":"10.0.0.1:443","overlay_ipv6":"fd00:7969:70::10/64"}"""
        val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray())

        val result = QrParser.parseTicket(b64)
        assertTrue(result is QrTicketResult.Success)
        val ticket = (result as QrTicketResult.Success).ticket
        assertEquals("Alpha Net", ticket.name)
        assertEquals("net-alpha", ticket.networkId)
        assertEquals("MeshOnly", ticket.routeMode)
        assertEquals("10.0.0.1:443", ticket.endpoint)
        assertEquals("fd00:7969:70::10/64", ticket.overlayIp)
    }

    @Test
    fun testParseYipUriWithTicketParam() {
        val json = """{"name":"Secure Ring","network_id":"ring-01","route_mode":"SplitTunnel","endpoint":"vpn.ring.net:443","overlay_ipv6":"fd00:7969:70::20/64"}"""
        val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray())
        val uri = "yip://ticket?ticket=$b64"

        val result = QrParser.parseTicket(uri)
        assertTrue(result is QrTicketResult.Success)
        val ticket = (result as QrTicketResult.Success).ticket
        assertEquals("Secure Ring", ticket.name)
        assertEquals("ring-01", ticket.networkId)
        assertEquals("SplitTunnel", ticket.routeMode)
        assertEquals("vpn.ring.net:443", ticket.endpoint)
        assertEquals("fd00:7969:70::20/64", ticket.overlayIp)
    }

    @Test
    fun testParseYipUriWithQueryParams() {
        val uri = "yip://join?name=FallbackNet&net=net-99&mode=SplitTunnel&endpoint=10.0.0.1:1234&ip=fd00:7969:70::99/64"

        val result = QrParser.parseTicket(uri)
        assertTrue(result is QrTicketResult.Success)
        val ticket = (result as QrTicketResult.Success).ticket
        assertEquals("FallbackNet", ticket.name)
        assertEquals("net-99", ticket.networkId)
        assertEquals("SplitTunnel", ticket.routeMode)
        assertEquals("10.0.0.1:1234", ticket.endpoint)
        assertEquals("fd00:7969:70::99/64", ticket.overlayIp)
    }

    @Test
    fun testParseYipCloudEnrollUri() {
        val uri = "yip://enroll?ticket=8385ef5ffef4556fea2909ef7e133b67&net=sandbox-mesh&endpoint=rendezvous.yipmesh.tech:443&ip=fd00:7969:70::5e4c"
        val result = QrParser.parseTicket(uri)
        assertTrue(result is QrTicketResult.Success)
        val ticket = (result as QrTicketResult.Success).ticket
        assertEquals("sandbox-mesh", ticket.networkId)
        assertEquals("rendezvous.yipmesh.tech:443", ticket.endpoint)
        assertEquals("fd00:7969:70::5e4c", ticket.overlayIp)

        val profile = ticket.toProfile()
        assertEquals("sandbox-mesh", profile.networkId)
        assertEquals("rendezvous.yipmesh.tech:443", profile.endpoint)
        assertEquals("fd00:7969:70::5e4c", profile.overlayIp)
    }

    @Test
    fun testParseYipUriWithHarmonizedQueryParams() {
        val uri = "yip://connect?name=Harmonized&networkid=net-harm&routemode=ExitNode&endpoint=10.0.0.2:443&overlay_ip=fd00:7969:70::42"
        val result = QrParser.parseTicket(uri)
        assertTrue(result is QrTicketResult.Success)
        val ticket = (result as QrTicketResult.Success).ticket
        assertEquals("Harmonized", ticket.name)
        assertEquals("net-harm", ticket.networkId)
        assertEquals("ExitNode", ticket.routeMode)
        assertEquals("10.0.0.2:443", ticket.endpoint)
        assertEquals("fd00:7969:70::42", ticket.overlayIp)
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

        val missingIpResult = QrParser.parseTicket("""{"name":"Test","network_id":"net-1"}""")
        assertTrue(missingIpResult is QrTicketResult.Error)
        assertEquals("Ticket missing required overlay IP assignment", (missingIpResult as QrTicketResult.Error).message)
    }

    @Test
    fun testParseJsonTicketWithCtrlSyncAndRelays() {
        val json = """
            {
                "name": "Ctrl Mesh",
                "network_id": "0123456789abcdef0123456789abcdef",
                "overlay_ipv6": "fd00:7969:70::7/128",
                "endpoint": "198.51.100.1:4444",
                "control_url": "http://198.51.100.10:8080",
                "control_ticket": "tkt-abc-123",
                "node_id": "node-android-1",
                "relays": ["udp://198.51.100.1:4444", "udp://198.51.100.2:4444"]
            }
        """.trimIndent()
        val result = QrParser.parseTicket(json)
        assertTrue(result is QrTicketResult.Success)
        val ticket = (result as QrTicketResult.Success).ticket
        assertEquals("http://198.51.100.10:8080", ticket.controlUrl)
        assertEquals("tkt-abc-123", ticket.controlTicket)
        assertEquals("node-android-1", ticket.nodeId)
        assertEquals(
            listOf("udp://198.51.100.1:4444", "udp://198.51.100.2:4444"),
            ticket.relays
        )

        val profile = ticket.toProfile()
        assertEquals("http://198.51.100.10:8080", profile.controlUrl)
        assertEquals("tkt-abc-123", profile.controlTicket)
        assertEquals("node-android-1", profile.nodeId)
        assertEquals(
            listOf("udp://198.51.100.1:4444", "udp://198.51.100.2:4444"),
            profile.relays
        )
    }

    @Test
    fun testNativeErrorDoesNotFallBackToKotlinParser() {
        val parser = QrParser()
        val duplicateParamUri = "yip://join?net=net-1&net=net-2&ip=fd00:7969:70::42/64"

        // Native parser is loaded and explicitly rejects the ticket with {"error": ...}
        val result = parser.parseTicketWithNative(duplicateParamUri) {
            """{"error":"duplicate query parameter in ticket"}"""
        }
        assertTrue("Expected Error when native parser rejects ticket, got $result", result is QrTicketResult.Error)
        assertEquals("duplicate query parameter in ticket", (result as QrTicketResult.Error).message)

        // When native parser is unavailable (null), Kotlin fallback still handles the URI
        val fallbackResult = parser.parseTicketWithNative(duplicateParamUri, null)
        assertTrue("Expected Success from fallback when native parser is unavailable, got $fallbackResult", fallbackResult is QrTicketResult.Success)
    }
}
