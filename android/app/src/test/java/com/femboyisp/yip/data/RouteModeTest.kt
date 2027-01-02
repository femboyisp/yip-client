package com.femboyisp.yip.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RouteModeTest {
    @Test
    fun defaultSettingsAreMeshOnly() {
        assertEquals(RouteMode.MESH_ONLY, NetworkSettings().routeMode)
        assertFalse(NetworkSettings().splitTunneling)
        assertEquals(RouteMode.MESH_ONLY, Profile(id = "p", name = "n", networkId = "net", overlayIp = "fd00::1").routeMode)
    }

    @Test
    fun aPeerStopsBeingOnlineOnceItGoesSilent() {
        fun peer(secs: Long, seen: Boolean = true) = PeerInfo("p", "e", null, secs, "s", handshakeSeen = seen)
        assertEquals(1, countOnlinePeers(listOf(peer(ONLINE_SECS), peer(ONLINE_SECS + 1), peer(0, seen = false))))
        assertEquals("last heard 59s ago", lastHeard(peer(59)))
        assertEquals("last heard 3 min ago", lastHeard(peer(181)))
        assertEquals("last heard 2 h ago", lastHeard(peer(7200)))
        assertEquals("no answer yet", lastHeard(peer(0, seen = false)))

        val up = ConnectionStatus.CONNECTED
        assertEquals(null, connectionNote(up, listOf(peer(3))))
        assertEquals(null, connectionNote(ConnectionStatus.DISCONNECTED, emptyList()))
        assertTrue(connectionNote(up, emptyList())!!.endsWith("answered yet."))
        assertTrue(connectionNote(up, listOf(peer(900)))!!.endsWith("for a while."))
    }

    @Test
    fun blankDnsLeavesThePhonesOwn() {
        assertEquals(emptyList<String>(), NetworkSettings().parsedDnsServers())
        assertEquals(emptyList<String>(), NetworkSettings(dnsServers = " , ").parsedDnsServers())
        assertEquals(listOf("9.9.9.9", "2620:fe::fe"), NetworkSettings(dnsServers = "9.9.9.9, 2620:fe::fe").parsedDnsServers())
    }

    @Test
    fun fullTunnelIsHiddenAndFallsBackToMeshOnly() {
        assertFalse(RouteMode.EXIT_NODE.available)
        assertFalse(RouteMode.selectable.contains(RouteMode.EXIT_NODE))
        assertTrue(RouteMode.selectable.contains(RouteMode.MESH_ONLY))
        assertEquals(RouteMode.MESH_ONLY, RouteMode.EXIT_NODE.effective())
        assertEquals(RouteMode.SPLIT_TUNNEL, RouteMode.SPLIT_TUNNEL.effective())
    }

    @Test
    fun savedExitProfilesStillParseSoTheNoteCanBeShown() {
        for (raw in listOf("ExitNode", "exit", "vpn", "FullExitNode")) {
            val mode = RouteMode.from(raw)
            assertEquals(RouteMode.EXIT_NODE, mode)
            assertEquals("MeshOnly", mode.effective().wireValue)
        }
    }

    @Test
    fun meshOnlyRoutesNeverHijackAllOfFd00Slash8() {
        // Legacy yip prefix (including non-canonical expanded form) gets /128 + /48, never fd00::/8.
        val legacyRoutes = MeshRoutes.forOverlay("fd00:7969:0070::42/128")
        assertTrue(legacyRoutes.contains("fd00:7969:0070::42" to 128))
        assertTrue(legacyRoutes.contains("fd00:7969:70::" to 48))
        assertFalse(legacyRoutes.contains("fd00::" to 8))

        // Cryptographic ULA address outside fd00:7969:70::/48 gets only /128 + explicit peer routes,
        // rejecting blanket prefixes (fd00::/8, fc00::/7, ::/1, ::/0, 0.0.0.0/0, hostnames).
        val cryptoRoutes = MeshRoutes.forOverlay(
            "fdd5:3099:24d0:545e::1",
            listOf(
                "fdcd:edcb:d76f::/64",
                "fd00::/8",
                "fc00::/7",
                "::/1",
                "::/0",
                "0.0.0.0/0",
                "evil.example/64",
                "10.42.0.0/16"
            )
        )
        assertTrue(cryptoRoutes.contains("fdd5:3099:24d0:545e::1" to 128))
        assertTrue(cryptoRoutes.contains("fdcd:edcb:d76f::" to 64))
        assertTrue(cryptoRoutes.contains("10.42.0.0" to 16))
        assertFalse(cryptoRoutes.any { it.first.contains(':') && it.second <= 8 })
        assertFalse(cryptoRoutes.any { it.second == 0 })
        assertFalse(cryptoRoutes.any { it.first == "evil.example" })
    }
}
