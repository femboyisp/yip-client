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
}
