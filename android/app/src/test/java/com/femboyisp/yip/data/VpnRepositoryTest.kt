package com.femboyisp.yip.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnRepositoryTest {

    @Test
    fun testInitialState() {
        val repo = VpnRepository()
        assertFalse(repo.vpnState.value.connected)
        assertEquals(ConnectionStatus.DISCONNECTED, repo.vpnState.value.status)
        assertTrue(repo.profiles.value.isEmpty())
        org.junit.Assert.assertNull(repo.activeProfile.value)
    }

    @Test
    fun testConnectWithoutProfileSuppressesConnect() {
        val repo = VpnRepository()
        repo.connect()
        assertFalse(repo.vpnState.value.connected)
        assertEquals(ConnectionStatus.DISCONNECTED, repo.vpnState.value.status)
    }

    @Test
    fun testVpnPrepareHandlerSuppressesConnectWhenUnprepared() {
        val repo = VpnRepository()
        val profile = Profile("p1", "Profile 1", "net-1", "fd00::1/64")
        repo.enrollProfile(profile)
        var prepareCalled = false
        repo.vpnPrepareHandler = {
            prepareCalled = true
            false
        }

        repo.connect()
        assertTrue(prepareCalled)
        assertEquals(ConnectionStatus.DISCONNECTED, repo.vpnState.value.status)
    }

    @Test
    fun testVpnPrepareHandlerAllowsConnectWhenPrepared() {
        val repo = VpnRepository()
        val profile = Profile("p1", "Profile 1", "net-1", "fd00::1/64")
        repo.enrollProfile(profile)
        var prepareCalled = false
        repo.vpnPrepareHandler = {
            prepareCalled = true
            true
        }

        repo.connect()
        assertTrue(prepareCalled)
        assertEquals(ConnectionStatus.CONNECTING, repo.vpnState.value.status)
    }

    @Test
    fun testDisconnectResetsState() {
        val repo = VpnRepository()
        val profile = Profile("p1", "Profile 1", "net-1", "fd00::1/64")
        repo.enrollProfile(profile)
        repo.connect()
        repo.disconnect()
        assertFalse(repo.vpnState.value.connected)
        assertEquals(ConnectionStatus.DISCONNECTED, repo.vpnState.value.status)
        // Nothing measured after a disconnect: null (a dash), not 0.0.
        org.junit.Assert.assertNull(repo.vpnState.value.downMbps)
        org.junit.Assert.assertNull(repo.vpnState.value.upMbps)
        org.junit.Assert.assertNull(repo.vpnState.value.rttMs)
        assertTrue("no peers without a tunnel", repo.peers.value.isEmpty())
    }

    @Test
    fun theInitialStateHasNoMeasuredFigures() {
        val state = VpnRepository().vpnState.value
        // Not 0.0 Mbps, and not an RTT of 0 that would read "<1 ms".
        org.junit.Assert.assertNull(state.downMbps)
        org.junit.Assert.assertNull(state.upMbps)
        org.junit.Assert.assertNull(state.rttMs)
    }

    @Test
    fun aDisconnectClearsThePeerListAndAConnectClearsTheHistories() {
        val repo = VpnRepository()
        val peer = PeerInfo(
            id = "aa",
            endpoint = "198.51.100.1:4444",
            rttMs = 12.0,
            handshakeSecsAgo = 1L,
            pqKyberState = "ML-KEM-768",
            handshakeSeen = true
        )
        repo.updateTelemetryFromStats(2.0, 1.0, 12.0, 1L, 0L, listOf(peer))
        assertEquals(1, repo.peers.value.size)
        repo.onTunnelDisconnected()
        assertTrue("the last list is not shown as current", repo.peers.value.isEmpty())

        repo.onTunnelConnected("fd00::1", "net-1")
        val tele = repo.telemetry.value
        assertTrue(tele.latencyHistory.isEmpty())
        assertTrue(tele.downHistory.isEmpty())
        assertTrue(tele.upHistory.isEmpty())
        org.junit.Assert.assertNull("the new tunnel has measured nothing", repo.vpnState.value.downMbps)
    }

    @Test
    fun testProfileSwitch() {
        val repo = VpnRepository()
        val firstProfile = Profile("p1", "Profile 1", "net-1", "fd00::1/64")
        val secondProfile = Profile("p2", "Profile 2", "net-2", "fd00::2/64")
        repo.enrollProfile(firstProfile)
        repo.enrollProfile(secondProfile)
        assertEquals(2, repo.profiles.value.size)
        repo.switchProfile(secondProfile)
        assertEquals(secondProfile.id, repo.activeProfile.value?.id)
        assertEquals(secondProfile.networkId, repo.vpnState.value.networkId)
        assertEquals(secondProfile.overlayIp, repo.vpnState.value.overlayIp)
    }

    @Test
    fun testRestoreIsRefusedWhenProfilesChangedAndChangesNothing() {
        val repo = VpnRepository()
        val a = Profile("p1", "Profile 1", "net-1", "fd00::1/64")
        repo.enrollProfile(a)
        val snapshot = repo.profiles.value
        // Another change lands between the preview and the save.
        repo.updateProfile(a.copy(name = "Renamed"))
        val restored = a.copy(localPrivateHex = "11".repeat(32))
        org.junit.Assert.assertThrows(IllegalStateException::class.java) {
            repo.saveRestoredProfile(snapshot, restored)
        }
        assertEquals("Renamed", repo.profiles.value.single().name)
        assertEquals("", repo.profiles.value.single().localPrivateHex)
    }

    @Test
    fun testRestoreReplacesInPlaceWithoutSwitching() {
        val repo = VpnRepository()
        val a = Profile("p1", "Profile 1", "net-1", "fd00::1/64")
        val b = Profile("p2", "Profile 2", "net-2", "fd00::2/64")
        repo.enrollProfile(a)
        repo.enrollProfile(b)
        val restored = a.copy(localPrivateHex = "11".repeat(32))
        val reconnect = repo.saveRestoredProfile(repo.profiles.value, restored)
        assertFalse(reconnect)
        assertEquals("p2", repo.activeProfile.value?.id)
        assertEquals(restored, repo.profiles.value.first { it.id == "p1" })
        assertEquals(2, repo.profiles.value.size)
    }

    @Test
    fun testRestoringTheActiveProfileUpdatesWhatSwitchingWould() {
        val repo = VpnRepository()
        val a = Profile("p1", "Profile 1", "net-1", "fd00::1/64")
        repo.enrollProfile(a)
        val restored = a.copy(overlayIp = "fd00::9/64", routeMode = com.femboyisp.yip.data.RouteMode.SPLIT_TUNNEL)
        assertFalse(repo.saveRestoredProfile(repo.profiles.value, restored))
        assertEquals(restored, repo.activeProfile.value)
        assertEquals("fd00::9/64", repo.vpnState.value.overlayIp)
        assertEquals(com.femboyisp.yip.data.RouteMode.SPLIT_TUNNEL, repo.settings.value.routeMode)
    }
}
