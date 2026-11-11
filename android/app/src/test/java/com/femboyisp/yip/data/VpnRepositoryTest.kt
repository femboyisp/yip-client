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
        assertTrue(repo.profiles.value.isNotEmpty())
    }

    @Test
    fun testVpnPrepareHandlerSuppressesConnectWhenUnprepared() {
        val repo = VpnRepository()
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
        repo.connect()
        repo.disconnect()
        assertFalse(repo.vpnState.value.connected)
        assertEquals(ConnectionStatus.DISCONNECTED, repo.vpnState.value.status)
        assertEquals(0.0, repo.vpnState.value.downMbps, 0.001)
        assertEquals(0.0, repo.vpnState.value.upMbps, 0.001)
        assertEquals(0.0, repo.vpnState.value.rttMs, 0.001)
    }

    @Test
    fun testProfileSwitch() {
        val repo = VpnRepository()
        val secondProfile = repo.profiles.value[1]
        repo.switchProfile(secondProfile)
        assertEquals(secondProfile.id, repo.activeProfile.value?.id)
        assertEquals(secondProfile.networkId, repo.vpnState.value.networkId)
        assertEquals(secondProfile.overlayIp, repo.vpnState.value.overlayIp)
    }
}
