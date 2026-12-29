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
        repo.switchProfile(profile)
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
        repo.switchProfile(profile)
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
        repo.switchProfile(profile)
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
        repo.switchProfile(b)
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
        repo.switchProfile(a)
        val restored = a.copy(overlayIp = "fd00::9/64", routeMode = com.femboyisp.yip.data.RouteMode.SPLIT_TUNNEL)
        assertFalse(repo.saveRestoredProfile(repo.profiles.value, restored))
        assertEquals(restored, repo.activeProfile.value)
        assertEquals("fd00::9/64", repo.vpnState.value.overlayIp)
        assertEquals(com.femboyisp.yip.data.RouteMode.SPLIT_TUNNEL, repo.settings.value.routeMode)
    }

    @Test
    fun testEditingAProfileKeepsItsKeys() {
        val stored = Profile(
            "p1", "Home", "net-1", "fd00::1/64", "192.0.2.1:51820", RouteMode.MESH_ONLY,
            caPublic = "01", memberCertHex = "02", rootsHex = "03", localPrivateHex = "04",
            localPqSeedHex = "05", memberSignPrivateHex = "06", obfPskHex = "07",
            controlUrl = "https://ctrl.example", controlTicket = "08", nodeId = "09",
            relays = listOf("192.0.2.2:4444")
        )
        val edited = editedProfile(stored, "Work", "net-2", "fd00::2/64", "192.0.2.3:1", RouteMode.SPLIT_TUNNEL)
        assertEquals(
            stored.copy(
                name = "Work", networkId = "net-2", overlayIp = "fd00::2/64",
                endpoint = "192.0.2.3:1", routeMode = RouteMode.SPLIT_TUNNEL
            ),
            edited
        )
        assertEquals("p1", edited.id)
        // Every field survives being stored, and damaged text is an error,
        // not an empty list.
        val json = VpnRepository().profilesJson(listOf(edited))
        assertEquals(listOf(edited), profilesFromJson(json))
        org.junit.Assert.assertThrows(org.json.JSONException::class.java) {
            profilesFromJson(json.dropLast(5))
        }
        val made = editedProfile(null, "New", "net-3", "fd00::3/64", "", RouteMode.MESH_ONLY)
        assertEquals("New", made.name)
        assertTrue(made.id.isNotBlank())
    }

    @Test
    fun testEnrolNeverReplacesAndNeverSwitches() {
        val repo = VpnRepository()
        val a = Profile("p1", "Profile 1", "net-1", "fd00::1/64", localPrivateHex = "aa".repeat(32))
        assertTrue(repo.enrollProfile(a) is EnrolResult.Added)
        org.junit.Assert.assertNull("enrolling does not switch", repo.activeProfile.value)
        repo.switchProfile(a)

        // Same id, other keys: refused, nothing changes.
        val impostor = a.copy(name = "Profile 1", localPrivateHex = "bb".repeat(32))
        assertTrue(repo.enrollProfile(impostor) is EnrolResult.Refused)
        assertEquals(listOf(a), repo.profiles.value)
        assertEquals(a, repo.activeProfile.value)

        // Another profile is added, the active one stays.
        val b = Profile("p2", "Profile 2", "net-2", "fd00::2/64")
        assertTrue(repo.enrollProfile(b) is EnrolResult.Added)
        assertEquals(2, repo.profiles.value.size)
        assertEquals(a, repo.activeProfile.value)
    }

    @Test
    fun testStartNeverPicksAnActiveProfileByItself() {
        val a = Profile("p1", "Profile 1", "net-1", "fd00::1/64")
        val b = Profile("p2", "Profile 2", "net-2", "fd00::2/64")
        // An install with a stored active profile keeps it.
        assertEquals(b, storedActiveProfile(listOf(a, b), "p2"))
        // "No active profile" stored, nothing stored, or a stale id: none.
        org.junit.Assert.assertNull(storedActiveProfile(listOf(a, b), NO_ACTIVE_PROFILE))
        org.junit.Assert.assertNull(storedActiveProfile(listOf(a, b), null))
        org.junit.Assert.assertNull(storedActiveProfile(listOf(a, b), "gone"))
    }

    @Test
    fun testRemovingTheActiveProfileLeavesNoActiveProfile() {
        val repo = VpnRepository()
        val a = Profile("p1", "Profile 1", "net-1", "fd00::1/64")
        val b = Profile("p2", "Profile 2", "net-2", "fd00::2/64")
        repo.enrollProfile(a)
        repo.enrollProfile(b)
        repo.switchProfile(a)
        repo.removeProfile("p1")
        assertEquals(listOf(b), repo.profiles.value)
        org.junit.Assert.assertNull("no profile is picked by itself", repo.activeProfile.value)
        org.junit.Assert.assertNull(repo.vpnState.value.networkId)

        // Removing another profile leaves the active one as it is.
        repo.enrollProfile(a)
        repo.switchProfile(b)
        repo.removeProfile("p1")
        assertEquals(b, repo.activeProfile.value)
    }

    @Test
    fun testRemovingTheProfileTheTunnelRunsOnDisconnects() {
        val repo = VpnRepository()
        val a = Profile("p1", "Profile 1", "net-1", "fd00::1/64")
        val b = Profile("p2", "Profile 2", "net-2", "fd00::2/64")
        repo.enrollProfile(a)
        repo.enrollProfile(b)
        repo.switchProfile(a)
        repo.vpnPrepareHandler = { true }
        repo.connect()
        assertEquals(ConnectionStatus.CONNECTING, repo.vpnState.value.status)
        assertEquals("p1", repo.tunnelProfileId.value)
        assertFalse("another profile: no tunnel change", repo.removalStopsTunnel("p2"))
        assertTrue("the UI asks first", repo.removalStopsTunnel("p1"))

        repo.removeProfile("p1")
        assertEquals(ConnectionStatus.DISCONNECTED, repo.vpnState.value.status)
        org.junit.Assert.assertNull(repo.tunnelProfileId.value)
        org.junit.Assert.assertNull(repo.activeProfile.value)
    }

    @Test
    fun testRemovingTheTunnelsProfileStopsItAfterTheUserSwitchedAway() {
        val repo = VpnRepository()
        val a = Profile("p1", "Profile 1", "net-1", "fd00::1/64")
        val b = Profile("p2", "Profile 2", "net-2", "fd00::2/64")
        repo.enrollProfile(a)
        repo.enrollProfile(b)
        repo.switchProfile(a)
        repo.vpnPrepareHandler = { true }
        repo.connect()
        repo.onTunnelConnected("fd00::1", "net-1", "p1")
        repo.switchProfile(b)

        assertTrue(repo.removalStopsTunnel("p1"))
        assertFalse(repo.removalStopsTunnel("p2"))
        repo.removeProfile("p1")
        assertEquals("the tunnel stops", ConnectionStatus.DISCONNECTED, repo.vpnState.value.status)
        assertEquals("B stays selected", b, repo.activeProfile.value)
        assertFalse("B is not connected by itself", repo.vpnState.value.connected)
        org.junit.Assert.assertNull(repo.tunnelProfileId.value)
    }

    @Test
    fun testAfterARelaunchTheServicesProfileIdStillStopsTheTunnel() {
        // A new repository stands for the app coming back while the service
        // kept running; the service reports the profile it was started with.
        val repo = VpnRepository()
        val a = Profile("p1", "Profile 1", "net-1", "fd00::1/64")
        val b = Profile("p2", "Profile 2", "net-2", "fd00::2/64")
        repo.enrollProfile(a)
        repo.enrollProfile(b)
        repo.switchProfile(b)
        repo.restoreRunningTunnel("p1")
        assertEquals(ConnectionStatus.CONNECTED, repo.vpnState.value.status)

        assertTrue(repo.removalStopsTunnel("p1"))
        repo.removeProfile("p1")
        assertEquals(ConnectionStatus.DISCONNECTED, repo.vpnState.value.status)
        assertEquals(b, repo.activeProfile.value)
        assertFalse(repo.vpnState.value.connected)

        // Nothing reported: nothing is restored.
        repo.restoreRunningTunnel(null)
        org.junit.Assert.assertNull(repo.tunnelProfileId.value)
        assertEquals(ConnectionStatus.DISCONNECTED, repo.vpnState.value.status)
    }

    @Test
    fun testMainButtonWithoutAnActiveProfile() {
        // Connected or connecting with no active profile: it disconnects.
        assertEquals(MainButtonAction.DISCONNECT, mainButtonAction(ConnectionStatus.CONNECTED, false, true))
        assertEquals(MainButtonAction.DISCONNECT, mainButtonAction(ConnectionStatus.CONNECTING, false, false))
        // Stopped: the profile list when there are profiles, else the scanner.
        assertEquals(MainButtonAction.OPEN_PROFILES, mainButtonAction(ConnectionStatus.DISCONNECTED, false, true))
        assertEquals(MainButtonAction.OPEN_SCANNER, mainButtonAction(ConnectionStatus.DISCONNECTED, false, false))
        // With an active profile it toggles.
        assertEquals(MainButtonAction.TOGGLE, mainButtonAction(ConnectionStatus.CONNECTED, true, true))
        assertEquals(MainButtonAction.TOGGLE, mainButtonAction(ConnectionStatus.DISCONNECTED, true, true))
    }

    @Test
    fun testSaveRestoredProfileFollowsTunnelProfileIdNotActiveProfile() {
        val repo = VpnRepository()
        val a = Profile("p1", "Profile A", "net-1", "fd00::1/64")
        val b = Profile("p2", "Profile B", "net-2", "fd00::2/64")
        repo.enrollProfile(a)
        repo.enrollProfile(b)
        repo.switchProfile(a)
        repo.vpnPrepareHandler = { true }
        repo.connect()
        repo.onTunnelConnected("fd00::1/64", "net-1", "p1")

        // Switch active profile to B while tunnel keeps running on A.
        repo.switchProfile(b)

        // Restoring A (the tunnel's profile) must report reconnect needed = true.
        val restoredA = a.copy(localPrivateHex = "11".repeat(32))
        assertTrue(
            "Restoring the running tunnel's profile should require reconnect",
            repo.saveRestoredProfile(repo.profiles.value, restoredA)
        )

        // Restoring B (active profile, not the tunnel's profile) must report reconnect needed = false.
        val restoredB = b.copy(localPrivateHex = "22".repeat(32))
        assertFalse(
            "Restoring a non-tunnel active profile should not require reconnect",
            repo.saveRestoredProfile(repo.profiles.value, restoredB)
        )
    }

    @Test
    fun testToggleConnectDisconnectsWhileConnecting() {
        val repo = VpnRepository()
        val a = Profile("p1", "Profile A", "net-1", "fd00::1/64")
        repo.enrollProfile(a)
        repo.switchProfile(a)
        repo.vpnPrepareHandler = { true }

        repo.connect()
        assertEquals(ConnectionStatus.CONNECTING, repo.vpnState.value.status)

        repo.toggleConnect()
        assertEquals(ConnectionStatus.DISCONNECTED, repo.vpnState.value.status)
        assertFalse(repo.vpnState.value.connected)
        org.junit.Assert.assertNull(repo.tunnelProfileId.value)
    }

    @Test
    fun theAddressOnScreenIsTheTunnelsWhileItRuns() {
        val repo = VpnRepository()
        val a = Profile("p1", "Home", "net-1", "fd00::1/64")
        val b = Profile("p2", "Work", "net-2", "fd00::2/64")
        repo.enrollProfile(a)
        repo.enrollProfile(b)
        repo.switchProfile(a)
        repo.vpnPrepareHandler = { true }
        repo.connect()
        repo.onTunnelConnected("fd00::1", "net-1", "p1")

        fun shown() = repo.vpnState.value.let { it.networkId to it.overlayIp }
        repo.switchProfile(b)
        assertEquals("net-1" to "fd00::1", shown())
        repo.updateProfile(b.copy(overlayIp = "fd00::3/64"))
        assertEquals("net-1" to "fd00::1", shown())
        repo.saveRestoredProfile(repo.profiles.value, b)
        assertEquals("net-1" to "fd00::1", shown())
        repo.disconnect()
        assertEquals("net-2" to "fd00::2/64", shown())

        // Removing the active profile leaves the running tunnel's address.
        repo.switchProfile(a)
        repo.connect()
        repo.onTunnelConnected("fd00::1", "net-1", "p1")
        repo.switchProfile(b)
        repo.removeProfile("p2")
        assertTrue(repo.vpnState.value.connected)
        assertEquals("net-1" to "fd00::1", shown())
        repo.onTunnelDisconnected()
        assertEquals(null to null, shown())
    }

    @Test
    fun afterARelaunchTheTunnelsAddressIsShown() {
        val repo = VpnRepository()
        repo.enrollProfile(Profile("p1", "Home", "net-1", "fd00::1/64"))
        val b = Profile("p2", "Work", "net-2", "fd00::2/64")
        repo.enrollProfile(b)
        repo.switchProfile(b)
        repo.restoreRunningTunnel("p1")
        assertEquals("net-1", repo.vpnState.value.networkId)
        assertEquals("fd00::1/64", repo.vpnState.value.overlayIp)
    }

    @Test
    fun theScreenNamesTheTunnelsProfileWhenItIsNotTheActiveOne() {
        val a = Profile("p1", "Home", "net-1", "fd00::1/64")
        val b = Profile("p2", "Work\u202e", "net-2", "fd00::2/64")
        assertEquals(
            "Connected to \"Home\". Disconnect and connect again to use \"Work\\u{202e}\".",
            tunnelNotice(ConnectionStatus.CONNECTED, a, b)
        )
        assertEquals("Connecting to \"Home\".", tunnelNotice(ConnectionStatus.CONNECTING, a, null))
        for ((status, tunnel, active) in listOf(
            Triple(ConnectionStatus.CONNECTED, a, a),
            Triple(ConnectionStatus.DISCONNECTED, a, b),
            Triple(ConnectionStatus.CONNECTED, null, b)
        )) {
            org.junit.Assert.assertNull(tunnelNotice(status, tunnel, active))
        }
    }
}
