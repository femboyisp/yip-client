package com.femboyisp.yip

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.femboyisp.yip.data.DaitaMode
import com.femboyisp.yip.data.Profile
import com.femboyisp.yip.data.VpnRepository
import com.femboyisp.yip.data.EnrolResult
import com.femboyisp.yip.qr.QrParser
import com.femboyisp.yip.qr.TicketEnrolment
import com.femboyisp.yip.qr.QrTicketResult
import com.femboyisp.yip.security.KeystoreVault
import com.femboyisp.yip.security.SecurityEnclaveType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class YipEndToEndInstrumentedTest {

    private lateinit var repository: VpnRepository

    @Before
    fun setUp() {
        val appContext = InstrumentationRegistry.getInstrumentation().targetContext
        repository = VpnRepository.initialize(appContext)
    }

    @Test
    fun testNativeLibraryAvailability() {
        // Verify native Rust library libyip_core.so is packaged and accessible
        assertTrue(
            "Native libyip_core JNI library must be loaded",
            QrParser.isNativeAvailable()
        )
    }

    @Test
    fun testHardwareKeystoreStatus() {
        val appContext = InstrumentationRegistry.getInstrumentation().targetContext
        val status = KeystoreVault.getStatus(appContext)
        assertNotNull(status)
        assertEquals("AES-256-GCM", status.algorithm)
        assertEquals("yip_mesh_pq_root_key", status.keyAlias)
        // An emulator may honestly report a software keystore; the flag must match the level.
        assertEquals(
            status.enclaveType in setOf(
                SecurityEnclaveType.STRONGBOX,
                SecurityEnclaveType.TEE,
                SecurityEnclaveType.TEE_UNKNOWN_LEVEL
            ),
            status.isHardwareBacked
        )

    }

    @Test
    fun testKeyBackupRoundTripOverJni() {
        // #114: seal a profile's keys under a fresh phrase through the real
        // JNI call, then verify and restore from the same file.
        val profile = Profile(
            id = "prof-backup",
            name = "phone",
            networkId = "00112233445566778899aabbccddeeff",
            overlayIp = "fd00:7969:70::5",
            localPrivateHex = "11".repeat(32),
            memberSignPrivateHex = "22".repeat(32)
        )
        val phrase = com.femboyisp.yip.security.KeyBackup.generatePhrase()
        assertEquals(24, phrase.trim().split("\\s+".toRegex()).size)
        val words = phrase.split(" ")
        val answers = com.femboyisp.yip.security.KeyBackup.quiz(phrase).map { it.slot to words[it.slot - 1] }
        val file = com.femboyisp.yip.security.KeyBackup.seal(profile, phrase, "", answers)
        assertFalse(file.contents.contains("11".repeat(32)))
        val status = com.femboyisp.yip.security.KeyBackup.verify(profile, file.contents, phrase, "")
        assertTrue(status.getBoolean("backed_up"))
        val preview = com.femboyisp.yip.security.KeyBackup.preview(file.contents, phrase, "", emptyList())
        val restored = com.femboyisp.yip.security.KeyBackup.restore(file.contents, phrase, "", preview, false, emptyList())
        assertEquals(profile.localPrivateHex, restored.profile.localPrivateHex)
    }

    @Test
    fun testParseCloudConsoleEnrollmentTicket() {
        // Realistic enrollment ticket generated from yip-www control plane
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

        // Enrolling adds the profile without switching to it; switching
        // is the user's choice.
        val before = repository.activeProfile.value
        val added = repository.enrollProfile(profile.copy(id = TicketEnrolment.randomProfileId()))
        assertTrue(added is EnrolResult.Added)
        assertEquals(before, repository.activeProfile.value)
        repository.switchProfile((added as EnrolResult.Added).profile)

        val active = repository.activeProfile.value
        assertNotNull(active)
        assertEquals("sandbox-mesh", active?.networkId)
        assertEquals("fd00:7969:70::5e4c", active?.overlayIp)
    }

    @Test
    fun aTicketWithoutAnAddressIsRefused() {
        // yip-core writes unset fields as JSON null, and only Android's own
        // org.json reads those as the text "null".
        val noAddress = """{"v":1,"name":"Home","network_id":"sandbox-mesh","route_mode":"MeshOnly"}"""
        assertTrue(QrParser.parseTicket(noAddress) is QrTicketResult.Error)
        val noEndpoint = QrParser.parseTicket("yip://enroll?net=sandbox-mesh&ip=fd00:7969:70::5")
        assertEquals("", (noEndpoint as QrTicketResult.Success).ticket.endpoint)
    }

    @Test
    fun testSettingsToggles() {
        // Test DAITA traffic obfuscation configuration
        repository.setDaitaMode(DaitaMode.AGGRESSIVE)
        assertEquals(DaitaMode.AGGRESSIVE, repository.settings.value.daitaMode)

        repository.setDaitaMode(DaitaMode.CONSERVATIVE)
        assertEquals(DaitaMode.CONSERVATIVE, repository.settings.value.daitaMode)

        // Test Split Tunneling configuration
        repository.setSplitTunneling(true)
        assertTrue(repository.settings.value.splitTunneling)

        repository.setSplitTunneling(false)
        assertFalse(repository.settings.value.splitTunneling)
    }

    @Test
    fun testTelemetryAggregation() {
        // Test real statistics update pipeline
        repository.updateTelemetryFromStats(
            downMbps = 142.5,
            upMbps = 89.2,
            rttMs = 12.4,
            rxPackets = 42L,
            replayDrops = 1L,
            peersList = emptyList()
        )

        val vpnState = repository.vpnState.value
        assertEquals(142.5, vpnState.downMbps!!, 0.001)
        assertEquals(89.2, vpnState.upMbps!!, 0.001)
        assertEquals(12.4, vpnState.rttMs!!, 0.001)

        val telemetry = repository.telemetry.value
        assertEquals(42L, telemetry.packetStats.rxPackets)
        assertEquals(1L, telemetry.packetStats.replayDrops)
    }
}
