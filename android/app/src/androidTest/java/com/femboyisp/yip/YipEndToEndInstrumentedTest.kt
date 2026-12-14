package com.femboyisp.yip

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.femboyisp.yip.data.DaitaMode
import com.femboyisp.yip.data.Profile
import com.femboyisp.yip.data.VpnRepository
import com.femboyisp.yip.qr.QrParser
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
    fun testHardwareKeystoreMnemonicGeneration() {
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

        // Generate or retrieve BIP-39 mnemonic backed by hardware enclave
        val mnemonic = KeystoreVault.getOrGenerateMnemonic(appContext)
        assertNotNull(mnemonic)
        val words = mnemonic.trim().split("\\s+".toRegex())
        assertEquals("Mnemonic must consist of exactly 24 words", 24, words.size)

        // Verify repeatability: retrieving again returns identical seed
        val cachedMnemonic = KeystoreVault.getOrGenerateMnemonic(appContext)
        assertEquals(mnemonic, cachedMnemonic)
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

        // Enroll profile into repository
        repository.enrollProfile(profile)

        val active = repository.activeProfile.value
        assertNotNull(active)
        assertEquals("sandbox-mesh", active?.networkId)
        assertEquals("fd00:7969:70::5e4c", active?.overlayIp)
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
        assertEquals(142.5, vpnState.downMbps, 0.001)
        assertEquals(89.2, vpnState.upMbps, 0.001)
        assertEquals(12.4, vpnState.rttMs, 0.001)

        val telemetry = repository.telemetry.value
        assertEquals(42L, telemetry.packetStats.rxPackets)
        assertEquals(1L, telemetry.packetStats.replayDrops)
    }
}
