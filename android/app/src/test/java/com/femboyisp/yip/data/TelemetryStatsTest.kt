package com.femboyisp.yip.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TelemetryStatsTest {

    @Test
    fun updateTelemetryFromStatsRecordsRollingHistoryAndPacketCounters() {
        val repo = VpnRepository.current
        val peer = PeerInfo(
            id = "aabbccdd11223344",
            endpoint = "198.51.100.10:4444",
            rttMs = 24.5,
            handshakeSecsAgo = 3L,
            pqKyberState = "PQNoise_IKpsk2 + ML-KEM-768",
            alias = "peer-aabbcc"
        )

        repeat(35) { i ->
            repo.updateTelemetryFromStats(
                downMbps = 10.0 + i,
                upMbps = 5.0 + i,
                rttMs = 24.5,
                rxPackets = 990L,
                replayDrops = 10L,
                peersList = listOf(peer)
            )
        }

        val tele = repo.telemetry.value
        assertEquals(30, tele.downHistory.size)
        assertEquals(30, tele.upHistory.size)
        assertEquals(30, tele.latencyHistory.size)
        assertEquals(44.0f, tele.downHistory.last(), 0.01f)
        assertEquals(39.0f, tele.upHistory.last(), 0.01f)
        assertEquals(24.5f, tele.latencyHistory.last(), 0.01f)

        assertEquals(990L, tele.packetStats.rxPackets)
        assertEquals(10L, tele.packetStats.replayDrops)

        val state = repo.vpnState.value
        assertEquals(24.5, state.rttMs!!, 0.01)
        assertTrue(repo.peers.value.any { it.id == peer.id && it.rttMs == 24.5 })

        // Counters reset with the stats they come from
        repo.updateTelemetryFromStats(
            downMbps = 0.0,
            upMbps = 0.0,
            rttMs = null,
            rxPackets = 0L,
            replayDrops = 0L,
            peersList = emptyList()
        )
        assertEquals(0L, repo.telemetry.value.packetStats.rxPackets)
        assertEquals(0L, repo.telemetry.value.packetStats.replayDrops)
    }

    @Test
    fun computeAveragePeerRttMsFiltersInactiveAndRounds() {
        val repo = VpnRepository.current
        org.junit.Assert.assertNull(repo.computeAveragePeerRttMs(emptyList()))

        val inactive = PeerInfo(
            id = "11",
            endpoint = "1.2.3.4:4444",
            rttMs = null,
            handshakeSecsAgo = 0L,
            pqKyberState = "ML-KEM-768"
        )
        org.junit.Assert.assertNull(repo.computeAveragePeerRttMs(listOf(inactive)))
        // Measured below 1 ms: a reading of 0, not "not measured".
        val lan = inactive.copy(id = "44", rttMs = 0.0)
        assertEquals(0.0, repo.computeAveragePeerRttMs(listOf(inactive, lan))!!, 0.001)
        assertEquals("<1 ms", formatRtt(0.0))
        assertEquals("<1 ms", formatRtt(0.4))
        assertEquals("12.3 ms", formatRtt(12.34))
        org.junit.Assert.assertNull(formatRtt(null))

        val p1 = PeerInfo(
            id = "22",
            endpoint = "1.2.3.5:4444",
            rttMs = 12.34,
            handshakeSecsAgo = 2L,
            pqKyberState = "ML-KEM-768"
        )
        val p2 = PeerInfo(
            id = "33",
            endpoint = "1.2.3.6:4444",
            rttMs = 20.0,
            handshakeSecsAgo = 4L,
            pqKyberState = "ML-KEM-768"
        )
        assertEquals(16.2, repo.computeAveragePeerRttMs(listOf(inactive, p1, p2))!!, 0.001)
    }

    @Test
    fun theNatProbeIsUnknownUntilTheEngineReportsOne() {
        // Nothing measured: not "Open Internet" and 0.0 ms, and the card
        // stays hidden.
        val probe = NatProbeInfo()
        org.junit.Assert.assertNull(probe.stunType)
        org.junit.Assert.assertNull(probe.stunRttMs)
        org.junit.Assert.assertNull(probe.holePunchStatus)
        org.junit.Assert.assertFalse(probe.hasResult)
        org.junit.Assert.assertFalse(VpnRepository().telemetry.value.natProbe.hasResult)
        assertTrue(NatProbeInfo(stunType = StunNatType.SYMMETRIC).hasResult)
    }

    @Test
    fun anUnmeasuredPeerAndAControllerNameAreMarked() {
        val peer = PeerInfo(
            id = "aabbccdd11223344",
            endpoint = "0.0.0.0:0",
            rttMs = null,
            handshakeSecsAgo = 0L,
            pqKyberState = "unknown",
            alias = "tokyo-1",
            nameUnverified = true
        )
        org.junit.Assert.assertFalse(peer.rttMeasured)
        assertTrue(peer.nameUnverified)
        assertTrue(peer.copy(rttMs = 12.0).rttMeasured)
        assertTrue("below 1 ms is measured", peer.copy(rttMs = 0.0).rttMeasured)
        org.junit.Assert.assertFalse(peer.copy(alias = null, nameUnverified = false).nameUnverified)
    }
}
