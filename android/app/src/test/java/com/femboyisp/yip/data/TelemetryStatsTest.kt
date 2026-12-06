package com.femboyisp.yip.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TelemetryStatsTest {

    @Test
    fun updateTelemetryFromStatsRecordsRollingHistoryAndFecRate() {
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
                recoveredPackets = 990L,
                unrecoverablePackets = 10L,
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

        assertEquals(990L, tele.fecStats.recoveredPackets)
        assertEquals(10L, tele.fecStats.unrecoverablePackets)
        assertEquals(1000L, tele.fecStats.totalPackets)
        assertEquals(99.0, tele.fecStats.recoveryRate, 0.01)

        val state = repo.vpnState.value
        assertEquals(24.5, state.rttMs, 0.01)
        assertTrue(repo.peers.value.any { it.id == peer.id && it.rttMs == 24.5 })

        // Zero-packet edge case must not divide by zero
        repo.updateTelemetryFromStats(
            downMbps = 0.0,
            upMbps = 0.0,
            rttMs = 0.0,
            recoveredPackets = 0L,
            unrecoverablePackets = 0L,
            peersList = emptyList()
        )
        assertEquals(0.0, repo.telemetry.value.fecStats.recoveryRate, 0.01)
        assertEquals(0L, repo.telemetry.value.fecStats.totalPackets)
    }

    @Test
    fun computeAveragePeerRttMsFiltersInactiveAndRounds() {
        val repo = VpnRepository.current
        assertEquals(0.0, repo.computeAveragePeerRttMs(emptyList()), 0.001)

        val inactive = PeerInfo(
            id = "11",
            endpoint = "1.2.3.4:4444",
            rttMs = 0.0,
            handshakeSecsAgo = 0L,
            pqKyberState = "ML-KEM-768"
        )
        assertEquals(0.0, repo.computeAveragePeerRttMs(listOf(inactive)), 0.001)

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
        assertEquals(16.2, repo.computeAveragePeerRttMs(listOf(inactive, p1, p2)), 0.001)
    }
}
