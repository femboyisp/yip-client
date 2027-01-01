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
        assertEquals(44.0f, tele.downHistory.last()!!, 0.01f)
        assertEquals(39.0f, tele.upHistory.last()!!, 0.01f)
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
    fun anUnmeasuredRateIsNullAndAGapInTheHistoryNotZero() {
        val repo = VpnRepository()
        repo.updateTelemetryFromStats(
            downMbps = null,
            upMbps = null,
            rttMs = null,
            rxPackets = 0L,
            replayDrops = 0L,
            peersList = emptyList()
        )
        org.junit.Assert.assertNull(repo.vpnState.value.downMbps)
        org.junit.Assert.assertNull(repo.vpnState.value.upMbps)
        org.junit.Assert.assertNull("a gap, not a 0 point", repo.telemetry.value.downHistory.last())
        org.junit.Assert.assertNull(repo.telemetry.value.upHistory.last())

        repo.updateTelemetryFromStats(3.0, 1.0, null, 0L, 0L, emptyList())
        assertEquals(listOf(null, 3.0f), repo.telemetry.value.downHistory)
        // The chart draws only the measured run.
        assertEquals(
            listOf(listOf(1 to 3.0f)),
            com.femboyisp.yip.ui.components.measuredRuns(repo.telemetry.value.downHistory)
        )
        assertEquals(
            listOf(listOf(0 to 1f), listOf(2 to 2f, 3 to 4f)),
            com.femboyisp.yip.ui.components.measuredRuns(listOf(1f, null, 2f, 4f))
        )
        org.junit.Assert.assertNull(formatMbps(null))
        assertEquals("3.0", formatMbps(3.0))
    }

    @Test
    fun throughputHasNoValueForTheFirstReadingOrACounterReset() {
        // The first reading: no earlier one to compare with.
        org.junit.Assert.assertNull(mbpsBetween(0L, 0L, 5_000_000L, 1_000L))
        // No time passed, or the counter went back (a new tunnel).
        org.junit.Assert.assertNull(mbpsBetween(100L, 1_000L, 200L, 1_000L))
        org.junit.Assert.assertNull(mbpsBetween(9_000L, 1_000L, 10L, 2_000L))
        // 1 MB in 2 s: 4 Mbit/s; nothing moved is a measured 0.0.
        assertEquals(4.0, mbpsBetween(1_000_000L, 1_000L, 2_000_000L, 3_000L)!!, 0.001)
        assertEquals(0.0, mbpsBetween(500L, 1_000L, 500L, 2_000L)!!, 0.001)
    }

    @Test
    fun engineStatsPeersKeepANullRttAsNotMeasured() {
        val peers = parseEnginePeers(
            org.json.JSONArray(
                """
                [
                  {"id":"aa","endpoint":"198.51.100.1:4444","rtt_ms":null,"handshake_secs_ago":0,
                   "pq_kyber_state":"unknown","alias":"a","handshake_seen":false},
                  {"id":"bb","endpoint":"198.51.100.2:4444","rtt_ms":0.0,"handshake_secs_ago":3,
                   "pq_kyber_state":"ML-KEM-768","alias":"b","handshake_seen":true},
                  {"id":"cc","endpoint":"198.51.100.3:4444","rtt_ms":12.5,"handshake_secs_ago":1,
                   "pq_kyber_state":"ML-KEM-768","alias":"c"}
                ]
                """.trimIndent()
            )
        )
        assertEquals(3, peers.size)
        // JSON null: not measured, never 0 or NaN.
        org.junit.Assert.assertNull(peers[0].rttMs)
        org.junit.Assert.assertFalse(peers[0].rttMeasured)
        // 0 is a real reading below 1 ms.
        assertEquals(0.0, peers[1].rttMs!!, 0.0)
        assertEquals(12.5, peers[2].rttMs!!, 0.001)
        // No `handshake_seen`: no handshake, so not online.
        org.junit.Assert.assertFalse(peers[2].handshakeSeen)
        assertEquals(1, countOnlinePeers(peers))
        org.junit.Assert.assertNull(VpnRepository.current.computeAveragePeerRttMs(listOf(peers[0])))
        assertTrue(parseEnginePeers(null).isEmpty())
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

    @Test
    fun peerRoutesKeepOnlyHostRoutes() {
        val routes = org.json.JSONArray(listOf("fd12::1/128", " fd12::2/128 ", "fd00::/8", "", "fd12::1/128"))
        assertEquals(setOf("fd12::1/128", "fd12::2/128"), parsePeerRoutes(routes))
        assertTrue(parsePeerRoutes(null).isEmpty())
    }

    @Test
    fun aKnownPeersAddressGetsARoute() {
        val routes = MeshRoutes.forOverlay("fd34::5/64", listOf("fd12::1/128"))
        assertEquals(listOf("fd34::5" to 128, "fd12::1" to 128), routes)
    }
}
