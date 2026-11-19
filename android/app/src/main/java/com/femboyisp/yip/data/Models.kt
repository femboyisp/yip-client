package com.femboyisp.yip.data

enum class ConnectionStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED
}

data class VpnState(
    val connected: Boolean = false,
    val overlayIp: String? = null,
    val networkId: String? = null,
    val rttMs: Double = 0.0,
    val downMbps: Double = 0.0,
    val upMbps: Double = 0.0,
    val status: ConnectionStatus = if (connected) ConnectionStatus.CONNECTED else ConnectionStatus.DISCONNECTED
)

data class PeerInfo(
    val id: String,
    val endpoint: String,
    val rttMs: Double,
    val handshakeSecsAgo: Long,
    val pqKyberState: String,
    val alias: String? = null
)

data class Profile(
    val id: String,
    val name: String,
    val networkId: String,
    val overlayIp: String,
    val endpoint: String = ""
)

enum class DaitaMode(val label: String, val description: String) {
    OFF(
        label = "Off",
        description = "Standard packet framing. Lowest latency and bandwidth overhead."
    ),
    CONSERVATIVE(
        label = "Conservative",
        description = "Pad frames to discrete power-of-two buckets (~15% overhead). Resists size fingerprinting."
    ),
    AGGRESSIVE(
        label = "Aggressive",
        description = "Constant-bitrate DAITA chaff injection. Masks packet bursts, intervals, and traffic volume."
    )
}

data class FecStats(
    val recoveredPackets: Long = 0L,
    val unrecoverablePackets: Long = 0L,
    val totalPackets: Long = 0L,
    val recoveryRate: Double = 0.0
)

enum class StunNatType(val label: String) {
    PORT_RESTRICTED("Port-Restricted Cone NAT"),
    FULL_CONE("Full-Cone NAT"),
    SYMMETRIC("Symmetric NAT"),
    OPEN("Open Internet")
}

data class NatProbeInfo(
    val stunType: StunNatType = StunNatType.OPEN,
    val publicEndpoint: String = "",
    val localEndpoint: String = "",
    val holePunchStatus: String = "Inactive",
    val stunRttMs: Double = 0.0
)

data class TelemetrySnapshot(
    val downHistory: List<Float> = emptyList(),
    val upHistory: List<Float> = emptyList(),
    val latencyHistory: List<Float> = emptyList(),
    val fecStats: FecStats = FecStats(),
    val natProbe: NatProbeInfo = NatProbeInfo()
)

data class NetworkSettings(
    val splitTunneling: Boolean = true,
    val bypassLanSubnets: String = "192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12",
    val daitaMode: DaitaMode = DaitaMode.CONSERVATIVE
)
