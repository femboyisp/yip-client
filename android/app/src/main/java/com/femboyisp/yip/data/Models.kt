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
