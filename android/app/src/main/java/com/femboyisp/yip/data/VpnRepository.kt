package com.femboyisp.yip.data

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

class VpnRepository(
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
) {
    companion object {
        val current: VpnRepository by lazy { VpnRepository() }
    }

    private val initialProfiles = listOf(
        Profile(
            id = "prof-prod",
            name = "Femboy Production",
            networkId = "femboy-mesh-prod",
            overlayIp = "fd00:7969:70::1337/64",
            endpoint = "vpn.femboy.network:51820"
        ),
        Profile(
            id = "prof-alpha",
            name = "Alpha Testnet",
            networkId = "yip-mesh-alpha",
            overlayIp = "fd00:7969:70::beef/64",
            endpoint = "alpha.yip.network:51820"
        ),
        Profile(
            id = "prof-homelab",
            name = "Home Lab Direct",
            networkId = "homelab-p2p",
            overlayIp = "fd00:7969:70::cafe/64",
            endpoint = "192.168.1.100:51820"
        )
    )

    private val initialPeers = listOf(
        PeerInfo(
            id = "7f8a9b2c3d4e5f60",
            endpoint = "198.51.100.24:51820",
            rttMs = 18.4,
            handshakeSecsAgo = 12,
            pqKyberState = "ML-KEM-768",
            alias = "eu-central-rel-01"
        ),
        PeerInfo(
            id = "e5d4c3b2a1f0e9d8",
            endpoint = "198.51.100.105:51820",
            rttMs = 28.1,
            handshakeSecsAgo = 6,
            pqKyberState = "ML-KEM-768",
            alias = "us-west-peer-03"
        ),
        PeerInfo(
            id = "1a2b3c4d5e6f7a8b",
            endpoint = "203.0.113.88:51820",
            rttMs = 54.2,
            handshakeSecsAgo = 45,
            pqKyberState = "ML-KEM-768",
            alias = "us-east-rel-02"
        ),
        PeerInfo(
            id = "9c8b7a6f5e4d3c2b",
            endpoint = "192.0.2.142:51820",
            rttMs = 112.8,
            handshakeSecsAgo = 89,
            pqKyberState = "ML-KEM-768",
            alias = "ap-southeast-gw"
        )
    )

    private val _profiles = MutableStateFlow(initialProfiles)
    val profiles: StateFlow<List<Profile>> = _profiles.asStateFlow()

    private val _activeProfile = MutableStateFlow<Profile?>(initialProfiles.first())
    val activeProfile: StateFlow<Profile?> = _activeProfile.asStateFlow()

    private val _vpnState = MutableStateFlow(
        VpnState(
            connected = false,
            overlayIp = initialProfiles.first().overlayIp,
            networkId = initialProfiles.first().networkId,
            rttMs = 0.0,
            downMbps = 0.0,
            upMbps = 0.0,
            status = ConnectionStatus.DISCONNECTED
        )
    )
    val vpnState: StateFlow<VpnState> = _vpnState.asStateFlow()

    private val _peers = MutableStateFlow(initialPeers)
    val peers: StateFlow<List<PeerInfo>> = _peers.asStateFlow()

    fun toggleConnect() {
        if (_vpnState.value.connected) {
            disconnect()
        } else {
            connect()
        }
    }

    fun connect() {
        _vpnState.value = _vpnState.value.copy(
            connected = false,
            status = ConnectionStatus.CONNECTING
        )
        scope.launch {
            delay(500)
            val profile = _activeProfile.value ?: initialProfiles.first()
            _vpnState.value = VpnState(
                connected = true,
                overlayIp = profile.overlayIp,
                networkId = profile.networkId,
                rttMs = 24.5,
                downMbps = 842.1,
                upMbps = 419.8,
                status = ConnectionStatus.CONNECTED
            )
        }
    }

    fun disconnect() {
        _vpnState.value = _vpnState.value.copy(
            connected = false,
            status = ConnectionStatus.DISCONNECTED,
            downMbps = 0.0,
            upMbps = 0.0,
            rttMs = 0.0
        )
    }

    fun switchProfile(profile: Profile) {
        _activeProfile.value = profile
        val current = _vpnState.value
        _vpnState.value = current.copy(
            networkId = profile.networkId,
            overlayIp = profile.overlayIp
        )
    }

    fun updateTelemetry(downMbps: Double, upMbps: Double, rttMs: Double) {
        val current = _vpnState.value
        if (current.connected) {
            _vpnState.value = current.copy(
                downMbps = downMbps,
                upMbps = upMbps,
                rttMs = rttMs
            )
        }
    }
}
