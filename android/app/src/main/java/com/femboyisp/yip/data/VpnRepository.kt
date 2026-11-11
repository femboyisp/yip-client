package com.femboyisp.yip.data

import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log
import com.femboyisp.yip.YipVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject

class VpnRepository(
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
) {
    companion object {
        val current: VpnRepository by lazy { VpnRepository() }

        fun initialize(context: Context): VpnRepository {
            current.setContext(context)
            return current
        }
    }

    private var appContext: Context? = null
    var vpnPrepareHandler: (() -> Boolean)? = null

    fun setContext(context: Context) {
        appContext = context.applicationContext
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

    private val initialDownHistory = listOf(
        140f, 220f, 380f, 510f, 620f, 580f, 730f, 790f, 820f, 850f,
        838f, 845f, 840f, 855f, 842f
    )

    private val initialUpHistory = listOf(
        70f, 110f, 190f, 260f, 310f, 330f, 370f, 395f, 410f, 418f,
        425f, 415f, 420f, 422f, 419f
    )

    private val initialLatencyHistory = listOf(
        29.2f, 27.5f, 32.1f, 26.4f, 25.1f, 27.8f, 24.2f, 24.8f, 25.3f, 24.1f,
        25.0f, 24.5f, 24.2f, 24.6f, 24.5f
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

    private val _telemetry = MutableStateFlow(
        TelemetrySnapshot(
            downHistory = initialDownHistory,
            upHistory = initialUpHistory,
            latencyHistory = initialLatencyHistory,
            fecStats = FecStats(
                recoveredPackets = 14208L,
                unrecoverablePackets = 124L,
                totalPackets = 14332L,
                recoveryRate = 99.13
            ),
            natProbe = NatProbeInfo(
                stunType = StunNatType.PORT_RESTRICTED,
                publicEndpoint = "198.51.100.42:48922",
                localEndpoint = "192.168.1.142:51820",
                holePunchStatus = "Direct Hole-Punched",
                stunRttMs = 14.2
            )
        )
    )
    val telemetry: StateFlow<TelemetrySnapshot> = _telemetry.asStateFlow()

    private val _settings = MutableStateFlow(NetworkSettings())
    val settings: StateFlow<NetworkSettings> = _settings.asStateFlow()

    fun toggleConnect() {
        if (_vpnState.value.connected) {
            disconnect()
        } else {
            connect()
        }
    }

    fun connect() {
        if (vpnPrepareHandler?.invoke() == false) {
            return
        }

        _vpnState.value = _vpnState.value.copy(
            connected = false,
            status = ConnectionStatus.CONNECTING
        )

        val profile = _activeProfile.value ?: initialProfiles.first()

        appContext?.let { ctx ->
            val configJson = JSONObject().apply {
                put("overlay_ipv6", profile.overlayIp.substringBefore("/"))
                put("route_mode", if (_settings.value.splitTunneling) "split" else "mesh")
                put("mtu", 1380)
                if (profile.endpoint.isNotBlank()) {
                    put("endpoint", profile.endpoint)
                }
            }.toString()

            val intent = Intent(ctx, YipVpnService::class.java).apply {
                action = YipVpnService.ACTION_CONNECT
                putExtra(YipVpnService.EXTRA_CONFIG_JSON, configJson)
            }
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    ctx.startForegroundService(intent)
                } else {
                    ctx.startService(intent)
                }
            } catch (e: Exception) {
                Log.e("VpnRepository", "Failed to start YipVpnService: ${e.message}", e)
            }
        }

        scope.launch {
            delay(500)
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

        appContext?.let { ctx ->
            val intent = Intent(ctx, YipVpnService::class.java).apply {
                action = YipVpnService.ACTION_DISCONNECT
            }
            try {
                ctx.startService(intent)
            } catch (e: Exception) {
                Log.e("VpnRepository", "Failed to stop YipVpnService: ${e.message}", e)
            }
        }
    }

    fun switchProfile(profile: Profile) {
        _activeProfile.value = profile
        val current = _vpnState.value
        _vpnState.value = current.copy(
            networkId = profile.networkId,
            overlayIp = profile.overlayIp
        )
    }

    fun enrollProfile(profile: Profile) {
        _profiles.value = _profiles.value + profile
        switchProfile(profile)
    }

    fun enrollProfile(
        name: String,
        networkId: String,
        overlayIp: String = "fd00:7969:70::1/64",
        endpoint: String = ""
    ): Profile {
        val newProfile = Profile(
            id = "prof-${System.currentTimeMillis()}",
            name = name,
            networkId = networkId,
            overlayIp = overlayIp,
            endpoint = endpoint
        )
        enrollProfile(newProfile)
        return newProfile
    }

    fun setSplitTunneling(enabled: Boolean) {
        _settings.value = _settings.value.copy(splitTunneling = enabled)
    }

    fun setDaitaMode(mode: DaitaMode) {
        _settings.value = _settings.value.copy(daitaMode = mode)
    }

    fun updateTelemetry(downMbps: Double, upMbps: Double, rttMs: Double) {
        val current = _vpnState.value
        if (current.connected) {
            _vpnState.value = current.copy(
                downMbps = downMbps,
                upMbps = upMbps,
                rttMs = rttMs
            )

            val currentTele = _telemetry.value
            val newDown = (currentTele.downHistory + downMbps.toFloat()).takeLast(30)
            val newUp = (currentTele.upHistory + upMbps.toFloat()).takeLast(30)
            val newLatency = (currentTele.latencyHistory + rttMs.toFloat()).takeLast(30)

            _telemetry.value = currentTele.copy(
                downHistory = newDown,
                upHistory = newUp,
                latencyHistory = newLatency
            )
        }
    }
}
