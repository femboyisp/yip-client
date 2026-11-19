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
            endpoint = "vpn.femboy.network:443"
        ),
        Profile(
            id = "prof-alpha",
            name = "Alpha Testnet",
            networkId = "yip-mesh-alpha",
            overlayIp = "fd00:7969:70::beef/64",
            endpoint = "alpha.yip.network:443"
        ),
        Profile(
            id = "prof-homelab",
            name = "Home Lab Direct",
            networkId = "homelab-p2p",
            overlayIp = "fd00:7969:70::cafe/64",
            endpoint = "192.168.1.100:443"
        )
    )

    private val initialPeers = emptyList<PeerInfo>()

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
            downHistory = emptyList(),
            upHistory = emptyList(),
            latencyHistory = emptyList(),
            fecStats = FecStats(),
            natProbe = NatProbeInfo()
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
                _vpnState.value = _vpnState.value.copy(
                    connected = false,
                    status = ConnectionStatus.DISCONNECTED
                )
            }
        }
    }

    fun onTunnelConnected(overlayIp: String, networkId: String) {
        _vpnState.value = _vpnState.value.copy(
            connected = true,
            status = ConnectionStatus.CONNECTED,
            overlayIp = overlayIp,
            networkId = networkId,
            downMbps = 0.0,
            upMbps = 0.0,
            rttMs = 0.0
        )
    }

    fun onTunnelDisconnected() {
        _vpnState.value = _vpnState.value.copy(
            connected = false,
            status = ConnectionStatus.DISCONNECTED,
            downMbps = 0.0,
            upMbps = 0.0,
            rttMs = 0.0
        )
    }

    fun updateTelemetryFromStats(
        downMbps: Double,
        upMbps: Double,
        rttMs: Double,
        recoveredPackets: Long,
        unrecoverablePackets: Long,
        peersList: List<PeerInfo>
    ) {
        _vpnState.value = _vpnState.value.copy(
            downMbps = downMbps,
            upMbps = upMbps,
            rttMs = rttMs
        )
        val current = _telemetry.value
        val newDown = (current.downHistory + downMbps.toFloat()).takeLast(30)
        val newUp = (current.upHistory + upMbps.toFloat()).takeLast(30)
        val newLat = (current.latencyHistory + rttMs.toFloat()).takeLast(30)
        val total = recoveredPackets + unrecoverablePackets
        val rate = if (total > 0L) (recoveredPackets.toDouble() / total.toDouble() * 100.0) else 0.0

        _telemetry.value = current.copy(
            downHistory = newDown,
            upHistory = newUp,
            latencyHistory = newLat,
            fecStats = FecStats(
                recoveredPackets = recoveredPackets,
                unrecoverablePackets = unrecoverablePackets,
                totalPackets = total,
                recoveryRate = kotlin.math.round(rate * 10.0) / 10.0
            )
        )
        _peers.value = peersList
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
