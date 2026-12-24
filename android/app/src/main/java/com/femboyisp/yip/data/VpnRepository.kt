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
        scope.launch(Dispatchers.IO) {
            ensureLoaded()
        }
    }

    private var loaded = false

    /**
     * Loads the stored profiles once, under the profile lock. Every change
     * calls it first, so a change made before the background load finished
     * (a deep-link enrol at start, say) can't be overwritten by the load or
     * save a list missing the stored profiles. Later activity recreations
     * don't reload over unsaved state.
     */
    @Synchronized
    private fun ensureLoaded() {
        if (loaded || appContext == null) return
        loaded = true
        loadPersistedProfiles()
    }

    private val initialProfiles = emptyList<Profile>()
    private val initialPeers = emptyList<PeerInfo>()

    private val _profiles = MutableStateFlow(initialProfiles)
    val profiles: StateFlow<List<Profile>> = _profiles.asStateFlow()

    private val _activeProfile = MutableStateFlow<Profile?>(null)
    val activeProfile: StateFlow<Profile?> = _activeProfile.asStateFlow()

    private val _vpnState = MutableStateFlow(
        VpnState(
            connected = false,
            overlayIp = null,
            networkId = null,
            // Nothing measured yet: null (a dash), not 0.0 or "<1 ms".
            rttMs = null,
            downMbps = null,
            upMbps = null,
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
            packetStats = PacketStats(),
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
        val profile = _activeProfile.value
        val overlayIp = profile?.overlayIp?.substringBefore("/")?.trim()
        val networkId = profile?.networkId?.trim()
        if (profile == null || overlayIp.isNullOrBlank() || networkId.isNullOrBlank()) {
            Log.w("VpnRepository", "Cannot connect: Invalid or missing profile credentials")
            _vpnState.value = _vpnState.value.copy(
                connected = false,
                status = ConnectionStatus.DISCONNECTED
            )
            return
        }

        if (vpnPrepareHandler?.invoke() == false) {
            return
        }

        _vpnState.value = _vpnState.value.copy(
            connected = false,
            status = ConnectionStatus.CONNECTING
        )

        appContext?.let { ctx ->
            val configJson = JSONObject().apply {
                put("overlay_ipv6", profile.overlayIp.substringBefore("/"))
                put("network_id", profile.networkId)
                put("route_mode", _settings.value.routeMode.effective().wireValue)
                put("dns_servers", org.json.JSONArray(_settings.value.parsedDnsServers()))
                put("mtu", 1380)
                if (profile.endpoint.isNotBlank()) {
                    put("endpoint", profile.endpoint)
                }
                if (profile.caPublic.isNotBlank()) {
                    put("ca_public", profile.caPublic)
                }
                if (profile.memberCertHex.isNotBlank()) {
                    put("cert", profile.memberCertHex)
                }
                if (profile.rootsHex.isNotBlank()) {
                    put("roots", profile.rootsHex)
                }
                if (profile.localPrivateHex.isNotBlank()) {
                    put("local_private", profile.localPrivateHex)
                }
                if (profile.memberSignPrivateHex.isNotBlank()) {
                    put("member_sign_private", profile.memberSignPrivateHex)
                }
                if (profile.obfPskHex.isNotBlank()) {
                    put("obf_psk", profile.obfPskHex)
                }
                if (profile.controlUrl.isNotBlank()) {
                    put("control_url", profile.controlUrl)
                }
                if (profile.controlTicket.isNotBlank()) {
                    put("control_ticket", profile.controlTicket)
                }
                if (profile.nodeId.isNotBlank()) {
                    put("node_id", profile.nodeId)
                }
                if (profile.relays.isNotEmpty()) {
                    put("relays", org.json.JSONArray(profile.relays))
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
                _peers.value = emptyList()
            }
        }
    }

    fun onTunnelConnected(overlayIp: String, networkId: String) {
        _vpnState.value = _vpnState.value.copy(
            connected = true,
            status = ConnectionStatus.CONNECTED,
            overlayIp = overlayIp,
            networkId = networkId,
            // Nothing measured on this tunnel yet.
            downMbps = null,
            upMbps = null,
            rttMs = null
        )
        // The last tunnel's readings are not this one's.
        _telemetry.value = _telemetry.value.copy(
            downHistory = emptyList(),
            upHistory = emptyList(),
            latencyHistory = emptyList()
        )
    }

    fun onTunnelDisconnected() {
        _vpnState.value = _vpnState.value.copy(
            connected = false,
            status = ConnectionStatus.DISCONNECTED,
            downMbps = null,
            upMbps = null,
            rttMs = null
        )
        // No tunnel, no peers: the last list is not shown as current.
        _peers.value = emptyList()
    }

    /** Average over measured peers (0 below 1 ms counts); null when none is. */
    fun computeAveragePeerRttMs(peersList: List<PeerInfo>): Double? {
        val measured = peersList.mapNotNull { it.rttMs }
        return if (measured.isNotEmpty()) {
            kotlin.math.round(measured.average() * 10.0) / 10.0
        } else {
            null
        }
    }

    fun updateTelemetryFromStats(
        downMbps: Double?,
        upMbps: Double?,
        rttMs: Double?,
        rxPackets: Long,
        replayDrops: Long,
        peersList: List<PeerInfo>
    ) {
        _vpnState.value = _vpnState.value.copy(
            downMbps = downMbps,
            upMbps = upMbps,
            rttMs = rttMs
        )
        val current = _telemetry.value
        // An unmeasured rate is a null sample: a gap in the graph, not 0.
        val newDown = (current.downHistory + downMbps?.toFloat()).takeLast(30)
        val newUp = (current.upHistory + upMbps?.toFloat()).takeLast(30)
        // Only measured readings go into the history.
        val newLat = if (rttMs != null) (current.latencyHistory + rttMs.toFloat()).takeLast(30) else current.latencyHistory

        _telemetry.value = current.copy(
            downHistory = newDown,
            upHistory = newUp,
            latencyHistory = newLat,
            packetStats = PacketStats(
                rxPackets = rxPackets,
                replayDrops = replayDrops
            )
        )
        _peers.value = peersList
    }

    fun disconnect() {
        _vpnState.value = _vpnState.value.copy(
            connected = false,
            status = ConnectionStatus.DISCONNECTED,
            downMbps = null,
            upMbps = null,
            rttMs = null
        )
        _peers.value = emptyList()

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

    // Every change to the profile list or the active profile holds this
    // object's lock, so a restore (#114) can't race another change.
    @Synchronized
    fun switchProfile(profile: Profile) {
        ensureLoaded()
        _activeProfile.value = profile
        val current = _vpnState.value
        _vpnState.value = current.copy(
            networkId = profile.networkId,
            overlayIp = profile.overlayIp
        )
        _settings.value = _settings.value.copy(
            routeMode = profile.routeMode,
            splitTunneling = (profile.routeMode == RouteMode.SPLIT_TUNNEL)
        )
        savePersistedProfiles()
    }

    // Every change to the profile list or the active profile holds this
    // object's lock, so a restore (#114) can't race another change.
    @Synchronized
    fun enrollProfile(profile: Profile) {
        ensureLoaded()
        val updated = _profiles.value.filter { it.id != profile.id } + profile
        _profiles.value = updated
        switchProfile(profile)
    }

    // Every change to the profile list or the active profile holds this
    // object's lock, so a restore (#114) can't race another change.
    @Synchronized
    fun updateProfile(profile: Profile) {
        ensureLoaded()
        val current = _profiles.value
        val updated = if (current.any { it.id == profile.id }) {
            current.map { if (it.id == profile.id) profile else it }
        } else {
            current + profile
        }
        _profiles.value = updated
        if (_activeProfile.value?.id == profile.id) {
            switchProfile(profile)
        } else {
            savePersistedProfiles()
        }
    }

    // Every change to the profile list or the active profile holds this
    // object's lock, so a restore (#114) can't race another change.
    @Synchronized
    fun removeProfile(id: String) {
        ensureLoaded()
        val updated = _profiles.value.filter { it.id != id }
        _profiles.value = updated
        if (_activeProfile.value?.id == id) {
            val next = updated.firstOrNull()
            if (next != null) {
                switchProfile(next)
            } else {
                _activeProfile.value = null
                _vpnState.value = _vpnState.value.copy(networkId = null, overlayIp = null)
                savePersistedProfiles()
            }
        } else {
            savePersistedProfiles()
        }
    }

    private val persistLock = Any()
    private var persistGeneration = 0L
    private var persistedGeneration = 0L

    private fun profilesJson(list: List<Profile>): String {
        val array = org.json.JSONArray()
        for (p in list) {
            val obj = JSONObject().apply {
                put("id", p.id)
                put("name", p.name)
                put("networkId", p.networkId)
                put("overlayIp", p.overlayIp)
                put("endpoint", p.endpoint)
                put("routeMode", p.routeMode.wireValue)
                if (p.caPublic.isNotBlank()) put("caPublic", p.caPublic)
                if (p.memberCertHex.isNotBlank()) put("memberCertHex", p.memberCertHex)
                if (p.rootsHex.isNotBlank()) put("rootsHex", p.rootsHex)
                if (p.localPrivateHex.isNotBlank()) put("localPrivateHex", p.localPrivateHex)
                if (p.memberSignPrivateHex.isNotBlank()) put("memberSignPrivateHex", p.memberSignPrivateHex)
                if (p.obfPskHex.isNotBlank()) put("obfPskHex", p.obfPskHex)
                if (p.controlUrl.isNotBlank()) put("controlUrl", p.controlUrl)
                if (p.controlTicket.isNotBlank()) put("controlTicket", p.controlTicket)
                if (p.nodeId.isNotBlank()) put("nodeId", p.nodeId)
                if (p.relays.isNotEmpty()) put("relays", org.json.JSONArray(p.relays))
            }
            array.put(obj)
        }
        return array.toString()
    }

    /**
     * Writes `list` unless a later save already wrote. Saves are numbered when
     * taken, so a slow background save can't overwrite a newer one.
     */
    /** Returns false when a newer save already wrote, so this one was skipped. */
    private fun persist(ctx: Context, generation: Long, list: List<Profile>, activeId: String?, sync: Boolean): Boolean {
        synchronized(persistLock) {
            if (generation < persistedGeneration) return false
            com.femboyisp.yip.security.KeystoreVault.saveSecureString(ctx, "enrolled_profiles", profilesJson(list), sync)
            activeId?.let { id ->
                com.femboyisp.yip.security.KeystoreVault.saveSecureString(ctx, "active_profile_id", id, sync)
            }
            persistedGeneration = generation
            return true
        }
    }

    private fun nextGeneration(): Long = synchronized(persistLock) { ++persistGeneration }

    private fun savePersistedProfiles() {
        val ctx = appContext ?: return
        val currentProfiles = _profiles.value
        val activeId = _activeProfile.value?.id
        val generation = nextGeneration()
        scope.launch(Dispatchers.IO) {
            try {
                persist(ctx, generation, currentProfiles, activeId, sync = false)
            } catch (e: Exception) {
                Log.e("VpnRepository", "Failed to persist profiles: ${e.message}", e)
            }
        }
    }

    /**
     * Saves a profile restored from a key backup (#114), as one step with the
     * check that the profiles are still the ones Rust compared against.
     * Written to disk before returning; throws on any failure, and then
     * nothing changed. Never switches profile. Returns true when the replaced
     * profile is the one the running tunnel uses, so it needs a reconnect.
     * Call off the main thread.
     */
    @Synchronized
    fun saveRestoredProfile(snapshot: List<Profile>, profile: Profile): Boolean {
        ensureLoaded()
        check(_profiles.value == snapshot) {
            "Your profiles changed while restoring. Open the backup again."
        }
        val updated = if (snapshot.any { it.id == profile.id }) {
            snapshot.map { if (it.id == profile.id) profile else it }
        } else {
            snapshot + profile
        }
        val ctx = appContext
        if (ctx != null) {
            check(persist(ctx, nextGeneration(), updated, _activeProfile.value?.id, sync = true)) {
                "Your profiles changed while restoring. Open the backup again."
            }
        }
        _profiles.value = updated
        val isActive = _activeProfile.value?.id == profile.id
        val connected = _vpnState.value.connected
        if (isActive) {
            _activeProfile.value = profile
            if (!connected) {
                // What switchProfile derives from the active profile. While
                // connected the live values stay until the reconnect.
                _vpnState.value = _vpnState.value.copy(
                    networkId = profile.networkId,
                    overlayIp = profile.overlayIp
                )
                _settings.value = _settings.value.copy(
                    routeMode = profile.routeMode,
                    splitTunneling = (profile.routeMode == RouteMode.SPLIT_TUNNEL)
                )
            }
        }
        return isActive && connected
    }

    // Every change to the profile list or the active profile holds this
    // object's lock, so a restore (#114) can't race another change.
    @Synchronized
    private fun loadPersistedProfiles() {
        val ctx = appContext ?: return
        val savedDns = com.femboyisp.yip.security.KeystoreVault.loadSecureString(ctx, "dns_servers")
        if (!savedDns.isNullOrBlank()) {
            _settings.value = _settings.value.copy(dnsServers = savedDns)
        }
        val profilesJson = com.femboyisp.yip.security.KeystoreVault.loadSecureString(ctx, "enrolled_profiles") ?: return
        val activeId = com.femboyisp.yip.security.KeystoreVault.loadSecureString(ctx, "active_profile_id")
        try {
            val array = org.json.JSONArray(profilesJson)
            val list = mutableListOf<Profile>()
            for (i in 0 until array.length()) {
                val obj = array.getJSONObject(i)
                list.add(
                    Profile(
                        id = obj.getString("id"),
                        name = obj.getString("name"),
                        networkId = obj.getString("networkId"),
                        overlayIp = obj.getString("overlayIp"),
                        endpoint = obj.optString("endpoint", ""),
                        routeMode = RouteMode.from(obj.optString("routeMode", "MeshOnly")),
                        caPublic = obj.optString("caPublic", ""),
                        memberCertHex = obj.optString("memberCertHex", ""),
                        rootsHex = obj.optString("rootsHex", ""),
                        localPrivateHex = obj.optString("localPrivateHex", ""),
                        memberSignPrivateHex = obj.optString("memberSignPrivateHex", ""),
                        obfPskHex = obj.optString("obfPskHex", ""),
                        controlUrl = obj.optString("controlUrl", ""),
                        controlTicket = obj.optString("controlTicket", ""),
                        nodeId = obj.optString("nodeId", ""),
                        relays = buildList {
                            val arr = obj.optJSONArray("relays")
                            if (arr != null) {
                                for (j in 0 until arr.length()) {
                                    val r = arr.optString(j, "").trim()
                                    if (r.isNotEmpty()) add(r)
                                }
                            }
                        }
                    )
                )
            }
            _profiles.value = list
            val matched = if (!activeId.isNullOrBlank()) list.firstOrNull { it.id == activeId } else null
            val active = matched ?: list.firstOrNull()
            if (active != null) {
                _activeProfile.value = active
                val current = _vpnState.value
                _vpnState.value = current.copy(
                    networkId = active.networkId,
                    overlayIp = active.overlayIp
                )
                _settings.value = _settings.value.copy(
                    routeMode = active.routeMode,
                    splitTunneling = (active.routeMode == RouteMode.SPLIT_TUNNEL)
                )
            }
        } catch (e: Exception) {
            Log.w("VpnRepository", "Failed to deserialize enrolled profiles: ${e.message}")
        }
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
        _settings.value = _settings.value.copy(
            splitTunneling = enabled,
            routeMode = if (enabled) RouteMode.SPLIT_TUNNEL else RouteMode.MESH_ONLY
        )
    }

    fun setRouteMode(mode: RouteMode) {
        _settings.value = _settings.value.copy(
            routeMode = mode,
            splitTunneling = (mode == RouteMode.SPLIT_TUNNEL)
        )
    }

    fun setDnsServers(raw: String) {
        _settings.value = _settings.value.copy(dnsServers = raw)
        val ctx = appContext ?: return
        scope.launch(Dispatchers.IO) {
            try {
                com.femboyisp.yip.security.KeystoreVault.saveSecureString(ctx, "dns_servers", raw)
            } catch (e: Exception) {
                Log.w("VpnRepository", "Failed to persist DNS servers: ${e.message}")
            }
        }
    }

    fun setDaitaMode(mode: DaitaMode) {
        _settings.value = _settings.value.copy(daitaMode = mode)
    }

    fun updateTelemetry(downMbps: Double?, upMbps: Double?, rttMs: Double?) {
        val current = _vpnState.value
        if (current.connected) {
            _vpnState.value = current.copy(
                downMbps = downMbps,
                upMbps = upMbps,
                rttMs = rttMs
            )

            val currentTele = _telemetry.value
            // An unmeasured rate is a null sample: a gap, not 0.
            val newDown = (currentTele.downHistory + downMbps?.toFloat()).takeLast(30)
            val newUp = (currentTele.upHistory + upMbps?.toFloat()).takeLast(30)
            val newLatency = if (rttMs != null) {
                (currentTele.latencyHistory + rttMs.toFloat()).takeLast(30)
            } else {
                currentTele.latencyHistory
            }

            _telemetry.value = currentTele.copy(
                downHistory = newDown,
                upHistory = newUp,
                latencyHistory = newLatency
            )
        }
    }
}
