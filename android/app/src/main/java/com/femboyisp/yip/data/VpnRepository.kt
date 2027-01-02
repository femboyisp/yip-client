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
import kotlinx.coroutines.flow.update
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
        // Stored profiles that couldn't be read are tried again on the next
        // call. Until then nothing is added or saved over them.
        loaded = loadPersistedProfiles()
        _profilesUnreadable.value = if (loaded) null else PROFILES_UNREADABLE
    }

    private val _profilesUnreadable = MutableStateFlow<String?>(null)

    /** Why the stored profiles couldn't be read, null if they were. */
    val profilesUnreadable: StateFlow<String?> = _profilesUnreadable.asStateFlow()

    /** Reads the stored profiles again after a failed read. */
    fun retryLoadingProfiles() {
        scope.launch(Dispatchers.IO) { ensureLoaded() }
    }

    /**
     * Starts with an empty list after a failed read, once the user confirmed
     * it. The unreadable data is kept under another name, not deleted.
     */
    fun startOverUnreadableProfiles() {
        scope.launch(Dispatchers.IO) { setAsideUnreadableProfiles() }
    }

    @Synchronized
    private fun setAsideUnreadableProfiles() {
        val ctx = appContext ?: return
        ensureLoaded()
        if (_profilesUnreadable.value == null) return
        try {
            com.femboyisp.yip.security.KeystoreVault.setAside(ctx, "enrolled_profiles")
        } catch (e: Exception) {
            _saveError.value = "Your saved networks could not be set aside: ${e.message}"
            return
        }
        ensureLoaded()
    }

    private val _saveError = MutableStateFlow<String?>(null)

    /** Why the last save of the profiles failed, null if it worked. */
    val saveError: StateFlow<String?> = _saveError.asStateFlow()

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

    // The id of the profile the running (or starting) tunnel was started
    // with; null when no tunnel runs. It can differ from the active profile
    // once the user switches profiles while connected. After an app restart
    // with the service still running, the service reports it again
    // (onTunnelConnected).
    private val _tunnelProfileId = MutableStateFlow<String?>(null)
    val tunnelProfileId: StateFlow<String?> = _tunnelProfileId.asStateFlow()

    /** Why the last attempt to connect failed; null once another one starts. */
    private val _connectError = MutableStateFlow<String?>(null)
    val connectError: StateFlow<String?> = _connectError.asStateFlow()

    /**
     * The app came back while the service kept the tunnel running: take the
     * profile id the service reports, so removing that profile still stops
     * the tunnel.
     */
    fun restoreRunningTunnel(profileId: String?) {
        if (!profileId.isNullOrBlank() && _tunnelProfileId.value == null) {
            _tunnelProfileId.value = profileId
            if (_vpnState.value.status == ConnectionStatus.DISCONNECTED) {
                _vpnState.update { it.copy(connected = true, status = ConnectionStatus.CONNECTED) }
            }
            showStoredAddress()
        }
    }

    /**
     * The network and address on screen, from the stored profiles: those of
     * the profile the tunnel runs on, else of the active one. While a tunnel
     * runs they stay as they are when the user switches or removes another
     * profile, so the app never shows a network it is not connected to.
     */
    private fun showStoredAddress() {
        val tunnelId = _tunnelProfileId.value
        val shown = if (tunnelId == null) {
            _activeProfile.value
        } else {
            _profiles.value.firstOrNull { it.id == tunnelId } ?: return
        }
        _vpnState.update { it.copy(networkId = shown?.networkId, overlayIp = shown?.overlayIp) }
    }

    fun toggleConnect() {
        if (_vpnState.value.status != ConnectionStatus.DISCONNECTED) {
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
            _connectError.value = "This profile has no network ID or address."
            _vpnState.update { it.copy(
                connected = false,
                status = ConnectionStatus.DISCONNECTED
            ) }
            return
        }

        _connectError.value = null
        if (vpnPrepareHandler?.invoke() == false) {
            return
        }

        _vpnState.update { it.copy(
            connected = false,
            status = ConnectionStatus.CONNECTING
        ) }
        _tunnelProfileId.value = profile.id

        appContext?.let { ctx ->
            val configJson = JSONObject().apply {
                // Handed back by the service in onTunnelConnected.
                put("profile_id", profile.id)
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
                if (profile.localPqSeedHex.isNotBlank()) {
                    put("local_pq_seed", profile.localPqSeedHex)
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
                _connectError.value = "Could not connect: ${e.message}"
                _vpnState.update { it.copy(
                    connected = false,
                    status = ConnectionStatus.DISCONNECTED
                ) }
                _peers.value = emptyList()
                _tunnelProfileId.value = null
            }
        }
    }

    fun onTunnelConnected(overlayIp: String, networkId: String, profileId: String? = null) {
        if (!profileId.isNullOrBlank()) {
            _tunnelProfileId.value = profileId
        }
        _connectError.value = null
        _vpnState.update { it.copy(
            connected = true,
            status = ConnectionStatus.CONNECTED,
            overlayIp = overlayIp,
            networkId = networkId,
            // Nothing measured on this tunnel yet.
            downMbps = null,
            upMbps = null,
            rttMs = null
        ) }
        // The last tunnel's readings are not this one's.
        _telemetry.value = _telemetry.value.copy(
            downHistory = emptyList(),
            upHistory = emptyList(),
            latencyHistory = emptyList()
        )
    }

    /** A start that failed, with the reason to show. */
    fun onTunnelFailed(reason: String) {
        onTunnelDisconnected()
        _connectError.value = "Could not connect: $reason"
    }

    fun onTunnelDisconnected() {
        _tunnelProfileId.value = null
        _vpnState.update { it.copy(
            connected = false,
            status = ConnectionStatus.DISCONNECTED,
            downMbps = null,
            upMbps = null,
            rttMs = null
        ) }
        showStoredAddress()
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
        _vpnState.update { it.copy(
            downMbps = downMbps,
            upMbps = upMbps,
            rttMs = rttMs
        ) }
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
        _tunnelProfileId.value = null
        _vpnState.update { it.copy(
            connected = false,
            status = ConnectionStatus.DISCONNECTED,
            downMbps = null,
            upMbps = null,
            rttMs = null
        ) }
        showStoredAddress()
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

    /**
     * Whether removing profile `id` stops the tunnel: it was started with
     * that profile, whatever the active profile is by now.
     */
    fun removalStopsTunnel(id: String): Boolean = _tunnelProfileId.value == id

    /** The saved profiles, loaded first if they are not yet. */
    @Synchronized
    fun loadedProfiles(): List<Profile> {
        ensureLoaded()
        return _profiles.value
    }

    // Every change to the profile list or the active profile holds this
    // object's lock, so a restore (#114) can't race another change.
    @Synchronized
    fun switchProfile(profile: Profile) {
        ensureLoaded()
        _activeProfile.value = profile
        if (_tunnelProfileId.value == null) showStoredAddress()
        _settings.value = _settings.value.copy(
            routeMode = profile.routeMode,
            splitTunneling = (profile.routeMode == RouteMode.SPLIT_TUNNEL)
        )
        savePersistedProfiles()
    }

    // Every change to the profile list or the active profile holds this
    // object's lock, so a restore (#114) can't race another change.
    //
    // Adds an enrolled profile. It never replaces a profile with the same
    // id and never switches to the new one: switching is the user's choice,
    // made with switchProfile after they confirm it.
    @Synchronized
    fun enrollProfile(profile: Profile): EnrolResult {
        ensureLoaded()
        _profilesUnreadable.value?.let { return EnrolResult.Refused(it) }
        if (_profiles.value.any { it.id == profile.id }) {
            return EnrolResult.Refused(
                "A profile with this id already exists. It was not replaced."
            )
        }
        _profiles.value = _profiles.value + profile
        savePersistedProfiles()
        return EnrolResult.Added(profile)
    }

    // Every change to the profile list or the active profile holds this
    // object's lock, so a restore (#114) can't race another change.
    @Synchronized
    fun updateProfile(profile: Profile) {
        ensureLoaded()
        if (_profilesUnreadable.value != null) return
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
        // The tunnel was started with this profile: it is stopped (the UI
        // asks first, see removalStopsTunnel), never left running on a
        // removed profile. The service keeps no config of its own, so
        // nothing can start it again.
        if (removalStopsTunnel(id)) {
            disconnect()
        }
        if (_activeProfile.value?.id == id) {
            // No other profile is picked by itself: the user chooses one.
            _activeProfile.value = null
            if (_tunnelProfileId.value == null) showStoredAddress()
            savePersistedProfiles()
        } else {
            savePersistedProfiles()
        }
    }

    private val persistLock = Any()
    private var persistGeneration = 0L
    private var persistedGeneration = 0L

    internal fun profilesJson(list: List<Profile>): String {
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
                if (p.localPqSeedHex.isNotBlank()) put("localPqSeedHex", p.localPqSeedHex)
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
            check(_profilesUnreadable.value == null) { PROFILES_UNREADABLE }
            if (generation < persistedGeneration) return false
            com.femboyisp.yip.security.KeystoreVault.saveSecureString(ctx, "enrolled_profiles", profilesJson(list), sync)
            // "No active profile" is stored too (as NO_ACTIVE_PROFILE), so the
            // next start does not pick one by itself.
            com.femboyisp.yip.security.KeystoreVault.saveSecureString(
                ctx, "active_profile_id", activeId ?: NO_ACTIVE_PROFILE, sync
            )
            persistedGeneration = generation
            _saveError.value = null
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
                _saveError.value = "Your networks could not be saved: ${e.message}"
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
        val tunnelUsesProfile =
            _tunnelProfileId.value == profile.id && _vpnState.value.status != ConnectionStatus.DISCONNECTED
        if (isActive) {
            _activeProfile.value = profile
            if (!tunnelUsesProfile) {
                // What switchProfile derives from the active profile. While
                // the tunnel runs on this profile the live values stay until
                // the reconnect.
                if (_tunnelProfileId.value == null) showStoredAddress()
                _settings.value = _settings.value.copy(
                    routeMode = profile.routeMode,
                    splitTunneling = (profile.routeMode == RouteMode.SPLIT_TUNNEL)
                )
            }
        }
        return tunnelUsesProfile
    }

    // Every change to the profile list or the active profile holds this
    // object's lock, so a restore (#114) can't race another change.
    @Synchronized
    private fun loadPersistedProfiles(): Boolean {
        val ctx = appContext ?: return true
        val savedDns = com.femboyisp.yip.security.KeystoreVault.loadSecureString(ctx, "dns_servers")
        if (!savedDns.isNullOrBlank()) {
            _settings.value = _settings.value.copy(dnsServers = savedDns)
        }
        val profilesJson = com.femboyisp.yip.security.KeystoreVault.loadSecureString(ctx, "enrolled_profiles")
            ?: return !com.femboyisp.yip.security.KeystoreVault.hasSecureString(ctx, "enrolled_profiles")
        val activeId = com.femboyisp.yip.security.KeystoreVault.loadSecureString(ctx, "active_profile_id")
        try {
            val list = profilesFromJson(profilesJson)
            _profiles.value = list
            val active = storedActiveProfile(list, activeId)
            if (active != null) {
                _activeProfile.value = active
                _settings.value = _settings.value.copy(
                    routeMode = active.routeMode,
                    splitTunneling = (active.routeMode == RouteMode.SPLIT_TUNNEL)
                )
            }
            showStoredAddress()
        } catch (e: Exception) {
            Log.w("VpnRepository", "Failed to deserialize enrolled profiles: ${e.message}")
            return false
        }
        return true
    }

    fun enrollProfile(
        name: String,
        networkId: String,
        overlayIp: String = "fd00:7969:70::1/64",
        endpoint: String = ""
    ): EnrolResult {
        val newProfile = Profile(
            id = com.femboyisp.yip.qr.TicketEnrolment.randomProfileId(),
            name = name,
            networkId = networkId,
            overlayIp = overlayIp,
            endpoint = endpoint
        )
        return enrollProfile(newProfile)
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

/** The outcome of adding an enrolled profile. */
sealed class EnrolResult {
    data class Added(val profile: Profile) : EnrolResult()
    data class Refused(val reason: String) : EnrolResult()
}

internal const val PROFILES_UNREADABLE =
    "Your saved networks can't be read right now. They are left as they are, and nothing can be added or changed. " +
        "Try again, or restart the phone. If that doesn't help, start over and restore your key backup."

/** The stored profiles; throws if the text is damaged. */
internal fun profilesFromJson(json: String): List<Profile> {
    val array = org.json.JSONArray(json)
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
                localPqSeedHex = obj.optString("localPqSeedHex", ""),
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
    return list
}

/** Stored as the active profile id when no profile is active. */
internal const val NO_ACTIVE_PROFILE = "-"

/**
 * The active profile at start: only the one whose id was stored. With "no
 * active profile" stored, no id stored, or an id that matches nothing, no
 * profile is active: the app never picks one by itself, so a profile added
 * without switching never becomes active unasked.
 */
internal fun storedActiveProfile(profiles: List<Profile>, storedId: String?): Profile? =
    if (storedId.isNullOrBlank() || storedId == NO_ACTIVE_PROFILE) null else profiles.firstOrNull { it.id == storedId }

/** What the main tunnel button does. */
enum class MainButtonAction { TOGGLE, DISCONNECT, OPEN_PROFILES, OPEN_SCANNER }

/**
 * With an active profile the button connects or disconnects. Without one it
 * still stops a running or starting tunnel (after the active profile was
 * removed, say), else opens the profile list when there are profiles, and
 * the scanner only when there are none.
 */
fun mainButtonAction(status: ConnectionStatus, hasActiveProfile: Boolean, hasProfiles: Boolean): MainButtonAction =
    when {
        hasActiveProfile -> MainButtonAction.TOGGLE
        status != ConnectionStatus.DISCONNECTED -> MainButtonAction.DISCONNECT
        hasProfiles -> MainButtonAction.OPEN_PROFILES
        else -> MainButtonAction.OPEN_SCANNER
    }

/**
 * What the tunnel screen says while the tunnel runs on a profile other than
 * the active one, null otherwise.
 */
fun tunnelNotice(status: ConnectionStatus, tunnelProfile: Profile?, activeProfile: Profile?): String? {
    if (status == ConnectionStatus.DISCONNECTED || tunnelProfile == null || tunnelProfile.id == activeProfile?.id) {
        return null
    }
    val safe = com.femboyisp.yip.qr.TicketEnrolment::displaySafe
    val state = if (status == ConnectionStatus.CONNECTED) "Connected to" else "Connecting to"
    val next = activeProfile?.let { " Disconnect and connect again to use \"${safe(it.name)}\"." }.orEmpty()
    return "$state \"${safe(tunnelProfile.name)}\".$next"
}
