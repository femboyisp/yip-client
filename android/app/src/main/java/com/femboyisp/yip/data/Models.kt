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
    /** Average over measured peers; null until one is measured. */
    val rttMs: Double? = null,
    /** Measured between two counter readings; null (shown as a dash) until then, never 0.0. */
    val downMbps: Double? = null,
    val upMbps: Double? = null,
    val status: ConnectionStatus = if (connected) ConnectionStatus.CONNECTED else ConnectionStatus.DISCONNECTED
)

data class PeerInfo(
    val id: String,
    val endpoint: String,
    /** null until measured; 0 is a real reading below 1 ms. */
    val rttMs: Double?,
    /** Seconds since the peer was last heard from. */
    val handshakeSecsAgo: Long,
    val pqKyberState: String,
    val alias: String? = null,
    /** The alias is the controller's suggestion, signed by nobody. */
    val nameUnverified: Boolean = false,
    /** A handshake completed; until then [handshakeSecsAgo] means nothing. */
    val handshakeSeen: Boolean = true
) {
    /** Whether an RTT was measured. */
    val rttMeasured: Boolean get() = rttMs != null

    /** Heard from lately. An idle yipd sends a packet well within this time. */
    val online: Boolean get() = handshakeSeen && handshakeSecsAgo <= ONLINE_SECS
}

/** How long a silent peer still counts as online. */
const val ONLINE_SECS = 180L

/** When a peer was last heard from, in words. */
fun lastHeard(peer: PeerInfo): String {
    val secs = peer.handshakeSecsAgo
    return when {
        !peer.handshakeSeen -> "no answer yet"
        secs < 60 -> "last heard ${secs}s ago"
        secs < 3600 -> "last heard ${secs / 60} min ago"
        else -> "last heard ${secs / 3600} h ago"
    }
}

/** What "connected" does not say: the tunnel is up before any peer answers. */
fun connectionNote(status: ConnectionStatus, peers: List<PeerInfo>): String? = when {
    status != ConnectionStatus.CONNECTED || countOnlinePeers(peers) > 0 -> null
    peers.any { it.handshakeSeen } -> "The tunnel is up, but no device has answered for a while."
    else -> "The tunnel is up, but no device has answered yet."
}

/**
 * A measured RTT for display: "<1 ms" below one millisecond (the engine
 * counts whole milliseconds, so 0 is a real reading); null when not measured.
 */
fun formatRtt(ms: Double?): String? = when {
    ms == null || ms.isNaN() -> null
    ms < 1.0 -> "<1 ms"
    else -> String.format(java.util.Locale.US, "%.1f ms", ms)
}

/** Peers heard from lately: only those count as online. */
fun countOnlinePeers(peers: List<PeerInfo>): Int = peers.count { it.online }

/** Shown in a tile for a figure that was not measured (rates and RTT alike). */
const val NO_DATA_DASH = "—"

/** A measured rate with one decimal, or null when it was not measured. */
fun formatMbps(mbps: Double?): String? =
    if (mbps == null || mbps.isNaN()) null else String.format(java.util.Locale.US, "%.1f", mbps)

/**
 * Mbit/s between two readings of a byte counter, rounded to 0.1. Null (not
 * measured) for the first reading ([prevAtMs] 0), when no time passed, or
 * when the counter went back (a new tunnel): never a made-up 0.0 or a
 * cumulative total read as a rate.
 */
fun mbpsBetween(prevBytes: Long, prevAtMs: Long, nowBytes: Long, nowAtMs: Long): Double? {
    if (prevAtMs <= 0L || nowAtMs <= prevAtMs || nowBytes < prevBytes) return null
    val secs = (nowAtMs - prevAtMs) / 1000.0
    val mbps = (nowBytes - prevBytes) * 8.0 / 1_000_000.0 / secs
    return kotlin.math.round(mbps * 10.0) / 10.0
}

/**
 * The engine's `peers` array (stats JSON) as peer cards. A JSON null RTT
 * stays null (not measured); 0 is a real reading below 1 ms. A peer without
 * `handshake_seen` has had no handshake.
 */
fun parseEnginePeers(peersArray: org.json.JSONArray?): List<PeerInfo> {
    if (peersArray == null) return emptyList()
    val peers = mutableListOf<PeerInfo>()
    for (i in 0 until peersArray.length()) {
        val p = peersArray.optJSONObject(i) ?: continue
        peers.add(
            PeerInfo(
                id = p.optString("id"),
                endpoint = p.optString("endpoint"),
                rttMs = if (p.isNull("rtt_ms")) {
                    null
                } else {
                    p.optDouble("rtt_ms").takeUnless { it.isNaN() }
                },
                handshakeSecsAgo = p.optLong("handshake_secs_ago", 0L),
                pqKyberState = p.optString("pq_kyber_state", "unknown"),
                alias = p.optString("alias"),
                nameUnverified = p.optBoolean("name_unverified", false),
                handshakeSeen = p.optBoolean("handshake_seen", false)
            )
        )
    }
    return peers
}

/** The peer addresses the engine wants routes to, as `address/128`. */
fun parsePeerRoutes(routes: org.json.JSONArray?): Set<String> {
    if (routes == null) return emptySet()
    return (0 until routes.length())
        .map { routes.optString(it).trim() }
        .filter { it.endsWith("/128") }
        .toSet()
}

enum class RouteMode(
    val wireValue: String,
    val label: String,
    val description: String,
    /** False for modes the app cannot deliver yet; they are hidden from pickers. */
    val available: Boolean = true
) {
    MESH_ONLY(
        wireValue = "MeshOnly",
        label = "Mesh Only",
        description = "Only route fd00::/8 mesh overlay traffic through the tunnel."
    ),
    SPLIT_TUNNEL(
        wireValue = "SplitTunnel",
        label = "Split Tunnel",
        description = "Same routes as Mesh Only for now (fd00::/8); per-subnet split tunneling is not implemented yet."
    ),
    EXIT_NODE(
        wireValue = "ExitNode",
        label = "Full Tunnel",
        description = "Route all IPv4 and IPv6 traffic through the mesh exit node.",
        // No exit gateway exists yet (femboyisp/yip#298). Routing all traffic
        // into the tunnel would blackhole it, so this mode connects mesh-only.
        available = false
    );

    /** The mode actually applied to the tunnel: unavailable modes fall back to mesh-only. */
    fun effective(): RouteMode = if (available) this else MESH_ONLY

    companion object {
        /** Shown wherever a saved profile asks for a mode that is not available yet. */
        const val UNAVAILABLE_NOTE =
            "Full Tunnel is not available yet: no exit gateway exists. This network connects mesh-only."

        /** Modes the user can pick. */
        val selectable: List<RouteMode>
            get() = entries.filter { it.available }

        fun from(raw: String): RouteMode {
            return when (raw.trim().lowercase()) {
                "splittunnel", "split", "split_tunnel", "split-tunnel" -> SPLIT_TUNNEL
                "exitnode", "exit", "vpn", "fullexitnode", "full", "exit_node", "exit-node" -> EXIT_NODE
                else -> MESH_ONLY
            }
        }
    }
}

data class Profile(
    val id: String,
    val name: String,
    val networkId: String,
    val overlayIp: String,
    val endpoint: String = "",
    val routeMode: RouteMode = RouteMode.MESH_ONLY,
    val caPublic: String = "",
    val memberCertHex: String = "",
    val rootsHex: String = "",
    val localPrivateHex: String = "",
    val localPqSeedHex: String = "",
    val memberSignPrivateHex: String = "",
    val obfPskHex: String = "",
    val controlUrl: String = "",
    val controlTicket: String = "",
    val nodeId: String = "",
    val relays: List<String> = emptyList()
)

/**
 * What the profile editor saves: `existing` with the edited fields, so its
 * keys, certificate and relays stay. A new profile gets a random id.
 */
fun editedProfile(
    existing: Profile?,
    name: String,
    networkId: String,
    overlayIp: String,
    endpoint: String,
    routeMode: RouteMode
): Profile {
    val base = existing ?: Profile(com.femboyisp.yip.qr.TicketEnrolment.randomProfileId(), name, networkId, overlayIp)
    return base.copy(
        name = name,
        networkId = networkId,
        overlayIp = overlayIp,
        endpoint = endpoint,
        routeMode = routeMode
    )
}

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

/**
 * Packet counters the tunnel actually reports. This client has no FEC yet, so
 * there are no FEC recovery counters to show.
 */
data class PacketStats(
    val rxPackets: Long = 0L,
    val replayDrops: Long = 0L
)

enum class StunNatType(val label: String) {
    PORT_RESTRICTED("Port-Restricted Cone NAT"),
    FULL_CONE("Full-Cone NAT"),
    SYMMETRIC("Symmetric NAT"),
    OPEN("Open Internet")
}

/**
 * A NAT probe result. The mobile engine reports none yet, so every field
 * starts unknown (null) and the card is hidden until there is a result.
 */
data class NatProbeInfo(
    val stunType: StunNatType? = null,
    val publicEndpoint: String = "",
    val localEndpoint: String = "",
    val holePunchStatus: String? = null,
    val stunRttMs: Double? = null
) {
    /** Whether anything was measured: only then is the card shown. */
    val hasResult: Boolean get() = stunType != null
}

data class TelemetrySnapshot(
    /** Throughput history; a null sample was not measured and is drawn as a gap. */
    val downHistory: List<Float?> = emptyList(),
    val upHistory: List<Float?> = emptyList(),
    val latencyHistory: List<Float> = emptyList(),
    val packetStats: PacketStats = PacketStats(),
    val natProbe: NatProbeInfo = NatProbeInfo()
)

data class NetworkSettings(
    val splitTunneling: Boolean = false,
    val routeMode: RouteMode = RouteMode.MESH_ONLY,
    val bypassLanSubnets: String = "192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12",
    /** Blank leaves the phone's own DNS alone. */
    val dnsServers: String = "",
    val daitaMode: DaitaMode = DaitaMode.CONSERVATIVE
) {
    fun parsedDnsServers(): List<String> {
        return dnsServers
            .split(',', ' ', '\n', '\t')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
    }
}
