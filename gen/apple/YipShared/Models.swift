import Foundation

public enum ConnectionStatus: String, CaseIterable {
    case disconnected = "DISCONNECTED"
    case connecting = "CONNECTING"
    case connected = "CONNECTED"
}

public enum RouteMode: String, CaseIterable, Identifiable, Codable, Hashable {
    case meshOnly = "MeshOnly"
    case splitTunnel = "SplitTunnel"
    case exitNode = "ExitNode"

    public var id: String { rawValue }

    public var wireValue: String { rawValue }

    public var label: String {
        switch self {
        case .meshOnly: return "Mesh Only"
        case .splitTunnel: return "Split Tunnel"
        case .exitNode: return "Full Tunnel"
        }
    }

    public var description: String {
        switch self {
        case .meshOnly:
            return "Only route fd00::/8 mesh overlay traffic through the tunnel."
        case .splitTunnel:
            return "Same routes as Mesh Only for now (fd00::/8); per-subnet split tunneling is not implemented yet."
        case .exitNode:
            return "Route all IPv4 and IPv6 traffic through the mesh exit node."
        }
    }

    /// False for modes the app cannot deliver yet; they are hidden from pickers.
    /// No exit gateway exists yet (femboyisp/yip#298), so Full Tunnel would
    /// blackhole all traffic: it connects mesh-only instead.
    public var isAvailable: Bool {
        self != .exitNode
    }

    /// The mode actually applied to the tunnel.
    public var effective: RouteMode {
        isAvailable ? self : .meshOnly
    }

    /// Modes the user can pick.
    public static var selectableCases: [RouteMode] {
        allCases.filter { $0.isAvailable }
    }

    /// Shown wherever a saved profile asks for a mode that is not available yet.
    public static let unavailableNote =
        "Full Tunnel is not available yet: no exit gateway exists. This network connects mesh-only."

    public static func from(_ raw: String) -> RouteMode {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "splittunnel", "split", "split_tunnel", "split-tunnel":
            return .splitTunnel
        case "exitnode", "exit", "vpn", "fullexitnode", "full", "exit_node", "exit-node":
            return .exitNode
        default:
            return .meshOnly
        }
    }
}

public struct Profile: Identifiable, Hashable, Codable {
    public let id: String
    public var name: String
    public var networkId: String
    public var overlayIp: String
    public var endpoint: String
    public var routeMode: RouteMode
    public var caPublic: String?
    public var cert: String?
    public var roots: String?
    public var localPrivate: String?
    /// ML-KEM seed; nil on a device enrolled before it had one.
    public var localPqSeed: String?
    public var memberSignPrivate: String?
    public var obfPsk: String?
    public var controlUrl: String?
    public var controlTicket: String?
    /// The control plane's node ID for this profile (kept so a key backup
    /// restores it, #114).
    public var controlNodeId: String?
    /// yipmesh.tech peer-directory node ID, carried through key backups
    /// (#114). The iOS app takes the live node ID from the tunnel engine.
    public var directoryNodeId: String?
    public var relays: [String]

    enum CodingKeys: String, CodingKey {
        case id, name, networkId, overlayIp, endpoint, routeMode
        case caPublic, cert, roots, localPrivate, localPqSeed, memberSignPrivate, obfPsk
        case controlUrl, controlTicket, controlNodeId, directoryNodeId, relays
    }

    public init(
        id: String,
        name: String,
        networkId: String,
        overlayIp: String,
        endpoint: String = "",
        routeMode: RouteMode = .meshOnly,
        caPublic: String? = nil,
        cert: String? = nil,
        roots: String? = nil,
        localPrivate: String? = nil,
        localPqSeed: String? = nil,
        memberSignPrivate: String? = nil,
        obfPsk: String? = nil,
        controlUrl: String? = nil,
        controlTicket: String? = nil,
        controlNodeId: String? = nil,
        directoryNodeId: String? = nil,
        relays: [String] = []
    ) {
        self.id = id
        self.name = name
        self.networkId = networkId
        self.overlayIp = overlayIp
        self.endpoint = endpoint
        self.routeMode = routeMode
        self.caPublic = caPublic
        self.cert = cert
        self.roots = roots
        self.localPrivate = localPrivate
        self.localPqSeed = localPqSeed
        self.memberSignPrivate = memberSignPrivate
        self.obfPsk = obfPsk
        self.controlUrl = controlUrl
        self.controlTicket = controlTicket
        self.controlNodeId = controlNodeId
        self.directoryNodeId = directoryNodeId
        self.relays = relays
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        networkId = try container.decode(String.self, forKey: .networkId)
        overlayIp = try container.decode(String.self, forKey: .overlayIp)
        endpoint = try container.decodeIfPresent(String.self, forKey: .endpoint) ?? ""
        routeMode = try container.decodeIfPresent(RouteMode.self, forKey: .routeMode) ?? .meshOnly
        caPublic = try container.decodeIfPresent(String.self, forKey: .caPublic)
        cert = try container.decodeIfPresent(String.self, forKey: .cert)
        roots = try container.decodeIfPresent(String.self, forKey: .roots)
        localPrivate = try container.decodeIfPresent(String.self, forKey: .localPrivate)
        localPqSeed = try container.decodeIfPresent(String.self, forKey: .localPqSeed)
        memberSignPrivate = try container.decodeIfPresent(String.self, forKey: .memberSignPrivate)
        obfPsk = try container.decodeIfPresent(String.self, forKey: .obfPsk)
        controlUrl = try container.decodeIfPresent(String.self, forKey: .controlUrl)
        controlTicket = try container.decodeIfPresent(String.self, forKey: .controlTicket)
        // Absent in profiles saved before #114.
        controlNodeId = try container.decodeIfPresent(String.self, forKey: .controlNodeId)
        directoryNodeId = try container.decodeIfPresent(String.self, forKey: .directoryNodeId)
        relays = try container.decodeIfPresent([String].self, forKey: .relays) ?? []
    }
}

/// yipmesh.tech's peer directory (`POST /api/mesh/peers/register`, #111).
public enum YipmeshDirectory {
    public static let registerUrl = "https://yipmesh.tech/api/mesh/peers/register"

    /// True for `yipmesh.tech` and its subdomains. `host` may carry a port,
    /// brackets or a URL scheme.
    public static func isYipmeshHost(_ raw: String) -> Bool {
        var host = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let url = URL(string: host), let urlHost = url.host, url.scheme != nil {
            host = urlHost
        } else if host.hasPrefix("[") {
            return false
        } else if let colon = host.firstIndex(of: ":") {
            host = String(host[..<colon])
        }
        if host.hasSuffix(".") { host.removeLast() }
        return host == "yipmesh.tech" || host.hasSuffix(".yipmesh.tech")
    }
}

/// Which profile the running tunnel was started with, for the peer-directory
/// heartbeat (#111). The heartbeat signs with and registers under this
/// profile only, never the currently selected one, so switching profiles
/// while connected cannot mix one network's node ID with another's keys.
/// Every start and stop bumps `generation`, so a reply to a request sent for
/// an earlier tunnel is dropped.
public struct TunnelDirectorySession {
    public private(set) var profile: Profile?
    public private(set) var generation: UInt64 = 0
    /// True once this process has recorded the running tunnel (begin or
    /// adopt), until it stops.
    public private(set) var isTracking = false

    public init() {}

    /// Record the tunnel that just started. Pass nil when it runs a config
    /// that did not come from a profile: then no heartbeat is sent.
    public mutating func begin(_ profile: Profile?) {
        self.profile = profile
        isTracking = true
        generation &+= 1
    }

    /// Record that the tunnel stopped.
    public mutating func end() {
        isTracking = false
        guard profile != nil else { return }
        profile = nil
        generation &+= 1
    }

    /// The packet tunnel outlives the app. After a relaunch the tunnel is
    /// already connected and nothing called `begin`, so recover its profile
    /// from the config it was started with (the Keychain copy `startTunnel`
    /// saved): the profile whose id that config carries, or none. Never the
    /// current selection, which may be a different network.
    public mutating func adoptRunningTunnel(configJson: String?, profiles: [Profile]) {
        guard !isTracking else { return }
        let id = Self.profileId(fromTunnelConfig: configJson)
        begin(id.flatMap { id in profiles.first { $0.id == id } })
    }

    /// The profile id in a saved tunnel config, if it has one.
    public static func profileId(fromTunnelConfig configJson: String?) -> String? {
        guard let data = configJson?.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let id = object["id"] as? String, !id.isEmpty else { return nil }
        return id
    }

    /// The profile the heartbeat may use now, with its generation token.
    public var registrant: (profile: Profile, generation: UInt64)? {
        guard let profile, profile.canRegisterWithYipmeshDirectory else { return nil }
        return (profile, generation)
    }

    /// True if a request made with `token` for `profileId` still matches the
    /// running tunnel.
    public func isCurrent(generation token: UInt64, profileId: String) -> Bool {
        token == generation && profile?.id == profileId
    }
}

extension Profile {
    /// What the profile editor saves: `existing` with the edited fields, so
    /// its keys, certificate and relays stay. A new profile gets a random id.
    public static func edited(
        _ existing: Profile?,
        name: String,
        networkId: String,
        overlayIp: String,
        endpoint: String,
        routeMode: RouteMode
    ) -> Profile {
        var profile = existing ?? Profile(
            id: TicketEnrolment.randomProfileId(), name: name, networkId: networkId, overlayIp: overlayIp
        )
        profile.name = name
        profile.networkId = networkId
        profile.overlayIp = overlayIp
        profile.endpoint = endpoint
        profile.routeMode = routeMode
        return profile
    }

    /// True only for networks issued by yipmesh.tech. yipmesh.tech gives each
    /// network its own CA, so there is no fixed root key to match: a network
    /// with a control URL (yip-ctrl) is yipmesh-issued only if that URL is a
    /// yipmesh.tech host; one without is judged by its rendezvous host.
    /// Self-hosted networks never talk to yipmesh.tech's peer directory.
    public var isYipmeshIssued: Bool {
        if let controlUrl, !controlUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return YipmeshDirectory.isYipmeshHost(controlUrl)
        }
        return YipmeshDirectory.isYipmeshHost(endpoint)
    }

    /// True when this profile may send the signed peer-directory heartbeat:
    /// yipmesh.tech-issued, with the CA cert and member signing key it signs with.
    public var canRegisterWithYipmeshDirectory: Bool {
        guard isYipmeshIssued,
              let cert, !cert.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let memberSignPrivate, !memberSignPrivate.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else { return false }
        return true
    }
}

/// A measured RTT for display: "<1 ms" below one millisecond (the engine
/// counts whole milliseconds, so 0 is a real reading); nil when not measured.
public func formatRtt(_ ms: Double?) -> String? {
    guard let ms, ms.isFinite else { return nil }
    return ms < 1 ? "<1 ms" : String(format: "%.1f ms", ms)
}

public struct PeerInfo: Identifiable, Hashable {
    public let id: String
    public var endpoint: String
    /// nil until measured; 0 is a real reading below 1 ms.
    public var rttMs: Double?
    /// Seconds since the peer was last heard from.
    public var handshakeSecsAgo: Int
    public var pqKyberState: String
    public var alias: String?
    /// The alias is the controller's suggestion, signed by nobody.
    public var nameUnverified: Bool
    /// A handshake completed; until then `handshakeSecsAgo` means nothing.
    public var handshakeSeen: Bool

    /// Whether an RTT was measured.
    public var rttMeasured: Bool { rttMs != nil }

    public init(
        id: String,
        endpoint: String,
        rttMs: Double?,
        handshakeSecsAgo: Int,
        pqKyberState: String,
        alias: String? = nil,
        nameUnverified: Bool = false,
        handshakeSeen: Bool = true
    ) {
        self.id = id
        self.endpoint = endpoint
        self.rttMs = rttMs
        self.handshakeSecsAgo = handshakeSecsAgo
        self.pqKyberState = pqKyberState
        self.alias = alias
        self.nameUnverified = nameUnverified
        self.handshakeSeen = handshakeSeen
    }
}

/// Shown in a tile for a figure that was not measured (rates and RTT alike).
public let noDataDash = "—"

/// A measured rate with one decimal, or nil when it was not measured.
public func formatMbps(_ mbps: Double?) -> String? {
    guard let mbps, mbps.isFinite else { return nil }
    return String(format: "%.1f", mbps)
}

/// Mbit/s between two readings of a byte counter, rounded to 0.1. nil (not
/// measured) for the first reading (`prevAt` nil), when no time passed, or
/// when the counter went back (a new tunnel): never a made-up 0.0.
public func mbpsBetween(prevBytes: UInt64, prevAt: TimeInterval?, nowBytes: UInt64, nowAt: TimeInterval) -> Double? {
    guard let prevAt, nowAt > prevAt, nowBytes >= prevBytes else { return nil }
    let mbps = Double(nowBytes - prevBytes) * 8.0 / 1_000_000.0 / (nowAt - prevAt)
    return (mbps * 10).rounded() / 10
}

/// The engine's `peers` array (stats JSON) as peer cards. A JSON null RTT
/// stays nil (not measured); 0 is a real reading below 1 ms. A peer without
/// `handshake_seen` has had no handshake.
public func parseEnginePeers(_ peersArray: [[String: Any]]?) -> [PeerInfo] {
    guard let peersArray else { return [] }
    return peersArray.compactMap { p in
        guard let id = p["id"] as? String,
              let endpoint = p["endpoint"] as? String else { return nil }
        // NSNull (JSON null) is not an NSNumber: nil, not 0.
        let rtt = (p["rtt_ms"] as? NSNumber)?.doubleValue
        let handshake = (p["handshake_secs_ago"] as? NSNumber)?.intValue ?? 0
        let kyber = p["pq_kyber_state"] as? String ?? "unknown"
        let alias = p["alias"] as? String ?? "peer-\(id.prefix(6))"
        let unverified = (p["name_unverified"] as? Bool) ?? false
        let seen = (p["handshake_seen"] as? Bool) ?? false
        return PeerInfo(
            id: id, endpoint: endpoint, rttMs: rtt, handshakeSecsAgo: handshake,
            pqKyberState: kyber, alias: alias, nameUnverified: unverified, handshakeSeen: seen
        )
    }
}

/// How long a silent peer still counts as online. An idle yipd sends a packet
/// well within this time.
public let onlineSecs = 180

extension PeerInfo {
    /// Heard from lately.
    public var online: Bool { handshakeSeen && handshakeSecsAgo <= onlineSecs }

    /// When the peer was last heard from, in words.
    public var lastHeard: String {
        switch handshakeSecsAgo {
        case _ where !handshakeSeen: return "no answer yet"
        case ..<60: return "last heard \(handshakeSecsAgo)s ago"
        case ..<3600: return "last heard \(handshakeSecsAgo / 60) min ago"
        default: return "last heard \(handshakeSecsAgo / 3600) h ago"
        }
    }
}

/// Peers heard from lately: only those count as online.
public func countOnlinePeers(_ peers: [PeerInfo]) -> Int {
    peers.filter(\.online).count
}

/// What "connected" does not say: the tunnel is up before any peer answers.
public func connectionNote(connected: Bool, peers: [PeerInfo]) -> String? {
    guard connected, countOnlinePeers(peers) == 0 else { return nil }
    return peers.contains(where: \.handshakeSeen)
        ? "The tunnel is up, but no device has answered for a while."
        : "The tunnel is up, but no device has answered yet."
}

/// The runs of consecutive measured (non-nil) samples, each with the
/// samples' positions in `series`: each run is drawn as its own line, so
/// an unmeasured sample is a gap.
public func measuredRuns(_ series: [Double?]) -> [[(index: Int, value: Double)]] {
    var runs: [[(index: Int, value: Double)]] = []
    var current: [(index: Int, value: Double)] = []
    for (index, value) in series.enumerated() {
        if let value, value.isFinite {
            current.append((index: index, value: value))
        } else if !current.isEmpty {
            runs.append(current)
            current = []
        }
    }
    if !current.isEmpty { runs.append(current) }
    return runs
}

public enum DaitaMode: String, CaseIterable, Identifiable {
    case off = "Off"
    case conservative = "Conservative"
    case aggressive = "Aggressive"

    public var id: String { rawValue }

    public var label: String { rawValue }

    public var description: String {
        switch self {
        case .off:
            return "Standard packet framing. Lowest latency and bandwidth overhead."
        case .conservative:
            return "Pad frames to discrete power-of-two buckets (~15% overhead). Resists size fingerprinting."
        case .aggressive:
            return "Constant-bitrate DAITA chaff injection. Masks packet bursts, intervals, and traffic volume."
        }
    }
}

/// Packet counters the tunnel actually reports. This client has no FEC yet, so
/// there are no FEC recovery counters to show.
public struct PacketStats: Hashable {
    public var rxPackets: Int
    public var replayDrops: Int

    public init(rxPackets: Int = 0, replayDrops: Int = 0) {
        self.rxPackets = rxPackets
        self.replayDrops = replayDrops
    }
}

public enum StunNatType: String, CaseIterable {
    case portRestricted = "Port-Restricted Cone NAT"
    case fullCone = "Full-Cone NAT"
    case symmetric = "Symmetric NAT"
    case openInternet = "Open Internet"

    public var label: String { rawValue }
}

/// A NAT probe result. The engine reports none yet, so every field starts
/// unknown (nil) and the card is hidden until there is a result.
public struct NatProbeInfo: Hashable {
    public var stunType: StunNatType?
    public var publicEndpoint: String
    public var localEndpoint: String
    public var holePunchStatus: String?
    public var stunRttMs: Double?

    /// Whether anything was measured: only then is the card shown.
    public var hasResult: Bool { stunType != nil }

    public init(
        stunType: StunNatType? = nil,
        publicEndpoint: String = "",
        localEndpoint: String = "",
        holePunchStatus: String? = nil,
        stunRttMs: Double? = nil
    ) {
        self.stunType = stunType
        self.publicEndpoint = publicEndpoint
        self.localEndpoint = localEndpoint
        self.holePunchStatus = holePunchStatus
        self.stunRttMs = stunRttMs
    }
}

public struct TelemetryDataPoint: Identifiable {
    public let id = UUID()
    public let index: Int
    public let value: Double
}

public struct TelemetrySnapshot: Hashable {
    /// Throughput history; a nil sample was not measured and is drawn as a gap.
    public var downHistory: [Double?]
    public var upHistory: [Double?]
    public var latencyHistory: [Double]
    public var packetStats: PacketStats
    public var natProbe: NatProbeInfo

    public init(
        downHistory: [Double?] = [],
        upHistory: [Double?] = [],
        latencyHistory: [Double] = [],
        packetStats: PacketStats = PacketStats(),
        natProbe: NatProbeInfo = NatProbeInfo()
    ) {
        self.downHistory = downHistory
        self.upHistory = upHistory
        self.latencyHistory = latencyHistory
        self.packetStats = packetStats
        self.natProbe = natProbe
    }
}

public struct NetworkSettings: Hashable {
    public var splitTunneling: Bool
    public var routeMode: RouteMode
    public var bypassLanSubnets: String
    /// Blank leaves the phone's own DNS alone.
    public var dnsServers: String
    public var daitaMode: DaitaMode

    public init(
        splitTunneling: Bool = false,
        routeMode: RouteMode = .meshOnly,
        bypassLanSubnets: String = "192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12",
        dnsServers: String = "",
        daitaMode: DaitaMode = .conservative
    ) {
        self.splitTunneling = splitTunneling
        self.routeMode = routeMode
        self.bypassLanSubnets = bypassLanSubnets
        self.dnsServers = dnsServers
        self.daitaMode = daitaMode
    }

    public var parsedDnsServers: [String] {
        dnsServers
            .split { $0 == "," || $0.isWhitespace }
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }
}
