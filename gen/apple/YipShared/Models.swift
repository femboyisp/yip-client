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
            return "Route mesh and internet traffic while bypassing private LAN subnets."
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

    enum CodingKeys: String, CodingKey {
        case id, name, networkId, overlayIp, endpoint, routeMode
    }

    public init(
        id: String,
        name: String,
        networkId: String,
        overlayIp: String,
        endpoint: String = "",
        routeMode: RouteMode = .meshOnly
    ) {
        self.id = id
        self.name = name
        self.networkId = networkId
        self.overlayIp = overlayIp
        self.endpoint = endpoint
        self.routeMode = routeMode
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        networkId = try container.decode(String.self, forKey: .networkId)
        overlayIp = try container.decode(String.self, forKey: .overlayIp)
        endpoint = try container.decodeIfPresent(String.self, forKey: .endpoint) ?? ""
        routeMode = try container.decodeIfPresent(RouteMode.self, forKey: .routeMode) ?? .meshOnly
    }
}

public struct PeerInfo: Identifiable, Hashable {
    public let id: String
    public var endpoint: String
    public var rttMs: Double
    public var handshakeSecsAgo: Int
    public var pqKyberState: String
    public var alias: String?

    public init(
        id: String,
        endpoint: String,
        rttMs: Double,
        handshakeSecsAgo: Int,
        pqKyberState: String,
        alias: String? = nil
    ) {
        self.id = id
        self.endpoint = endpoint
        self.rttMs = rttMs
        self.handshakeSecsAgo = handshakeSecsAgo
        self.pqKyberState = pqKyberState
        self.alias = alias
    }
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

public struct FecStats: Hashable {
    public var recoveredPackets: Int
    public var unrecoverablePackets: Int
    public var totalPackets: Int
    public var recoveryRate: Double

    public init(
        recoveredPackets: Int = 0,
        unrecoverablePackets: Int = 0,
        totalPackets: Int = 0,
        recoveryRate: Double = 0.0
    ) {
        self.recoveredPackets = recoveredPackets
        self.unrecoverablePackets = unrecoverablePackets
        self.totalPackets = totalPackets
        self.recoveryRate = recoveryRate
    }
}

public enum StunNatType: String, CaseIterable {
    case portRestricted = "Port-Restricted Cone NAT"
    case fullCone = "Full-Cone NAT"
    case symmetric = "Symmetric NAT"
    case openInternet = "Open Internet"

    public var label: String { rawValue }
}

public struct NatProbeInfo: Hashable {
    public var stunType: StunNatType
    public var publicEndpoint: String
    public var localEndpoint: String
    public var holePunchStatus: String
    public var stunRttMs: Double

    public init(
        stunType: StunNatType = .openInternet,
        publicEndpoint: String = "",
        localEndpoint: String = "",
        holePunchStatus: String = "Inactive",
        stunRttMs: Double = 0.0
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
    public var downHistory: [Double]
    public var upHistory: [Double]
    public var latencyHistory: [Double]
    public var fecStats: FecStats
    public var natProbe: NatProbeInfo

    public init(
        downHistory: [Double] = [],
        upHistory: [Double] = [],
        latencyHistory: [Double] = [],
        fecStats: FecStats = FecStats(),
        natProbe: NatProbeInfo = NatProbeInfo()
    ) {
        self.downHistory = downHistory
        self.upHistory = upHistory
        self.latencyHistory = latencyHistory
        self.fecStats = fecStats
        self.natProbe = natProbe
    }
}

public struct NetworkSettings: Hashable {
    public var splitTunneling: Bool
    public var routeMode: RouteMode
    public var bypassLanSubnets: String
    public var dnsServers: String
    public var daitaMode: DaitaMode

    public init(
        splitTunneling: Bool = false,
        routeMode: RouteMode = .meshOnly,
        bypassLanSubnets: String = "192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12",
        dnsServers: String = "1.1.1.1, 8.8.8.8",
        daitaMode: DaitaMode = .conservative
    ) {
        self.splitTunneling = splitTunneling
        self.routeMode = routeMode
        self.bypassLanSubnets = bypassLanSubnets
        self.dnsServers = dnsServers
        self.daitaMode = daitaMode
    }

    public var parsedDnsServers: [String] {
        let items = dnsServers
            .split { $0 == "," || $0.isWhitespace }
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        return items.isEmpty ? ["1.1.1.1", "8.8.8.8"] : items
    }
}
