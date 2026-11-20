import Foundation

public enum ConnectionStatus: String, CaseIterable {
    case disconnected = "DISCONNECTED"
    case connecting = "CONNECTING"
    case connected = "CONNECTED"
}

public struct Profile: Identifiable, Hashable, Codable {
    public let id: String
    public var name: String
    public var networkId: String
    public var overlayIp: String
    public var endpoint: String

    public init(
        id: String,
        name: String,
        networkId: String,
        overlayIp: String,
        endpoint: String = ""
    ) {
        self.id = id
        self.name = name
        self.networkId = networkId
        self.overlayIp = overlayIp
        self.endpoint = endpoint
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
    public var bypassLanSubnets: String
    public var daitaMode: DaitaMode

    public init(
        splitTunneling: Bool = true,
        bypassLanSubnets: String = "192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12",
        daitaMode: DaitaMode = .conservative
    ) {
        self.splitTunneling = splitTunneling
        self.bypassLanSubnets = bypassLanSubnets
        self.daitaMode = daitaMode
    }
}
