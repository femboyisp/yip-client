import Foundation
@preconcurrency import NetworkExtension
import Combine
import os.log
import YipShared
#if canImport(CYipCore)
import CYipCore
#endif

public enum ConnectionMode: String, CaseIterable, Identifiable {
    case auto = "Auto (System VPN with Fallback)"
    case inAppProxy = "In-App Proxy (SOCKS5 :1080)"
    case systemVpn = "System VPN (NetworkExtension)"

    public var id: String { rawValue }
}

@MainActor
public final class VpnManager: ObservableObject {
    public static let shared = VpnManager()

    @Published public private(set) var status: NEVPNStatus = .disconnected
    @Published public var statusDescription: String = "Disconnected"
    @Published public private(set) var isUsingFallbackEngine: Bool = false
    @Published public var isProxyRunning: Bool = false
    @Published public var proxyEndpoint: String = "127.0.0.1:1080"
    @Published public var connectionMode: ConnectionMode = .auto
    @Published public var lastError: String?

    // Active profiles matching Android architecture
    @Published public var profiles: [Profile] = []

    @Published public var activeProfile: Profile? = nil

    /// The profile the running tunnel started with; the peer-directory
    /// heartbeat uses only this, never `activeProfile` (#111).
    private var directorySession = TunnelDirectorySession()

    // Mesh peers matching Android architecture
    @Published public var peers: [PeerInfo] = []

    @Published public var telemetry: TelemetrySnapshot = TelemetrySnapshot()
    @Published public var settings: NetworkSettings = NetworkSettings()

    @Published public var downMbps: Double = 0.0
    @Published public var upMbps: Double = 0.0
    /// Average over measured peers; nil until one is measured.
    @Published public var rttMs: Double? = nil
    @Published public var overlayIp: String = "Not Enrolled"

    private var providerManager: NETunnelProviderManager?
    private let log = OSLog(subsystem: "com.femboyisp.yip", category: "VpnManager")
    private var appGroup: String {
        let candidates = ["group.com.femboyisp.yip", "group.XTL-FXANBGJ5G4.com.femboyisp.yip"]
        for group in candidates {
            if FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) != nil {
                return group
            }
        }
        return "group.com.femboyisp.yip"
    }
    private let keychainQueue = DispatchQueue(label: "com.femboyisp.yip.keychain", qos: .userInitiated)
    private var fallbackTunnelHandle: OpaquePointer?
    private var statsTimer: Task<Void, Never>?
    private var lastRxBytes: UInt64 = 0
    private var lastTxBytes: UInt64 = 0
    private var lastStatsTimestamp: TimeInterval = 0
    private var lastPeerDirectorySync: TimeInterval = 0

    private var tunnelExtensionBundleId: String {
        if let baseId = Bundle.main.bundleIdentifier {
            return "\(baseId).network-extension"
        }
        return "com.femboyisp.yip.network-extension"
    }

    public init() {
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(vpnStatusDidChange(_:)),
            name: .NEVPNStatusDidChange,
            object: nil
        )
        // The phrase older versions stored never backed up the keys (#114).
        KeyBackupStore.deleteLegacyPhrase(vault: KeychainVault())
        loadPersistedProfiles()
        refreshManager()
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
        statsTimer?.cancel()
        #if canImport(CYipCore)
        if let handle = fallbackTunnelHandle {
            yip_mobile_tunnel_stop(handle)
            yip_mobile_tunnel_destroy(handle)
        }
        #endif
    }

    public func refreshManager(completion: ((Bool) -> Void)? = nil) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            Task { @MainActor in
                guard let self = self else { return }
                if let error = error {
                    let msg = "loadAllFromPreferences failed: \(error.localizedDescription)"
                    print("YIP: \(msg)")
                    completion?(false)
                    return
                }

                let targetBundleId = self.tunnelExtensionBundleId
                os_log("YIP refreshManager targetBundleId=%{public}@ count=%{public}d", log: self.log, type: .info, targetBundleId, managers?.count ?? 0)
                if let existing = managers?.first(where: {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == targetBundleId
                }) {
                    self.providerManager = existing
                    if !self.isUsingFallbackEngine {
                        self.updateStatus(existing.connection.status)
                    }
                    completion?(true)
                } else {
                    self.createNewManager(completion: completion)
                }
            }
        }
    }

    private func createNewManager(completion: ((Bool) -> Void)? = nil) {
        let manager = NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = tunnelExtensionBundleId
        proto.serverAddress = "127.0.0.1"

        manager.protocolConfiguration = proto
        manager.localizedDescription = "YIP"
        manager.isEnabled = true

        manager.saveToPreferences { [weak self] error in
            Task { @MainActor in
                guard let self = self else { return }
                if let error = error {
                    let msg = "saveToPreferences failed: \(error.localizedDescription)"
                    os_log("YIP %{public}@", log: self.log, type: .error, msg)
                    print("YIP: \(msg)")
                    self.lastError = msg
                    completion?(false)
                } else {
                    manager.loadFromPreferences { _ in
                        Task { @MainActor in
                            self.providerManager = manager
                            if !self.isUsingFallbackEngine {
                                self.updateStatus(manager.connection.status)
                            }
                            completion?(true)
                        }
                    }
                }
            }
        }
    }

    public func startTunnel(configJson: String? = nil, completion: ((Error?) -> Void)? = nil) {
        guard let profile = activeProfile else {
            let errorMsg = "No profile enrolled. Please scan QR or enroll ticket first."
            print("YIP: \(errorMsg)")
            self.lastError = errorMsg
            completion?(NSError(
                domain: "com.femboyisp.yip",
                code: -2,
                userInfo: [NSLocalizedDescriptionKey: errorMsg]
            ))
            return
        }

        let effectiveConfigJson: String
        // A caller-supplied config is not tied to a profile: no heartbeat then.
        let tunnelProfile: Profile?
        if let config = configJson, !config.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            effectiveConfigJson = config
            tunnelProfile = nil
        } else {
            tunnelProfile = profile
            let cleanIp = profile.overlayIp.components(separatedBy: "/").first ?? profile.overlayIp
            var configDict: [String: Any] = [
                "id": profile.id,
                "name": profile.name,
                "network_id": profile.networkId,
                "networkId": profile.networkId,
                "overlay_ipv6": cleanIp,
                "overlayIp": profile.overlayIp,
                "endpoint": profile.endpoint,
                "route_mode": settings.routeMode.effective.wireValue,
                "dns_servers": settings.parsedDnsServers,
                "mtu": 1380,
                "keepalive_interval_secs": 25,
                "excluded_apps": []
            ]
            // Pass signed membership & obfuscation material so yip-core sends RegisterSigned (#78).
            if let caPublic = profile.caPublic, !caPublic.isEmpty { configDict["ca_public"] = caPublic }
            if let cert = profile.cert, !cert.isEmpty { configDict["cert"] = cert }
            if let roots = profile.roots, !roots.isEmpty { configDict["roots"] = roots }
            if let localPrivate = profile.localPrivate, !localPrivate.isEmpty { configDict["local_private"] = localPrivate }
            if let memberSignPrivate = profile.memberSignPrivate, !memberSignPrivate.isEmpty { configDict["member_sign_private"] = memberSignPrivate }
            if let obfPsk = profile.obfPsk, !obfPsk.isEmpty { configDict["obf_psk"] = obfPsk }
            if let controlUrl = profile.controlUrl, !controlUrl.isEmpty { configDict["control_url"] = controlUrl }
            if let data = try? JSONSerialization.data(withJSONObject: configDict, options: [.prettyPrinted]),
               let str = String(data: data, encoding: .utf8) {
                effectiveConfigJson = str
            } else {
                effectiveConfigJson = "{}"
            }
        }

        // Store active tunnel config in Keychain (never plaintext config.json on disk, #80).
        let vault = KeychainVault(accessGroup: appGroup)
        try? vault.saveSecretString(key: "active_tunnel_config", secretString: effectiveConfigJson)
        // Clean up any legacy plaintext config.json from earlier builds.
        if let containerUrl = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) {
            let legacyConfigUrl = containerUrl.appendingPathComponent("config.json")
            try? FileManager.default.removeItem(at: legacyConfigUrl)
        }

        // Direct in-app proxy mode is NOT a VPN tunnel (it connects straight to targets
        // and exposes an unauthenticated local listener, #77). Refuse it instead of
        // misleading the user into thinking traffic is encrypted over the mesh.
        if connectionMode == .inAppProxy {
            let errorMsg = "In-App Proxy mode is disabled: it is not a VPN tunnel. Use System VPN (NetworkExtension) mode."
            self.lastError = errorMsg
            self.updateStatus(.disconnected)
            self.statusDescription = "System VPN Required"
            completion?(NSError(
                domain: "com.femboyisp.yip",
                code: -4,
                userInfo: [NSLocalizedDescriptionKey: errorMsg]
            ))
            return
        }

        guard let manager = providerManager else {
            refreshManager { [weak self] success in
                Task { @MainActor in
                    guard let self = self else { return }
                    if success, let mgr = self.providerManager {
                        self.performStart(manager: mgr, configJson: effectiveConfigJson, tunnelProfile: tunnelProfile, completion: completion)
                    } else {
                        let errorMsg = "System VPN tunnel (NetworkExtension) is unavailable; direct proxy fallback is disabled for security."
                        self.lastError = errorMsg
                        self.updateStatus(.disconnected)
                        self.statusDescription = "System VPN Unavailable"
                        completion?(NSError(
                            domain: "com.femboyisp.yip",
                            code: -4,
                            userInfo: [NSLocalizedDescriptionKey: errorMsg]
                        ))
                    }
                }
            }
            return
        }

        performStart(manager: manager, configJson: effectiveConfigJson, tunnelProfile: tunnelProfile, completion: completion)
    }

    private func performStart(manager: NETunnelProviderManager, configJson: String?, tunnelProfile: Profile?, completion: ((Error?) -> Void)?) {
        manager.loadFromPreferences { [weak self] error in
            Task { @MainActor in
                guard let self = self else { return }
                if let error = error {
                    let msg = "Failed to reload VPN preferences: \(error.localizedDescription)"
                    os_log("YIP %{public}@", log: self.log, type: .error, msg)
                    self.lastError = msg
                    self.updateStatus(.disconnected)
                    completion?(error)
                    return
                }

                manager.isEnabled = true
                manager.saveToPreferences { error in
                    Task { @MainActor in
                        if let error = error {
                            let msg = "Failed to enable VPN: \(error.localizedDescription)"
                            os_log("YIP %{public}@", log: self.log, type: .error, msg)
                            self.lastError = msg
                            self.updateStatus(.disconnected)
                            completion?(error)
                            return
                        }

                        var options: [String: NSObject]? = nil
                        if let config = configJson {
                            options = ["config_json": config as NSString]
                        }

                        do {
                            os_log("YIP calling startVPNTunnel with bundleId=%{public}@", log: self.log, type: .info, self.tunnelExtensionBundleId)
                            try manager.connection.startVPNTunnel(options: options)
                            self.lastError = nil
                            self.isUsingFallbackEngine = false
                            self.directorySession.begin(tunnelProfile)
                            self.startStatsTimer()
                            completion?(nil)
                        } catch {
                            let msg = "Failed to start VPNTunnel: \(error.localizedDescription)"
                            os_log("YIP %{public}@", log: self.log, type: .error, msg)
                            self.lastError = msg
                            self.updateStatus(.disconnected)
                            completion?(error)
                        }
                    }
                }
            }
        }
    }

    private func startFallbackTunnel(configJson: String?, completion: ((Error?) -> Void)? = nil) {
        print("YIP: Starting in-app user-space tunnel engine fallback")
        self.updateStatus(.connecting)

        let configToUse: String
        var tunnelProfile: Profile? = nil
        if let config = configJson, !config.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            configToUse = config
        } else if let profile = activeProfile {
            tunnelProfile = profile
            let cleanIp = profile.overlayIp.components(separatedBy: "/").first ?? profile.overlayIp
            let fallbackDict: [String: Any] = [
                "id": profile.id,
                "name": profile.name,
                "network_id": profile.networkId,
                "networkId": profile.networkId,
                "overlay_ipv6": cleanIp,
                "overlayIp": profile.overlayIp,
                "endpoint": profile.endpoint,
                "route_mode": settings.routeMode.effective.wireValue,
                "dns_servers": settings.parsedDnsServers,
                "mtu": 1380,
                "keepalive_interval_secs": 25,
                "excluded_apps": []
            ]
            if let data = try? JSONSerialization.data(withJSONObject: fallbackDict, options: []),
               let str = String(data: data, encoding: .utf8) {
                configToUse = str
            } else {
                configToUse = "{}"
            }
        } else {
            configToUse = "{}"
        }

        #if canImport(CYipCore)
        if let existing = self.fallbackTunnelHandle {
            self.fallbackTunnelHandle = nil
            yip_mobile_tunnel_stop(existing)
            yip_mobile_tunnel_destroy(existing)
        }

        let handle = configToUse.withCString { cStr in
            yip_mobile_tunnel_create(cStr)
        }

        guard let validHandle = handle else {
            let errorMsg = "yip_mobile_tunnel_create returned NULL pointer"
            print("YIP: \(errorMsg)")
            self.lastError = errorMsg
            self.updateStatus(.disconnected)
            completion?(NSError(
                domain: "com.femboyisp.yip",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: errorMsg]
            ))
            return
        }

        let startStatus = yip_mobile_tunnel_start(validHandle)
        if startStatus != 0 {
            yip_mobile_tunnel_destroy(validHandle)
            let errorMsg = "yip_mobile_tunnel_start returned failure code \(startStatus)"
            print("YIP: \(errorMsg)")
            self.lastError = errorMsg
            self.updateStatus(.disconnected)
            completion?(NSError(
                domain: "com.femboyisp.yip",
                code: Int(startStatus),
                userInfo: [NSLocalizedDescriptionKey: errorMsg]
            ))
            return
        }

        self.fallbackTunnelHandle = validHandle
        self.isUsingFallbackEngine = true
        self.directorySession.begin(tunnelProfile)
        // Never start the unauthenticated direct-bypass SOCKS5/HTTP proxy (#77).
        self.isProxyRunning = false
        self.statusDescription = "Connected (Fallback Engine — No System Route)"

        self.lastError = nil
        self.updateStatus(.connected)
        self.startStatsTimer()
        completion?(nil)
        #else
        let errorMsg = "Direct fallback tunnel unavailable: CYipCore is not linked"
        print("YIP: \(errorMsg)")
        self.lastError = errorMsg
        self.updateStatus(.disconnected)
        completion?(NSError(
            domain: "com.femboyisp.yip",
            code: -3,
            userInfo: [NSLocalizedDescriptionKey: errorMsg]
        ))
        #endif
    }

    public func stopTunnel() {
        stopStatsTimer()
        directorySession.end()

        if isUsingFallbackEngine {
            #if canImport(CYipCore)
            if let handle = fallbackTunnelHandle {
                fallbackTunnelHandle = nil
                yip_mobile_stop_proxy(handle)
                yip_mobile_tunnel_stop(handle)
                yip_mobile_tunnel_destroy(handle)
            }
            #endif
            isUsingFallbackEngine = false
            isProxyRunning = false
            updateStatus(.disconnected)
            statusDescription = "Disconnected"
            return
        }

        if let manager = providerManager {
            manager.connection.stopVPNTunnel()
        } else {
            updateStatus(.disconnected)
        }
    }

    public func toggleTunnel() {
        if status == .connected || status == .connecting {
            stopTunnel()
        } else {
            startTunnel()
        }
    }

    private func startStatsTimer() {
        stopStatsTimer()
        statsTimer = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard let self = self else { break }
                if self.status != .connected { break }
                self.pollStats()
            }
        }
    }

    private func stopStatsTimer() {
        statsTimer?.cancel()
        statsTimer = nil
        lastStatsTimestamp = 0
    }

    private func pollStats() {
        if isUsingFallbackEngine {
            #if canImport(CYipCore)
            guard let handle = fallbackTunnelHandle else { return }
            if let statsPtr = yip_mobile_tunnel_get_stats(handle) {
                let statsString = String(cString: statsPtr)
                yip_mobile_tunnel_free_string(statsPtr)
                if let data = statsString.data(using: .utf8) {
                    processStatsPayload(data: data)
                }
            }
            #endif
        } else if let session = (providerManager?.connection as? NETunnelProviderSession),
                  session.status == .connected {
            let msgData = "get_stats".data(using: .utf8) ?? Data()
            try? session.sendProviderMessage(msgData) { [weak self] responseData in
                guard let self = self, let data = responseData else { return }
                Task { @MainActor in
                    self.processStatsPayload(data: data)
                }
            }
        }
    }

    private func processStatsPayload(data: Data) {
        guard let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        let rxBytes = (dict["rx_bytes"] as? NSNumber)?.uint64Value ?? 0
        let txBytes = (dict["tx_bytes"] as? NSNumber)?.uint64Value ?? 0
        let rxPackets = (dict["rx_packets"] as? NSNumber)?.uint64Value ?? 0
        let replayDrops = (dict["replay_drops"] as? NSNumber)?.uint64Value ?? 0

        let now = Date().timeIntervalSince1970
        if lastStatsTimestamp > 0 {
            let deltaSecs = max(now - lastStatsTimestamp, 0.1)
            let deltaRx = rxBytes >= lastRxBytes ? Double(rxBytes - lastRxBytes) : 0
            let deltaTx = txBytes >= lastTxBytes ? Double(txBytes - lastTxBytes) : 0
            let currentDown = (deltaRx * 8.0) / (deltaSecs * 1_000_000.0)
            let currentUp = (deltaTx * 8.0) / (deltaSecs * 1_000_000.0)

            if currentDown > 0.0 || currentUp > 0.0 {
                self.downMbps = (currentDown * 10).rounded() / 10
                self.upMbps = (currentUp * 10).rounded() / 10
            } else {
                self.downMbps = 0.0
                self.upMbps = 0.0
            }
        } else {
            self.downMbps = 0.0
            self.upMbps = 0.0
        }

        self.lastRxBytes = rxBytes
        self.lastTxBytes = txBytes
        self.lastStatsTimestamp = now

        if let peersArray = dict["peers"] as? [[String: Any]] {
            self.peers = peersArray.compactMap { p in
                guard let id = p["id"] as? String,
                      let endpoint = p["endpoint"] as? String else { return nil }
                // nil (JSON null: not measured) stays nil; 0 is below 1 ms.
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
        } else {
            self.peers = []
        }
        let activeRtts = self.peers.compactMap(\.rttMs)
        if !activeRtts.isEmpty {
            let avgRtt = activeRtts.reduce(0.0, +) / Double(activeRtts.count)
            self.rttMs = (avgRtt * 10.0).rounded() / 10.0
        } else {
            self.rttMs = nil
        }

        // Only yipmesh.tech-issued networks talk to yipmesh.tech's peer
        // directory, and only with the signed body (#111). Self-hosted
        // networks send nothing there. The profile is the one the running
        // tunnel started with, so the node ID and the keys always match.
        if let localNodeId = dict["local_node_id"] as? String,
           !localNodeId.isEmpty,
           let registrant = directorySession.registrant,
           now - lastPeerDirectorySync >= 8.0 {
            self.lastPeerDirectorySync = now
            syncPeerDirectory(profile: registrant.profile, generation: registrant.generation, localNodeId: localNodeId)
        }

        self.telemetry.downHistory.append(self.downMbps)
        if self.telemetry.downHistory.count > 30 {
            self.telemetry.downHistory.removeFirst()
        }
        self.telemetry.upHistory.append(self.upMbps)
        if self.telemetry.upHistory.count > 30 {
            self.telemetry.upHistory.removeFirst()
        }
        // Only measured readings go into the history.
        if let rtt = self.rttMs {
            self.telemetry.latencyHistory.append(rtt)
        }
        if self.telemetry.latencyHistory.count > 30 {
            self.telemetry.latencyHistory.removeFirst()
        }

        self.telemetry.packetStats.rxPackets = Int(clamping: rxPackets)
        self.telemetry.packetStats.replayDrops = Int(clamping: replayDrops)
    }

    /// Builds the signed `POST /api/mesh/peers/register` body with yip-core
    /// (CA cert + member Ed25519 signature). Returns nil, so nothing is sent,
    /// when the core library is unavailable or the keys are missing.
    private func signedPeerRegisterBody(profile: Profile, localNodeId: String) -> Data? {
        #if canImport(CYipCore)
        guard let cert = profile.cert, let signKey = profile.memberSignPrivate else { return nil }
        let timestampMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        let ptr: UnsafePointer<CChar>? = profile.networkId.withCString { net in
            localNodeId.withCString { node in
                profile.overlayIp.withCString { ip in
                    cert.withCString { certPtr in
                        signKey.withCString { keyPtr in
                            yip_mobile_build_peer_register_body(net, node, ip, certPtr, timestampMs, keyPtr)
                        }
                    }
                }
            }
        }
        guard let ptr else { return nil }
        defer { yip_mobile_tunnel_free_string(ptr) }
        return String(cString: ptr).data(using: .utf8)
        #else
        return nil
        #endif
    }

    private func syncPeerDirectory(profile: Profile, generation: UInt64, localNodeId: String) {
        guard profile.canRegisterWithYipmeshDirectory,
              let url = URL(string: YipmeshDirectory.registerUrl),
              let bodyData = signedPeerRegisterBody(profile: profile, localNodeId: localNodeId)
        else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 4.0
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = bodyData

        URLSession.shared.dataTask(with: req) { [weak self] data, response, _ in
            guard let self = self,
                  let http = response as? HTTPURLResponse,
                  (200..<300).contains(http.statusCode),
                  let data = data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let peers = json["peers"] as? [[String: Any]] else { return }

            let peerIds = peers.compactMap { $0["node_id"] as? String }
                .filter { !$0.isEmpty && $0 != localNodeId }
            guard !peerIds.isEmpty else { return }

            Task { @MainActor in
                // Drop replies for a tunnel that has since stopped or changed.
                guard self.directorySession.isCurrent(generation: generation, profileId: profile.id) else { return }
                if self.isUsingFallbackEngine {
                    #if canImport(CYipCore)
                    if let handle = self.fallbackTunnelHandle,
                       let idsData = try? JSONSerialization.data(withJSONObject: peerIds),
                       let idsJson = String(data: idsData, encoding: .utf8) {
                        _ = idsJson.withCString { cStr in
                            yip_mobile_tunnel_lookup_peers(handle, cStr)
                        }
                    }
                    #endif
                } else if let session = (self.providerManager?.connection as? NETunnelProviderSession),
                          session.status == .connected,
                          let msgData = try? JSONSerialization.data(withJSONObject: [
                              "command": "lookup_peers",
                              "node_ids": peerIds
                          ]) {
                    try? session.sendProviderMessage(msgData, responseHandler: nil)
                }
            }
        }.resume()
    }

    public func switchProfile(_ profile: Profile) {
        self.activeProfile = profile
        self.overlayIp = profile.overlayIp
        self.settings.routeMode = profile.routeMode
        self.settings.splitTunneling = (profile.routeMode == .splitTunnel)
        savePersistedProfiles()
    }

    public func enrollProfile(
        name: String,
        networkId: String,
        overlayIp: String = "fd00:7969:70::1/64",
        endpoint: String = "",
        routeMode: RouteMode = .meshOnly,
        caPublic: String? = nil,
        cert: String? = nil,
        roots: String? = nil,
        localPrivate: String? = nil,
        memberSignPrivate: String? = nil,
        obfPsk: String? = nil,
        controlUrl: String? = nil,
        controlTicket: String? = nil
    ) {
        let newProfile = Profile(
            id: "prof-\(Int(Date().timeIntervalSince1970 * 1000))",
            name: name,
            networkId: networkId,
            overlayIp: overlayIp,
            endpoint: endpoint,
            routeMode: routeMode,
            caPublic: caPublic,
            cert: cert,
            roots: roots,
            localPrivate: localPrivate,
            memberSignPrivate: memberSignPrivate,
            obfPsk: obfPsk,
            controlUrl: controlUrl,
            controlTicket: controlTicket
        )
        self.profiles.removeAll { $0.id == newProfile.id }
        self.profiles.append(newProfile)
        self.switchProfile(newProfile)
    }

    public func updateProfile(_ profile: Profile) {
        if let idx = self.profiles.firstIndex(where: { $0.id == profile.id }) {
            self.profiles[idx] = profile
        } else {
            self.profiles.append(profile)
        }
        if self.activeProfile?.id == profile.id {
            self.switchProfile(profile)
        } else {
            savePersistedProfiles()
        }
    }

    public func removeProfile(id: String) {
        self.profiles.removeAll { $0.id == id }
        if self.activeProfile?.id == id {
            if let next = self.profiles.first {
                self.switchProfile(next)
            } else {
                self.activeProfile = nil
                self.overlayIp = "Not Enrolled"
                savePersistedProfiles()
            }
        } else {
            savePersistedProfiles()
        }
    }

    private func savePersistedProfiles() {
        let encoder = JSONEncoder()
        guard let data = try? encoder.encode(self.profiles) else { return }

        // Remove any legacy plaintext profile copies from UserDefaults (#80).
        if let groupDefaults = UserDefaults(suiteName: appGroup) {
            groupDefaults.removeObject(forKey: "enrolled_profiles")
            groupDefaults.removeObject(forKey: "active_profile_id")
        }
        UserDefaults.standard.removeObject(forKey: "enrolled_profiles")
        UserDefaults.standard.removeObject(forKey: "active_profile_id")

        let activeId = self.activeProfile?.id
        let group = self.appGroup
        let log = self.log
        keychainQueue.async {
            let vault = KeychainVault(accessGroup: group)
            do {
                try vault.saveSecret(key: "enrolled_profiles", secretData: data)
            } catch {
                os_log("YIP failed to save enrolled_profiles to Keychain: %{public}@", log: log, type: .error, error.localizedDescription)
            }
            if let activeId = activeId {
                do {
                    try vault.saveSecretString(key: "active_profile_id", secretString: activeId)
                } catch {
                    os_log("YIP failed to save active_profile_id to Keychain: %{public}@", log: log, type: .error, error.localizedDescription)
                }
            } else {
                try? vault.deleteSecretIfExists(key: "active_profile_id")
                try? vault.deleteSecretIfExists(key: "active_tunnel_config")
            }
        }
    }

    /// Saves a profile restored from a key backup (#114), checked against
    /// the profiles Rust compared with. VpnManager is main-actor isolated, so
    /// no other profile change can interleave; the Keychain write runs on the
    /// same serial queue as every other save, after any queued one, and
    /// finishes before this returns. Throws on failure, and then nothing
    /// changed. Never switches profile. Returns true when the replaced
    /// profile is the connected one, so it needs a reconnect.
    public func saveRestoredProfile(snapshot: [Profile], profile: Profile) throws -> Bool {
        guard self.profiles == snapshot else {
            throw KeyBackupError("Your profiles changed while restoring. Open the backup again.")
        }
        var updated = snapshot
        if let idx = updated.firstIndex(where: { $0.id == profile.id }) {
            updated[idx] = profile
        } else {
            updated.append(profile)
        }
        let data = try JSONEncoder().encode(updated)
        let group = self.appGroup
        try keychainQueue.sync {
            try KeychainVault(accessGroup: group).saveSecret(key: "enrolled_profiles", secretData: data)
        }
        self.profiles = updated
        let isActive = self.activeProfile?.id == profile.id
        let connected = self.status == .connected
        if isActive {
            self.activeProfile = profile
            if !connected {
                // What switchProfile derives from the active profile. While
                // connected the live values stay until the reconnect.
                self.overlayIp = profile.overlayIp
                self.settings.routeMode = profile.routeMode
                self.settings.splitTunneling = (profile.routeMode == .splitTunnel)
            }
        }
        return isActive && connected
    }

    private func loadPersistedProfiles() {
        let userDefaults = UserDefaults(suiteName: appGroup) ?? UserDefaults.standard
        if let savedDns = userDefaults.string(forKey: "dns_servers"), !savedDns.isEmpty {
            self.settings.dnsServers = savedDns
        }

        // Load profiles from Keychain first (#80); migrate & wipe any legacy UserDefaults copy.
        let vault = KeychainVault(accessGroup: appGroup)
        var data = try? vault.loadSecret(key: "enrolled_profiles")
        var activeId = try? vault.loadSecretString(key: "active_profile_id")

        if data != nil {
            // Upgrading installs that already have Keychain entries must still wipe plaintext UserDefaults.
            userDefaults.removeObject(forKey: "enrolled_profiles")
            UserDefaults.standard.removeObject(forKey: "enrolled_profiles")
        } else if let legacyData = userDefaults.data(forKey: "enrolled_profiles") ?? UserDefaults.standard.data(forKey: "enrolled_profiles") {
            data = legacyData
            do {
                try vault.saveSecret(key: "enrolled_profiles", secretData: legacyData)
                userDefaults.removeObject(forKey: "enrolled_profiles")
                UserDefaults.standard.removeObject(forKey: "enrolled_profiles")
            } catch {
                os_log("YIP Keychain migration failed for enrolled_profiles: %{public}@", log: self.log, type: .error, error.localizedDescription)
            }
        }

        if activeId != nil {
            userDefaults.removeObject(forKey: "active_profile_id")
            UserDefaults.standard.removeObject(forKey: "active_profile_id")
        } else if let legacyActiveId = userDefaults.string(forKey: "active_profile_id") ?? UserDefaults.standard.string(forKey: "active_profile_id") {
            activeId = legacyActiveId
            do {
                try vault.saveSecretString(key: "active_profile_id", secretString: legacyActiveId)
                userDefaults.removeObject(forKey: "active_profile_id")
                UserDefaults.standard.removeObject(forKey: "active_profile_id")
            } catch {
                os_log("YIP Keychain migration failed for active_profile_id: %{public}@", log: self.log, type: .error, error.localizedDescription)
            }
        }

        guard let profileData = data,
              let loaded = try? JSONDecoder().decode([Profile].self, from: profileData) else {
            return
        }

        self.profiles = loaded
        if let activeId = activeId, let match = loaded.first(where: { $0.id == activeId }) {
            self.activeProfile = match
            self.overlayIp = match.overlayIp
            self.settings.routeMode = match.routeMode
            self.settings.splitTunneling = (match.routeMode == .splitTunnel)
        } else if let first = loaded.first {
            self.activeProfile = first
            self.overlayIp = first.overlayIp
            self.settings.routeMode = first.routeMode
            self.settings.splitTunneling = (first.routeMode == .splitTunnel)
        }
    }

    public func setSplitTunneling(_ enabled: Bool) {
        self.settings.splitTunneling = enabled
        self.settings.routeMode = enabled ? .splitTunnel : .meshOnly
    }

    public func setRouteMode(_ mode: RouteMode) {
        self.settings.routeMode = mode
        self.settings.splitTunneling = (mode == .splitTunnel)
    }

    public func setDnsServers(_ raw: String) {
        self.settings.dnsServers = raw
        let userDefaults = UserDefaults(suiteName: appGroup) ?? UserDefaults.standard
        userDefaults.set(raw, forKey: "dns_servers")
    }

    public func setDaitaMode(_ mode: DaitaMode) {
        self.settings.daitaMode = mode
    }

    @objc private nonisolated func vpnStatusDidChange(_ notification: Notification) {
        guard let connection = notification.object as? NEVPNConnection else { return }
        let currentStatus = connection.status
        if currentStatus == .disconnected || currentStatus == .invalid {
            if #available(iOS 16.0, *) {
                connection.fetchLastDisconnectError { [weak self] err in
                    if let err = err {
                        Task { @MainActor in
                            self?.lastError = "VPN error: \(err.localizedDescription)"
                        }
                    }
                }
            }
        }
        Task { @MainActor in
            if !self.isUsingFallbackEngine {
                self.updateStatus(currentStatus)
            }
        }
    }

    private func updateStatus(_ newStatus: NEVPNStatus) {
        self.status = newStatus
        switch newStatus {
        case .invalid:
            directorySession.end()
            self.statusDescription = "Invalid Configuration"
            self.downMbps = 0.0
            self.upMbps = 0.0
            self.rttMs = nil
            stopStatsTimer()
        case .disconnected:
            directorySession.end()
            self.statusDescription = "Disconnected"
            self.downMbps = 0.0
            self.upMbps = 0.0
            self.rttMs = nil
            stopStatsTimer()
        case .connecting:
            self.statusDescription = "Connecting..."
            self.downMbps = 0.0
            self.upMbps = 0.0
            self.rttMs = nil
        case .connected:
            if !directorySession.isTracking {
                // Connected without this process starting it (app relaunch
                // while the tunnel ran): heartbeat only for the profile the
                // tunnel was started with.
                let saved = try? KeychainVault(accessGroup: appGroup).loadSecretString(key: "active_tunnel_config")
                directorySession.adoptRunningTunnel(configJson: saved, profiles: profiles)
            }
            self.statusDescription = isUsingFallbackEngine ? "Connected (In-App Engine)" : "Connected"
            self.overlayIp = self.activeProfile?.overlayIp ?? "Not Enrolled"
            startStatsTimer()
        case .reasserting:
            self.statusDescription = "Reasserting..."
        case .disconnecting:
            self.statusDescription = "Disconnecting..."
            stopStatsTimer()
        @unknown default:
            self.statusDescription = "Unknown Status"
        }
    }
}
