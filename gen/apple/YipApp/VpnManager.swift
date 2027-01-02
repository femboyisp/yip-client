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
    /// The profile the running (or starting) tunnel was started with; nil
    /// when none runs or the config was not made from a profile. After a
    /// relaunch it is read back from active_tunnel_config.
    @Published public private(set) var tunnelProfileId: String?
    /// True while the QR scanner's ticket preview is open: yip:// links are
    /// then ignored.
    @Published public var qrPreviewOpen = false
    /// Set while a link's preview waits for the user's decision.
    @Published public var linkPreviewOpen = false
    @Published public var statusDescription: String = "Disconnected"
    @Published public private(set) var isUsingFallbackEngine: Bool = false
    @Published public var isProxyRunning: Bool = false
    @Published public var proxyEndpoint: String = "127.0.0.1:1080"
    @Published public var connectionMode: ConnectionMode = .auto
    @Published public var lastError: String?
    /// Why the stored profiles couldn't be read, nil if they were. Nothing is
    /// added or saved over them then.
    @Published public private(set) var profilesUnreadable: String?
    /// The stored profiles were read but are damaged, so trying again can't
    /// help: `setAsideDamagedProfiles` can.
    @Published public private(set) var profilesDamaged = false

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

    /// Measured between two counter readings; nil (shown as a dash) until then, never 0.0.
    @Published public var downMbps: Double? = nil
    @Published public var upMbps: Double? = nil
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
            if let localPqSeed = profile.localPqSeed, !localPqSeed.isEmpty { configDict["local_pq_seed"] = localPqSeed }
            if let memberSignPrivate = profile.memberSignPrivate, !memberSignPrivate.isEmpty { configDict["member_sign_private"] = memberSignPrivate }
            if let obfPsk = profile.obfPsk, !obfPsk.isEmpty { configDict["obf_psk"] = obfPsk }
            if let controlUrl = profile.controlUrl, !controlUrl.isEmpty { configDict["control_url"] = controlUrl }
            if !profile.relays.isEmpty { configDict["relays"] = profile.relays }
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
        tunnelProfileId = tunnelProfile?.id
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

                        // Removed while the preferences were saved: a
                        // tunnel never starts on a removed profile.
                        if let id = tunnelProfile?.id, !self.profiles.contains(where: { $0.id == id }) {
                            let msg = "The profile was removed. Nothing was connected."
                            self.lastError = msg
                            self.updateStatus(.disconnected)
                            completion?(NSError(
                                domain: "com.femboyisp.yip",
                                code: -5,
                                userInfo: [NSLocalizedDescriptionKey: msg]
                            ))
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
        // A late reply after the tunnel stopped must not refill the peer
        // list or seed the next tunnel's first reading.
        guard status == .connected else { return }
        guard let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        let rxBytes = (dict["rx_bytes"] as? NSNumber)?.uint64Value ?? 0
        let txBytes = (dict["tx_bytes"] as? NSNumber)?.uint64Value ?? 0
        let rxPackets = (dict["rx_packets"] as? NSNumber)?.uint64Value ?? 0
        let replayDrops = (dict["replay_drops"] as? NSNumber)?.uint64Value ?? 0

        // nil (not measured) for the first reading, no time passed or a
        // counter reset: never a made-up 0.0.
        let now = Date().timeIntervalSince1970
        let prevAt: TimeInterval? = lastStatsTimestamp > 0 ? lastStatsTimestamp : nil
        self.downMbps = mbpsBetween(prevBytes: lastRxBytes, prevAt: prevAt, nowBytes: rxBytes, nowAt: now)
        self.upMbps = mbpsBetween(prevBytes: lastTxBytes, prevAt: prevAt, nowBytes: txBytes, nowAt: now)

        self.lastRxBytes = rxBytes
        self.lastTxBytes = txBytes
        self.lastStatsTimestamp = now

        // nil RTT (JSON null: not measured) stays nil; 0 is below 1 ms.
        self.peers = parseEnginePeers(dict["peers"] as? [[String: Any]])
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

        // An unmeasured rate is a nil sample: a gap in the graph, not 0.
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

    /// The address on screen, from the stored profiles: that of the profile
    /// the tunnel runs on, else of the active one. While a tunnel runs it
    /// stays as it is when the user switches or removes another profile.
    private func showStoredAddress() {
        let shown = TunnelProfile.shown(
            profiles, active: activeProfile, tunnelProfileId: tunnelProfileId, tunnelRunning: tunnelRunning
        )
        overlayIp = shown?.overlayIp ?? "Not Enrolled"
    }

    /// What the tunnel screen says while the tunnel runs on a profile other
    /// than the active one.
    public var tunnelNotice: String? {
        guard tunnelRunning else { return nil }
        return TunnelProfile.notice(
            connected: status == .connected,
            tunnel: profiles.first { $0.id == tunnelProfileId },
            active: activeProfile
        )
    }

    public func switchProfile(_ profile: Profile) {
        self.activeProfile = profile
        if !tunnelRunning { showStoredAddress() }
        self.settings.routeMode = profile.routeMode
        self.settings.splitTunneling = (profile.routeMode == .splitTunnel)
        savePersistedProfiles()
    }

    /// Add a profile made in the profile editor. It gets a fresh random id,
    /// never replaces a profile and is not switched to.
    @discardableResult
    public func enrollProfile(
        name: String,
        networkId: String,
        overlayIp: String = "fd00:7969:70::1/64",
        endpoint: String = "",
        routeMode: RouteMode = .meshOnly
    ) -> Result<Profile, EnrolError> {
        let newProfile = Profile(
            id: TicketEnrolment.randomProfileId(),
            name: name,
            networkId: networkId,
            overlayIp: overlayIp,
            endpoint: endpoint,
            routeMode: routeMode
        )
        return addEnrolledProfile(newProfile).map { newProfile }
    }

    /// Add a previewed ticket (QR code or yip:// link). It never replaces a
    /// profile; the active profile changes only when the user picked "Add
    /// and switch to it" (`switchTo`).
    @discardableResult
    public func enroll(_ preview: TicketPreview, switchTo: Bool) -> Result<Profile, EnrolError> {
        addEnrolledProfile(preview.profile).map { _ in
            if switchTo {
                self.switchProfile(preview.profile)
            }
            return preview.profile
        }
    }

    private func addEnrolledProfile(_ profile: Profile) -> Result<Void, EnrolError> {
        if profilesUnreadable != nil { loadPersistedProfiles() }
        if let why = profilesUnreadable { return .failure(.profilesUnreadable(why)) }
        switch TicketEnrolment.adding(profile, to: self.profiles) {
        case .success(let updated):
            self.profiles = updated
            savePersistedProfiles()
            return .success(())
        case .failure(let error):
            return .failure(error)
        }
    }

    public func updateProfile(_ profile: Profile) {
        guard profilesUnreadable == nil else { return }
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

    /// Whether the tunnel is running, starting or reasserting.
    public var tunnelRunning: Bool {
        status == .connected || status == .connecting || status == .reasserting
    }

    /// Whether removing profile `id` stops the tunnel: it was started with
    /// that profile, whatever the active profile is by now.
    public func removalStopsTunnel(_ id: String) -> Bool {
        TunnelProfile.removalStops(id, tunnelProfileId: tunnelProfileId)
    }

    public func removeProfile(id: String) {
        // The tunnel was started with this profile: it is stopped (the UI
        // asks first, see removalStopsTunnel), never left running on a
        // removed profile. Its saved config goes in savePersistedProfiles.
        if removalStopsTunnel(id) {
            stopTunnel()
            tunnelProfileId = nil
        }
        self.profiles.removeAll { $0.id == id }
        // No other profile is picked by itself: the user chooses one.
        let active = ActiveProfileChoice.afterRemoving(id, active: self.activeProfile)
        if active == nil && self.activeProfile != nil {
            self.activeProfile = nil
            if !tunnelRunning { showStoredAddress() }
        }
        savePersistedProfiles()
    }

    private func savePersistedProfiles() {
        guard profilesUnreadable == nil else { return }
        let encoder = JSONEncoder()
        guard let data = try? encoder.encode(self.profiles) else { return }

        let activeId = self.activeProfile?.id
        let profileIds = self.profiles.map(\.id)
        let group = self.appGroup
        let log = self.log
        keychainQueue.async { [weak self] in
            let vault = KeychainVault(accessGroup: group)
            do {
                try vault.saveSecret(key: "enrolled_profiles", secretData: data)
                // Stored: remove any legacy plaintext copies (#80).
                vault.removePlaintextCopies(
                    of: ["enrolled_profiles", "active_profile_id"],
                    from: [UserDefaults(suiteName: group) ?? .standard, .standard]
                )
            } catch {
                let message = "Your networks could not be saved: \(error.localizedDescription)"
                Task { @MainActor in self?.lastError = message }
                os_log("YIP failed to save enrolled_profiles to Keychain: %{public}@", log: log, type: .error, error.localizedDescription)
            }
            // "No active profile" is stored too, so the next start does not
            // pick one by itself.
            do {
                try vault.saveSecretString(
                    key: "active_profile_id",
                    secretString: activeId ?? ActiveProfileChoice.noActiveProfile
                )
            } catch {
                os_log("YIP failed to save active_profile_id to Keychain: %{public}@", log: log, type: .error, error.localizedDescription)
            }
            // The saved tunnel config of a removed profile is deleted, so
            // on-demand or a system start can't bring that tunnel back.
            let tunnelConfig = try? vault.loadSecretString(key: "active_tunnel_config")
            if TunnelProfile.configIsOrphaned(tunnelConfig, remainingProfileIds: profileIds) {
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
        if let why = profilesUnreadable { throw KeyBackupError(why) }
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
        let needsReconnect = TunnelProfile.restoreNeedsReconnect(
            profile.id,
            tunnelProfileId: self.tunnelProfileId,
            tunnelRunning: self.tunnelRunning
        )
        if isActive {
            self.activeProfile = profile
            if !needsReconnect {
                // What switchProfile derives from the active profile. While
                // the tunnel runs on this profile the live values stay until
                // the reconnect.
                if !self.tunnelRunning { self.showStoredAddress() }
                self.settings.routeMode = profile.routeMode
                self.settings.splitTunneling = (profile.routeMode == .splitTunnel)
            }
        }
        return needsReconnect
    }

    private func markProfilesUnreadable(_ error: Error, damaged: Bool) {
        profilesDamaged = damaged
        profilesUnreadable = "Your saved networks can't be read (\(error.localizedDescription)). "
            + "They are left as they are, and nothing can be added or changed. "
            + (damaged
                ? "The saved data is damaged. You can start over and restore your key backup."
                : "Unlock the device and try again.")
    }

    /// Reads the stored profiles again after a failed read.
    public func retryLoadingProfiles() {
        if profilesUnreadable != nil { loadPersistedProfiles() }
    }

    /// Starts with an empty list when the stored profiles are damaged, once
    /// the user confirmed it. The damaged data is kept under another name.
    public func setAsideDamagedProfiles() {
        guard profilesDamaged else { return }
        let vault = KeychainVault(accessGroup: appGroup)
        let stores = [UserDefaults(suiteName: appGroup) ?? .standard, .standard]
        do {
            let stored = try vault.loadSecret(key: "enrolled_profiles")
            let aside = "enrolled_profiles_unreadable_\(Int(Date().timeIntervalSince1970))"
            for (index, data) in (stored.map { [$0] } ?? legacyProfiles(stores)).enumerated() {
                try vault.saveSecret(key: "\(aside)_\(index)", secretData: data)
            }
            if stored != nil {
                try vault.deleteSecretIfExists(key: "enrolled_profiles")
            } else {
                vault.removePlaintextCopies(of: ["enrolled_profiles"], from: stores)
            }
        } catch {
            lastError = "Your saved networks could not be set aside: \(error.localizedDescription)"
            return
        }
        loadPersistedProfiles()
    }

    private func legacyProfiles(_ stores: [UserDefaults]) -> [Data] {
        stores.compactMap { $0.data(forKey: "enrolled_profiles") }
    }

    private func loadPersistedProfiles() {
        let userDefaults = UserDefaults(suiteName: appGroup) ?? UserDefaults.standard
        if let savedDns = userDefaults.string(forKey: "dns_servers"), !savedDns.isEmpty {
            self.settings.dnsServers = savedDns
        }

        // Load profiles from Keychain first (#80); migrate any legacy UserDefaults copy.
        let vault = KeychainVault(accessGroup: appGroup)
        let stores = [userDefaults, UserDefaults.standard]
        let stored: Data?
        var activeId: String?
        do {
            stored = try vault.loadSecret(key: "enrolled_profiles")
            activeId = try vault.loadSecretString(key: "active_profile_id")
        } catch {
            markProfilesUnreadable(error, damaged: false)
            return
        }
        // Of two plaintext copies, the first readable one.
        let legacy = legacyProfiles(stores)
        let data = stored
            ?? legacy.first { (try? JSONDecoder().decode([Profile].self, from: $0)) != nil }
            ?? legacy.first
        var loaded: [Profile] = []
        if let data {
            do {
                loaded = try JSONDecoder().decode([Profile].self, from: data)
            } catch {
                markProfilesUnreadable(error, damaged: true)
                return
            }
        }
        profilesUnreadable = nil
        profilesDamaged = false

        // The plaintext copies go only once the Keychain holds readable data.
        let legacyActiveId = stores.lazy.compactMap { $0.string(forKey: "active_profile_id") }.first
        do {
            if stored == nil, let data {
                try vault.saveSecret(key: "enrolled_profiles", secretData: data)
            }
            if activeId == nil, let legacyActiveId {
                activeId = legacyActiveId
                try vault.saveSecretString(key: "active_profile_id", secretString: legacyActiveId)
            }
            vault.removePlaintextCopies(of: ["enrolled_profiles", "active_profile_id"], from: stores)
        } catch {
            os_log("YIP Keychain migration failed: %{public}@", log: self.log, type: .error, error.localizedDescription)
        }
        guard data != nil else { return }

        self.profiles = loaded
        // Only the stored active profile; never the first one by default.
        if let match = ActiveProfileChoice.choose(loaded, storedId: activeId) {
            self.activeProfile = match
            self.settings.routeMode = match.routeMode
            self.settings.splitTunneling = (match.routeMode == .splitTunnel)
        }
        if directorySession.isTracking, directorySession.profile == nil {
            // The running tunnel's profile was not readable when it was looked up.
            directorySession.end()
            adoptRunningTunnel()
        }
        showStoredAddress()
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

    private func adoptRunningTunnel() {
        let saved = try? KeychainVault(accessGroup: appGroup).loadSecretString(key: "active_tunnel_config")
        directorySession.adoptRunningTunnel(configJson: saved, profiles: profiles)
    }

    private func updateStatus(_ newStatus: NEVPNStatus) {
        let wasUp = self.status == .connected || self.status == .reasserting
        self.status = newStatus
        let group = appGroup
        let knownTunnel = tunnelProfileId
        tunnelProfileId = TunnelProfile.idAfterStatus(tunnelProfileId, running: tunnelRunning) {
            try? KeychainVault(accessGroup: group).loadSecretString(key: "active_tunnel_config")
        }
        if tunnelProfileId != nil && knownTunnel == nil {
            // The app came back while the tunnel ran.
            showStoredAddress()
        }
        switch newStatus {
        case .invalid:
            directorySession.end()
            self.statusDescription = "Invalid Configuration"
            showStoredAddress()
            self.downMbps = nil
            self.upMbps = nil
            self.rttMs = nil
            // No tunnel, no peers: the last list is not shown as current.
            self.peers = []
            stopStatsTimer()
        case .disconnected:
            directorySession.end()
            self.statusDescription = "Disconnected"
            showStoredAddress()
            self.downMbps = nil
            self.upMbps = nil
            self.rttMs = nil
            self.peers = []
            stopStatsTimer()
        case .connecting:
            self.statusDescription = "Connecting..."
            self.downMbps = nil
            self.upMbps = nil
            self.rttMs = nil
        case .connected:
            if !wasUp {
                // A new tunnel: the last one's readings are not its own.
                self.telemetry.downHistory.removeAll()
                self.telemetry.upHistory.removeAll()
                self.telemetry.latencyHistory.removeAll()
                showStoredAddress()
            }
            if !directorySession.isTracking {
                // Connected without this process starting it (app relaunch
                // while the tunnel ran): heartbeat only for the profile the
                // tunnel was started with.
                adoptRunningTunnel()
            }
            self.statusDescription = isUsingFallbackEngine ? "Connected (In-App Engine)" : "Connected"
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
