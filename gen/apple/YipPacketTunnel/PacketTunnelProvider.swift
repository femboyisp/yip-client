import Foundation
import Network
import NetworkExtension
import YipShared
import os.log
#if canImport(CYipCore)
import CYipCore
#endif

#if canImport(Darwin)
import Darwin
private let kAF_INET = AF_INET
private let kAF_INET6 = AF_INET6
#else
private let kAF_INET: Int32 = 2
private let kAF_INET6: Int32 = 30
#endif

/// NetworkExtension Packet Tunnel Provider for YIP mesh networking.
/// Integrates iOS tunnel device virtual packet flow with native Rust yip-core mobile engine.
@objc(PacketTunnelProvider)
@objcMembers
public class PacketTunnelProvider: NEPacketTunnelProvider {

    private let log = OSLog(subsystem: "com.femboyisp.yip", category: "PacketTunnelProvider")
    private var tunnelHandle: OpaquePointer?
    private var isRunning: Bool = false
    private let inboundQueue = DispatchQueue(label: "com.femboyisp.yip.inbound", qos: .userInteractive)
    private let inboundQueueKey = DispatchSpecificKey<Void>()

    /// Keeps the system's routes up to date with the peers the engine knows.
    private let routeQueue = DispatchQueue(label: "com.femboyisp.yip.routes", qos: .utility)
    private var routeTimer: DispatchSourceTimer?
    /// The peer routes in use. Only touched on `routeQueue`.
    private var routedPeers: Set<String> = []

    /// Watches the phone's own network while a tunnel runs. Both are only
    /// touched on `routeQueue`.
    private var pathMonitor: NWPathMonitor?
    /// The interface and gateways last in use: nil before the first report,
    /// empty without a network.
    private var usedPath: String?

    override init() {
        super.init()
        inboundQueue.setSpecific(key: inboundQueueKey, value: ())
    }

    // MARK: - Tunnel Lifecycle

    public override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        os_log("Starting YIP PacketTunnelProvider", log: log, type: .info)

        // 1. Resolve configuration JSON from options or App Group shared directory
        var configJsonString: String? = nil

        if let options = options {
            if let jsonStr = options["config_json"] as? String {
                configJsonString = jsonStr
            } else if let jsonStr = options["config"] as? String {
                configJsonString = jsonStr
            }
        }

        if configJsonString == nil {
            let appGroups = ["group.XTL-FXANBGJ5G4.com.femboyisp.yip", "group.com.femboyisp.yip"]
            for group in appGroups {
                let vault = KeychainVault(accessGroup: group)
                if let str = try? vault.loadSecretString(key: "active_tunnel_config"), !str.isEmpty {
                    configJsonString = str
                    break
                }
            }
        }
        // Clean up any legacy plaintext config.json left by earlier builds (#80).
        for group in ["group.XTL-FXANBGJ5G4.com.femboyisp.yip", "group.com.femboyisp.yip"] {
            if let containerUrl = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) {
                let legacyUrl = containerUrl.appendingPathComponent("config.json")
                try? FileManager.default.removeItem(at: legacyUrl)
            }
        }

        // 2. Parse configuration parameters
        var parsedConfig: [String: Any] = [:]
        if let jsonStr = configJsonString, let data = jsonStr.data(using: .utf8) {
            if let dict = try? JSONSerialization.jsonObject(with: data, options: []) as? [String: Any] {
                parsedConfig = dict
            }
        }

        guard let overlayIpv6 = (parsedConfig["overlay_ipv6"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !overlayIpv6.isEmpty else {
            let err = NSError(
                domain: "com.femboyisp.yip",
                code: -3,
                userInfo: [NSLocalizedDescriptionKey: "overlay_ipv6 is missing from tunnel configuration"]
            )
            os_log("Tunnel startup failed: missing overlay_ipv6", log: log, type: .error)
            completionHandler(err)
            return
        }

        let requestedRouteMode = ((parsedConfig["route_mode"] as? String) ?? "mesh").lowercased()

        // No exit gateway exists yet (femboyisp/yip#298). A stored config that
        // still asks for Full Tunnel would send all traffic into the tunnel
        // and blackhole it, so it connects mesh-only.
        let exitAliases: Set<String> = ["exitnode", "exit", "vpn", "fullexitnode", "full", "exit_node", "exit-node"]
        if exitAliases.contains(requestedRouteMode) {
            NSLog("YipPacketTunnel: Full Tunnel requested but no exit gateway exists; using MeshOnly routing")
            parsedConfig["route_mode"] = "MeshOnly"
            if let data = try? JSONSerialization.data(withJSONObject: parsedConfig, options: []),
               let rewritten = String(data: data, encoding: .utf8) {
                configJsonString = rewritten
            }
        }

        // 3. Configure Network Settings
        let config = parsedConfig
        let settings = Self.networkSettings(config: config, overlayIpv6: overlayIpv6, peerRoutes: [])

        // 4. Apply Network Settings and launch native tunnel
        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                os_log("Failed to apply tunnel network settings: %{public}@", log: self?.log ?? .default, type: .error, error.localizedDescription)
                completionHandler(error)
                return
            }

            guard let self = self else {
                let err = NSError(
                    domain: "com.femboyisp.yip",
                    code: -1,
                    userInfo: [NSLocalizedDescriptionKey: "Tunnel provider deallocated before start"]
                )
                completionHandler(err)
                return
            }

            let finalConfigJson = configJsonString ?? "{}"
            let handle = finalConfigJson.withCString { cStr in
                yip_mobile_tunnel_create(cStr)
            }

            guard let validHandle = handle else {
                var reason = "The tunnel could not be started"
                if let text = yip_mobile_tunnel_create_error() {
                    reason += ": " + String(cString: text)
                    yip_mobile_tunnel_free_string(text)
                }
                let err = NSError(
                    domain: "com.femboyisp.yip",
                    code: -2,
                    userInfo: [NSLocalizedDescriptionKey: reason]
                )
                os_log("Failed to create native mobile tunnel", log: self.log, type: .error)
                completionHandler(err)
                return
            }

            let startStatus = yip_mobile_tunnel_start(validHandle)
            if startStatus != 0 {
                yip_mobile_tunnel_destroy(validHandle)
                let err = NSError(
                    domain: "com.femboyisp.yip",
                    code: Int(startStatus),
                    userInfo: [NSLocalizedDescriptionKey: "yip_mobile_tunnel_start returned failure code \(startStatus)"]
                )
                os_log("Failed to start native mobile tunnel: %{public}d", log: self.log, type: .error, startStatus)
                completionHandler(err)
                return
            }

            self.tunnelHandle = validHandle
            self.isRunning = true
            self.startPacketPump()
            self.startRouteUpdates(config: config, overlayIpv6: overlayIpv6)
            self.startNetworkWatch()

            os_log("YIP PacketTunnelProvider successfully started", log: self.log, type: .info)
            completionHandler(nil)
        }
    }

    /// The tunnel's addresses, routes and DNS, with a route to each given peer.
    private static func networkSettings(
        config parsedConfig: [String: Any],
        overlayIpv6: String,
        peerRoutes: Set<String>
    ) -> NEPacketTunnelNetworkSettings {
        let mtu = (parsedConfig["mtu"] as? Int) ?? 1380
        let effectiveMtu = (mtu > 0) ? mtu : 1380
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: effectiveMtu)

        let cleanOverlayIpv6 = overlayIpv6.components(separatedBy: "/").first?.trimmingCharacters(in: .whitespacesAndNewlines) ?? overlayIpv6
        let ipv6 = NEIPv6Settings(addresses: [cleanOverlayIpv6], networkPrefixLengths: [128])
        // Avoid hijacking all of fd00::/8 ULA space (#87): route only the node's /128,
        // the legacy fd00:7969:70::/48 mesh prefix when applicable, and explicit routes_v6.
        var routes: [NEIPv6Route] = [NEIPv6Route(destinationAddress: cleanOverlayIpv6, networkPrefixLength: 128)]
        if cleanOverlayIpv6.lowercased().hasPrefix("fd00:7969:70:") || cleanOverlayIpv6.lowercased().hasPrefix("fd00:7969:0070:") {
            routes.append(NEIPv6Route(destinationAddress: "fd00:7969:70::", networkPrefixLength: 48))
        }
        if let extraV6 = parsedConfig["routes_v6"] as? [String] {
            for raw in extraV6 {
                let parts = raw.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: "/", maxSplits: 1)
                guard parts.count == 2,
                      let prefix = Int(parts[1]),
                      prefix > 8 && prefix <= 128 else { continue }
                let dest = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines)
                if dest.contains(":") {
                    routes.append(NEIPv6Route(destinationAddress: dest, networkPrefixLength: NSNumber(value: prefix)))
                }
            }
        }
        for peer in peerRoutes.sorted() {
            guard peer.hasSuffix("/128") else { continue }
            routes.append(NEIPv6Route(destinationAddress: String(peer.dropLast(4)), networkPrefixLength: 128))
        }
        ipv6.includedRoutes = routes
        settings.ipv6Settings = ipv6

        let configuredDns = (parsedConfig["dns_servers"] as? [String])?
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty } ?? []
        // With none set, the phone's own DNS stays. Servers the user entered
        // answer every name, as on Android: "" matches all domains.
        if !configuredDns.isEmpty {
            let dnsSettings = NEDNSSettings(servers: configuredDns)
            dnsSettings.matchDomains = [""]
            settings.dnsSettings = dnsSettings
        }
        return settings
    }

    // MARK: - Peer Routes

    private func startRouteUpdates(config: [String: Any], overlayIpv6: String) {
        let timer = DispatchSource.makeTimerSource(queue: routeQueue)
        timer.schedule(deadline: .now() + 1, repeating: 5)
        timer.setEventHandler { [weak self] in
            self?.updatePeerRoutes(config: config, overlayIpv6: overlayIpv6)
        }
        routeQueue.async { [weak self] in
            self?.routedPeers = []
            self?.routeTimer = timer
            timer.resume()
        }
    }

    private func stopRouteUpdates() {
        routeQueue.async { [weak self] in
            self?.routeTimer?.cancel()
            self?.routeTimer = nil
        }
    }

    // MARK: - Network Changes

    private func startNetworkWatch() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            guard path.status == .satisfied else {
                // Whatever comes next is a change, even the same network.
                self.usedPath = ""
                return
            }
            // The preferred one comes first. `.other` includes the tunnel's own.
            let used = path.availableInterfaces.filter { $0.type != .other }.prefix(1).map { $0.name }
                + path.gateways.map { "\($0)" }
            let description = used.joined(separator: " ")
            let changed = self.usedPath != nil && self.usedPath != description
            self.usedPath = description
            if changed { self.reportNetworkChange() }
        }
        routeQueue.async { [weak self] in
            guard let self = self else { return }
            self.pathMonitor?.cancel()
            self.usedPath = nil
            self.pathMonitor = monitor
            monitor.start(queue: self.routeQueue)
        }
    }

    private func stopNetworkWatch() {
        routeQueue.async { [weak self] in
            self?.pathMonitor?.cancel()
            self?.pathMonitor = nil
        }
    }

    private func reportNetworkChange() {
        // Not on `inboundQueue`: the receive loop keeps that one until the
        // stop. The core ignores a handle that was released meanwhile.
        routeQueue.async { [weak self] in
            guard let self = self, self.isRunning, let handle = self.tunnelHandle else { return }
            os_log("The network changed", log: self.log, type: .info)
            yip_mobile_tunnel_network_changed(handle)
        }
    }

    public override func wake() {
        reportNetworkChange()
    }

    /// Adds routes to newly found peers. Routes are only added: the engine
    /// drops packets to a peer that is gone.
    private func updatePeerRoutes(config: [String: Any], overlayIpv6: String) {
        guard isRunning, let handle = tunnelHandle,
              let statsPtr = yip_mobile_tunnel_get_stats(handle) else { return }
        let stats = String(cString: statsPtr)
        yip_mobile_tunnel_free_string(statsPtr)
        guard let object = try? JSONSerialization.jsonObject(with: Data(stats.utf8)) as? [String: Any],
              let known = object["peer_routes"] as? [String] else { return }
        let wanted = routedPeers.union(known)
        guard wanted != routedPeers else { return }
        let settings = Self.networkSettings(config: config, overlayIpv6: overlayIpv6, peerRoutes: wanted)
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                os_log("Failed to update peer routes: %{public}@", log: self.log, type: .error, error.localizedDescription)
                return
            }
            self.routeQueue.async { self.routedPeers.formUnion(wanted) }
        }
    }

    public override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        os_log("Stopping YIP tunnel with reason: %{public}ld", log: log, type: .info, reason.rawValue)
        isRunning = false
        stopRouteUpdates()
        stopNetworkWatch()

        let cleanup = { [weak self] in
            guard let self = self else { return }
            if let handle = self.tunnelHandle {
                self.tunnelHandle = nil
                yip_mobile_tunnel_stop(handle)
                yip_mobile_tunnel_destroy(handle)
            }
        }

        if DispatchQueue.getSpecific(key: inboundQueueKey) != nil {
            cleanup()
            completionHandler()
        } else {
            inboundQueue.async {
                cleanup()
                completionHandler()
            }
        }
    }

    // MARK: - Packet Pump Pipeline

    private func startPacketPump() {
        pumpOutboundPackets()
        startInboundWorker()
    }

    private func pumpOutboundPackets() {
        guard isRunning, tunnelHandle != nil else { return }

        packetFlow.readPackets { [weak self] (packets: [Data], _) in
            guard let self = self, self.isRunning, let currentHandle = self.tunnelHandle else { return }

            autoreleasepool {
                for packet in packets {
                    packet.withUnsafeBytes { (rawBuffer: UnsafeRawBufferPointer) in
                        if let baseAddress = rawBuffer.baseAddress {
                            let bytePtr = baseAddress.assumingMemoryBound(to: UInt8.self)
                            _ = yip_mobile_tunnel_feed_packet(currentHandle, bytePtr, rawBuffer.count)
                        }
                    }
                }
            }

            self.pumpOutboundPackets()
        }
    }

    private func startInboundWorker() {
        inboundQueue.async { [weak self] in
            self?.runInboundLoop()
        }
    }

    private func runInboundLoop() {
        var buffer = [UInt8](repeating: 0, count: 4096)
        var batchPackets = [Data]()
        var batchProtocols = [NSNumber]()
        batchPackets.reserveCapacity(32)
        batchProtocols.reserveCapacity(32)
        var idleSleepUs: useconds_t = 1000

        while isRunning {
            guard let handle = tunnelHandle else { break }

            autoreleasepool {
                batchPackets.removeAll(keepingCapacity: true)
                batchProtocols.removeAll(keepingCapacity: true)

                while batchPackets.count < 32 {
                    if !isRunning { break }
                    let bytesRead = yip_mobile_tunnel_poll_inbound(handle, &buffer, buffer.count)
                    if bytesRead > 0 {
                        let packetData = Data(bytes: buffer, count: Int(bytesRead))
                        let version = (buffer[0] >> 4) & 0x0F
                        let proto: Int32 = (version == 4) ? kAF_INET : kAF_INET6
                        batchPackets.append(packetData)
                        batchProtocols.append(NSNumber(value: proto))
                    } else {
                        break
                    }
                }

                if !batchPackets.isEmpty {
                    packetFlow.writePackets(batchPackets, withProtocols: batchProtocols)
                    idleSleepUs = 1000
                } else {
                    usleep(idleSleepUs)
                    idleSleepUs = min(idleSleepUs * 2, 20_000)
                }
            }
        }
    }

    // MARK: - IPC App Message Handler

    public override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let messageString = String(data: messageData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) else {
            completionHandler?(nil)
            return
        }

        var command = messageString
        if let json = try? JSONSerialization.jsonObject(with: messageData, options: []) as? [String: Any],
           let cmd = json["command"] as? String {
            command = cmd
        }

        switch command {
        case "get_stats":
            if let handle = self.tunnelHandle {
                if let statsPtr = yip_mobile_tunnel_get_stats(handle) {
                    let statsString = String(cString: statsPtr)
                    yip_mobile_tunnel_free_string(statsPtr)
                    completionHandler?(statsString.data(using: .utf8))
                    return
                }
            }
            let fallbackStats = "{\"rx_bytes\":0,\"tx_bytes\":0,\"rx_packets\":0,\"tx_packets\":0,\"replay_drops\":0,\"active_peers\":0}"
            completionHandler?(fallbackStats.data(using: .utf8))

        case "rekey":
            os_log("App requested forward-secrecy rekey trigger", log: log, type: .info)
            let response = "{\"status\":\"ok\",\"action\":\"rekey\"}"
            completionHandler?(response.data(using: .utf8))

        case "lookup_peers":
            if let handle = self.tunnelHandle,
               let json = try? JSONSerialization.jsonObject(with: messageData, options: []) as? [String: Any],
               let nodeIds = json["node_ids"] as? [String],
               let idsData = try? JSONSerialization.data(withJSONObject: nodeIds, options: []),
               let idsJson = String(data: idsData, encoding: .utf8) {
                let queued = idsJson.withCString { cStr in
                    yip_mobile_tunnel_lookup_peers(handle, cStr)
                }
                let response = "{\"status\":\"ok\",\"queued\":\(queued)}"
                completionHandler?(response.data(using: .utf8))
            } else {
                let response = "{\"status\":\"ignored\",\"queued\":0}"
                completionHandler?(response.data(using: .utf8))
            }

        default:
            os_log("Unknown IPC app message command: %{public}@", log: log, type: .default, command)
            let errorResp = "{\"error\":\"unsupported_command\"}"
            completionHandler?(errorResp.data(using: .utf8))
        }
    }
}
