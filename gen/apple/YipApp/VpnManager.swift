import Foundation
import NetworkExtension
import Combine

@MainActor
public final class VpnManager: ObservableObject {
    public static let shared = VpnManager()

    @Published public private(set) var status: NEVPNStatus = .disconnected
    @Published public private(set) var statusDescription: String = "Disconnected"
    @Published public var lastError: String?

    private var providerManager: NETunnelProviderManager?
    private let appGroup = "group.com.femboyisp.yip"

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
        refreshManager()
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
    }

    public func refreshManager(completion: ((Bool) -> Void)? = nil) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            Task { @MainActor in
                guard let self = self else { return }
                if let error = error {
                    let msg = "loadAllFromPreferences failed: \(error.localizedDescription)"
                    print("YIP: \(msg)")
                    self.lastError = msg
                    completion?(false)
                    return
                }

                let targetBundleId = self.tunnelExtensionBundleId
                if let existing = managers?.first(where: {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == targetBundleId
                }) ?? managers?.first {
                    self.providerManager = existing
                    self.updateStatus(existing.connection.status)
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
        manager.localizedDescription = "YIP Mesh VPN"
        manager.isEnabled = true

        manager.saveToPreferences { [weak self] error in
            Task { @MainActor in
                guard let self = self else { return }
                if let error = error {
                    let msg = "saveToPreferences failed: \(error.localizedDescription)"
                    print("YIP: \(msg)")
                    self.lastError = msg
                    completion?(false)
                } else {
                    manager.loadFromPreferences { _ in
                        Task { @MainActor in
                            self.providerManager = manager
                            self.updateStatus(manager.connection.status)
                            completion?(true)
                        }
                    }
                }
            }
        }
    }

    public func startTunnel(configJson: String? = nil, completion: ((Error?) -> Void)? = nil) {
        if let config = configJson,
           let containerUrl = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) {
            let configFileUrl = containerUrl.appendingPathComponent("config.json")
            try? config.data(using: .utf8)?.write(to: configFileUrl)
        }

        guard let manager = providerManager else {
            refreshManager { [weak self] success in
                Task { @MainActor in
                    guard let self = self else { return }
                    if success, let mgr = self.providerManager {
                        self.performStart(manager: mgr, configJson: configJson, completion: completion)
                    } else {
                        let err = NSError(
                            domain: "YIP",
                            code: -1,
                            userInfo: [NSLocalizedDescriptionKey: self.lastError ?? "VPN Manager unavailable. NetworkExtension may require paid Apple Developer Program."]
                        )
                        self.lastError = err.localizedDescription
                        completion?(err)
                    }
                }
            }
            return
        }

        performStart(manager: manager, configJson: configJson, completion: completion)
    }

    private func performStart(manager: NETunnelProviderManager, configJson: String?, completion: ((Error?) -> Void)?) {
        manager.loadFromPreferences { [weak self] error in
            Task { @MainActor in
                guard let self = self else { return }
                if let error = error {
                    let msg = "Failed to reload preferences before start: \(error.localizedDescription)"
                    self.lastError = msg
                    completion?(error)
                    return
                }

                manager.isEnabled = true
                manager.saveToPreferences { error in
                    Task { @MainActor in
                        if let error = error {
                            let msg = "Failed to enable VPN: \(error.localizedDescription)"
                            self.lastError = msg
                            completion?(error)
                            return
                        }

                        var options: [String: NSObject]? = nil
                        if let config = configJson {
                            options = ["config_json": config as NSString]
                        }

                        do {
                            try manager.connection.startVPNTunnel(options: options)
                            self.lastError = nil
                            completion?(nil)
                        } catch {
                            let msg = "Failed to start tunnel: \(error.localizedDescription)"
                            self.lastError = msg
                            completion?(error)
                        }
                    }
                }
            }
        }
    }

    public func stopTunnel() {
        providerManager?.connection.stopVPNTunnel()
    }

    public func toggleTunnel() {
        if status == .connected || status == .connecting {
            stopTunnel()
        } else {
            startTunnel()
        }
    }

    @objc private nonisolated func vpnStatusDidChange(_ notification: Notification) {
        guard let connection = notification.object as? NEVPNConnection else { return }
        let currentStatus = connection.status
        Task { @MainActor in
            self.updateStatus(currentStatus)
        }
    }

    private func updateStatus(_ newStatus: NEVPNStatus) {
        self.status = newStatus
        switch newStatus {
        case .invalid:
            self.statusDescription = "Invalid Configuration"
        case .disconnected:
            self.statusDescription = "Disconnected"
        case .connecting:
            self.statusDescription = "Connecting..."
        case .connected:
            self.statusDescription = "Connected"
        case .reasserting:
            self.statusDescription = "Reasserting..."
        case .disconnecting:
            self.statusDescription = "Disconnecting..."
        @unknown default:
            self.statusDescription = "Unknown Status"
        }
    }
}
