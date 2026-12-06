import Foundation
#if os(macOS) && canImport(SystemExtensions)
import SystemExtensions

/// Manages activation and deactivation of the Developer ID `YipPacketTunnel`
/// NetworkExtension system extension on macOS (enabling pre-login tunnels).
public final class SystemExtensionManager: NSObject, ObservableObject, OSSystemExtensionRequestDelegate {
    public static let shared = SystemExtensionManager()

    public static let extensionBundleIdentifier = "com.femboyisp.yip.packet-tunnel"

    public enum ExtensionState: Equatable {
        case unknown
        case activating
        case active
        case needsUserApproval
        case failed(String)
    }

    @Published public private(set) var state: ExtensionState = .unknown

    private override init() {
        super.init()
    }

    public func activate() {
        state = .activating
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: Self.extensionBundleIdentifier,
            queue: .main
        )
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    public func deactivate() {
        let request = OSSystemExtensionRequest.deactivationRequest(
            forExtensionWithIdentifier: Self.extensionBundleIdentifier,
            queue: .main
        )
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    // MARK: - OSSystemExtensionRequestDelegate

    public func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    public func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        DispatchQueue.main.async {
            self.state = .needsUserApproval
        }
    }

    public func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        DispatchQueue.main.async {
            switch result {
            case .completed:
                self.state = .active
            case .willCompleteAfterReboot:
                self.state = .needsUserApproval
            @unknown default:
                self.state = .active
            }
        }
    }

    public func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        DispatchQueue.main.async {
            self.state = .failed(error.localizedDescription)
        }
    }
}
#endif
