import SwiftUI
import YipShared

@main
public struct YipApp: App {
    @StateObject private var vpnManager = VpnManager.shared

    public init() {}

    public var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(vpnManager)
                .onOpenURL { url in
                    handleOpenURL(url)
                }
        }
        #if os(macOS)
        MenuBarExtra(
            "YIP",
            systemImage: vpnManager.status == .connected ? "shield.checkered" : "shield"
        ) {
            ContentView()
                .environmentObject(vpnManager)
                .frame(width: 390, height: 580)
        }
        .menuBarExtraStyle(.window)
        #endif
    }

    private func handleOpenURL(_ url: URL) {
        guard url.scheme?.lowercased() == "yip" else { return }
        if case .success(let ticket) = QrParser.parse(url.absoluteString) {
            vpnManager.enrollProfile(
                name: ticket.name,
                networkId: ticket.networkId,
                overlayIp: ticket.overlayIp,
                endpoint: ticket.endpoint
            )
        }
    }
}
