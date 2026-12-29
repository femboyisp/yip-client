import SwiftUI
import YipShared

@main
public struct YipApp: App {
    @StateObject private var vpnManager = VpnManager.shared
    @Environment(\.scenePhase) private var scenePhase
    /// A yip:// link waiting for the user's decision. Nothing is stored and
    /// the active profile is not touched until they confirm.
    @State private var links = PendingLinkGate()
    @State private var linkMessage: String?

    public init() {}

    public var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(vpnManager)
                .onOpenURL { url in
                    handleOpenURL(url)
                }
                .sheet(item: Binding(
                    get: { links.shown },
                    set: { if $0 == nil { links.cancel() } }
                )) { preview in
                    TicketPreviewView(
                        preview: preview,
                        notice: links.notice,
                        onAdd: { switchTo in
                            // Acts only on the preview that is on screen.
                            guard let shown = links.take(preview) else { return }
                            switch vpnManager.enroll(shown, switchTo: switchTo) {
                            case .success:
                                linkMessage = switchTo ? "Added and switched" : "Added"
                            case .failure(let error):
                                linkMessage = error.localizedDescription
                            }
                        },
                        onCancel: { links.cancel() }
                    )
                    .id(preview.id)
                    .padding(16)
                    .presentationDetents([.large])
                }
                .onChange(of: scenePhase) { _, phase in
                    // The Keychain may have been locked when the app started.
                    if phase == .active { vpnManager.retryLoadingProfiles() }
                }
                .onChange(of: links.shown?.id) { _, id in
                    vpnManager.linkPreviewOpen = id != nil
                }
                .alert(
                    linkMessage ?? "",
                    isPresented: Binding(
                        get: { linkMessage != nil },
                        set: { if !$0 { linkMessage = nil } }
                    )
                ) {
                    Button("OK", role: .cancel) { linkMessage = nil }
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

    // A yip:// link is only previewed here: any app or web page can open
    // one, so it never enrols, replaces or switches a profile by itself.
    private func handleOpenURL(_ url: URL) {
        guard url.scheme?.lowercased() == "yip" else { return }
        // While a preview is open a new link is ignored (the sheet says so),
        // so the user never confirms anything other than what they read.
        if links.ignoreIfBusy(otherPreviewOpen: vpnManager.qrPreviewOpen) {
            if links.shown == nil {
                // The QR scanner's preview is open: decide on that one first.
                vpnManager.lastError = "A ticket preview is open. The yip:// link was ignored."
            }
            return
        }
        switch QrParser.parse(url.absoluteString) {
        case .success(let ticket):
            links.show(TicketEnrolment.preview(ticket, existing: vpnManager.profiles, source: .link))
        case .failure:
            linkMessage = "This yip:// link is not a valid ticket"
        }
    }
}
