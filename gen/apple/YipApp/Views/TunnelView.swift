import SwiftUI
import YipShared
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

public struct TunnelView: View {
    @ObservedObject private var vpn = VpnManager.shared
    @State private var showProfileSheet = false
    @State private var showQrScannerSheet = false
    @State private var showProfileEditor = false
    @State private var editingProfile: Profile? = nil
    /// The profile the running tunnel uses, waiting for "remove and disconnect".
    @State private var confirmRemoval: Profile? = nil
    @State private var confirmStartOver = false
    @State private var copiedToast = false
    @State private var glowPhase = false

    public init() {}

    private var glowAlpha: Double {
        glowPhase ? 0.85 : 0.25
    }

    private var glowRadiusOffset: CGFloat {
        glowPhase ? 14.0 : 2.0
    }

    private var dotPulse: Double {
        glowPhase ? 1.0 : 0.3
    }

    public var body: some View {
        ZStack {
            Color.oledBlack.ignoresSafeArea()

            ScrollView {
                VStack(spacing: 20) {
                    // Header Bar
                    headerBar

                    Spacer().frame(height: 10)

                    // Large Tactile Power Button
                    powerButton

                    Spacer().frame(height: 10)

                    // Assigned Overlay IPv6 Pill
                    overlayIpPill

                    // Live Throughput Chips
                    throughputChips

                    // The tunnel keeps the profile it was started with.
                    if let notice = vpn.tunnelNotice {
                        Text(notice)
                            .font(.system(size: 13))
                            .foregroundColor(.neonOrange)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    // Active Profile Card
                    activeProfileCard

                    if vpn.isProxyRunning || vpn.isUsingFallbackEngine {
                        proxyBanner
                    }

                    if let why = vpn.profilesUnreadable {
                        errorBanner(why)
                        if vpn.profilesDamaged {
                            Button("Start over") { confirmStartOver = true }
                                .foregroundColor(.neonOrange)
                                .alert("Start with an empty list?", isPresented: $confirmStartOver) {
                                    Button("Start over", role: .destructive) { vpn.setAsideDamagedProfiles() }
                                    Button("Cancel", role: .cancel) {}
                                } message: {
                                    Text("Your saved networks and their keys won't be shown again, and this can't be undone in the app. Add them again with new tickets or restore your key backup.")
                                }
                        } else {
                            Button("Try again") { vpn.retryLoadingProfiles() }
                                .foregroundColor(.neonOrange)
                        }
                    }

                    if let err = vpn.lastError {
                        errorBanner(err)
                    }

                    if let note = connectionNote(connected: vpn.status == .connected, peers: vpn.peers) {
                        Text(note)
                            .font(.system(size: 12))
                            .foregroundColor(.textSecondary)
                    }

                    if copiedToast {
                        toastBanner("Overlay IPv6 copied")
                    }
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 16)
            }
        }
        .onAppear {
            withAnimation(Animation.easeInOut(duration: 1.3).repeatForever(autoreverses: true)) {
                glowPhase = true
            }
        }
        .sheet(isPresented: $showProfileSheet) {
            profileSelectionSheet
                .alert(
                    "Remove the profile in use?",
                    isPresented: Binding(
                        get: { confirmRemoval != nil },
                        set: { if !$0 { confirmRemoval = nil } }
                    ),
                    presenting: confirmRemoval
                ) { profile in
                    Button("Remove and disconnect", role: .destructive) {
                        vpn.removeProfile(id: profile.id)
                        confirmRemoval = nil
                    }
                    Button("Cancel", role: .cancel) { confirmRemoval = nil }
                } message: { profile in
                    Text("The tunnel runs on \"\(TicketEnrolment.displaySafe(profile.name))\". Removing the profile disconnects the tunnel; no other profile is connected by itself.")
                }
        }
        .sheet(isPresented: $showQrScannerSheet) {
            QrScannerSheet()
        }
        .sheet(isPresented: $showProfileEditor) {
            ProfileEditorSheet(
                existing: editingProfile,
                onSave: { saved in
                    if editingProfile != nil {
                        vpn.updateProfile(saved)
                    } else {
                        vpn.enrollProfile(
                            name: saved.name,
                            networkId: saved.networkId,
                            overlayIp: saved.overlayIp,
                            endpoint: saved.endpoint,
                            routeMode: saved.routeMode
                        )
                    }
                    showProfileEditor = false
                },
                onCancel: {
                    showProfileEditor = false
                }
            )
        }
    }

    // MARK: - Subviews

    private var headerBar: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 2) {
                Text("YIP")
                    .font(.system(size: 20, weight: .bold, design: .monospaced))
                    .foregroundColor(.textPrimary)
                Text("Post-Quantum Tunnel")
                    .font(.system(size: 13, weight: .regular))
                    .foregroundColor(.textSecondary)
            }
            Spacer()
            statusBadge
        }
    }

    private var statusBadge: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(badgeColor)
                .frame(width: 8, height: 8)
                .opacity(vpn.status == .connecting ? dotPulse : 1.0)
            Text(badgeText)
                .font(.system(size: 11, weight: .bold, design: .monospaced))
                .foregroundColor(badgeColor)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
        .background(Color.surfaceCard)
        .clipShape(Capsule())
        .overlay(
            Capsule().stroke(badgeColor.opacity(0.35), lineWidth: 1)
        )
    }

    private var isConnected: Bool {
        vpn.status == .connected
    }

    private var isConnecting: Bool {
        vpn.status == .connecting || vpn.status == .reasserting
    }

    private var powerButton: some View {
        VStack(spacing: 14) {
            Button(action: {
                triggerHaptic()
                switch MainButtonAction.decide(
                    tunnelRunning: vpn.tunnelRunning,
                    hasActiveProfile: vpn.activeProfile != nil,
                    hasProfiles: !vpn.profiles.isEmpty
                ) {
                case .toggle:
                    vpn.toggleTunnel()
                case .disconnect:
                    vpn.stopTunnel()
                case .openProfiles:
                    vpn.lastError = "Choose a profile first."
                    showProfileSheet = true
                case .openScanner:
                    vpn.lastError = "No profile enrolled. Scan a QR ticket to connect."
                    showQrScannerSheet = true
                }
            }) {
                ZStack {
                    // Outer Pulsing Glow Rings when Connected or Connecting
                    if isConnected || isConnecting {
                        Circle()
                            .fill(Color.neonOrange.opacity(glowAlpha * 0.25))
                            .frame(width: 210 + (glowRadiusOffset * 2), height: 210 + (glowRadiusOffset * 2))

                        Circle()
                            .stroke(Color.neonOrange.opacity(glowAlpha * 0.45), lineWidth: 3)
                            .frame(width: 210 + (glowRadiusOffset * 2) - 8, height: 210 + (glowRadiusOffset * 2) - 8)
                    }

                    // Main Button Body
                    Circle()
                        .fill(Color(hex: 0x090909))
                        .frame(width: 210, height: 210)
                        .overlay(
                            Circle()
                                .stroke(
                                    isConnected || isConnecting
                                        ? Color.neonOrange.opacity(glowAlpha)
                                        : Color.cardBorder,
                                    lineWidth: isConnected ? 3 : 2
                                )
                        )

                    // Icon and Label
                    VStack(spacing: 10) {
                        Image(systemName: "power")
                            .font(.system(size: 54, weight: .bold))
                            .foregroundColor(
                                isConnected
                                    ? Color.neonOrange
                                    : (isConnecting ? Color.neonOrange.opacity(glowAlpha) : Color.textSecondary)
                            )

                        Text(buttonTitle)
                            .font(.system(size: 13, weight: .bold, design: .monospaced))
                            .tracking(1.4)
                            .foregroundColor(
                                isConnected || isConnecting ? Color.neonOrange : Color.textPrimary
                            )

                        if isConnected {
                            Text("ACTIVE")
                                .font(.system(size: 10, weight: .medium, design: .monospaced))
                                .tracking(1.2)
                                .foregroundColor(.connectedGreen)
                        }
                    }
                }
                .frame(width: 240, height: 240)
            }
            .buttonStyle(ScaleButtonStyle())
        }
    }

    private var overlayIpPill: some View {
        Button(action: {
            if vpn.activeProfile == nil && !vpn.tunnelRunning {
                showQrScannerSheet = true
            } else {
                copyToClipboard(vpn.overlayIp)
                triggerHaptic()
                withAnimation {
                    copiedToast = true
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                    withAnimation {
                        copiedToast = false
                    }
                }
            }
        }) {
            HStack(spacing: 8) {
                Circle()
                    .fill(vpn.status == .connected ? Color.connectedGreen : Color.textSecondary)
                    .frame(width: 6, height: 6)

                Text(vpn.overlayIp)
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .foregroundColor(vpn.status == .connected ? Color.connectedGreen : Color.textPrimary)

                Image(systemName: "doc.on.doc")
                    .font(.system(size: 12))
                    .foregroundColor(.textSecondary)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(Color.surfaceCard)
            .clipShape(Capsule())
            .overlay(
                Capsule().stroke(Color.cardBorder, lineWidth: 1)
            )
        }
    }

    private var throughputChips: some View {
        HStack(spacing: 10) {
            throughputChip(
                label: "DOWN",
                // Not measured yet (the first reading): a dash, not 0.0.
                value: formatMbps(vpn.downMbps) ?? noDataDash,
                unit: "Mbps",
                icon: "arrow.down",
                color: vpn.downMbps == nil ? .textSecondary : .connectedGreen
            )

            throughputChip(
                label: "UP",
                value: formatMbps(vpn.upMbps) ?? noDataDash,
                unit: "Mbps",
                icon: "arrow.up",
                color: vpn.upMbps == nil ? .textSecondary : .neonOrange
            )

            throughputChip(
                label: "RTT",
                // No measured RTT yet: a dash, not a green 0.0.
                value: vpn.rttMs.map { $0 < 1 ? "<1" : String(format: "%.1f", $0) } ?? noDataDash,
                unit: "ms",
                icon: "speedometer",
                color: vpn.rttMs.map { $0 < 30.0 ? Color.connectedGreen : Color.neonOrange } ?? .textSecondary
            )
        }
    }

    private func throughputChip(
        label: String,
        value: String,
        unit: String,
        icon: String,
        color: Color
    ) -> some View {
        VStack(spacing: 4) {
            HStack(spacing: 4) {
                Image(systemName: icon)
                    .font(.system(size: 10, weight: .bold))
                    .foregroundColor(color)
                Text(label)
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundColor(.textSecondary)
            }

            Text(value)
                .font(.system(size: 16, weight: .bold, design: .monospaced))
                .foregroundColor(.textPrimary)

            Text(unit)
                .font(.system(size: 10, weight: .regular, design: .monospaced))
                .foregroundColor(.textSecondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 12)
        .padding(.horizontal, 8)
        .background(Color.surfaceCard)
        .cornerRadius(12)
        .overlay(
            RoundedRectangle(cornerRadius: 12).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private var activeProfileCard: some View {
        Button(action: {
            if vpn.profiles.isEmpty {
                showQrScannerSheet = true
            } else {
                showProfileSheet = true
            }
        }) {
            HStack(spacing: 14) {
                ZStack {
                    RoundedRectangle(cornerRadius: 10)
                        .fill(Color.surfaceElevated)
                        .frame(width: 42, height: 42)
                        .overlay(
                            RoundedRectangle(cornerRadius: 10)
                                .stroke(Color.cardBorder, lineWidth: 1)
                        )

                    Image(systemName: "globe")
                        .font(.system(size: 20))
                        .foregroundColor(.neonOrange)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text("ACTIVE PROFILE")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundColor(.textSecondary)

                    Text(vpn.activeProfile?.name ?? (vpn.profiles.isEmpty ? "No Profile Enrolled" : "No Profile Selected"))
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(.textPrimary)

                    Text(vpn.activeProfile?.networkId ?? (vpn.profiles.isEmpty ? "Scan QR or tap to enroll" : "Tap to choose one"))
                        .font(.system(size: 12, weight: .regular, design: .monospaced))
                        .foregroundColor(.textSecondary)
                }

                Spacer()

                Image(systemName: "chevron.right")
                    .font(.system(size: 14, weight: .medium))
                    .foregroundColor(.textSecondary)
            }
            .padding(16)
            .background(Color.surfaceCard)
            .cornerRadius(16)
            .overlay(
                RoundedRectangle(cornerRadius: 16).stroke(Color.cardBorder, lineWidth: 1)
            )
        }
    }

    private var profileSelectionSheet: some View {
        ZStack {
            Color.surfaceElevated.ignoresSafeArea()

            VStack(alignment: .leading, spacing: 16) {
                Text("Switch Network Profile")
                    .font(.system(size: 18, weight: .bold))
                    .foregroundColor(.textPrimary)

                Text("Select an enrolled mesh network configuration")
                    .font(.system(size: 13, weight: .regular))
                    .foregroundColor(.textSecondary)

                if vpn.profiles.isEmpty {
                    VStack(spacing: 10) {
                        Text("No Profiles Enrolled")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundColor(.textSecondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 16)
                } else {
                    VStack(spacing: 8) {
                        ForEach(vpn.profiles) { profile in
                            let isSelected = profile.id == vpn.activeProfile?.id
                            HStack(spacing: 10) {
                                Button(action: {
                                    vpn.switchProfile(profile)
                                    showProfileSheet = false
                                }) {
                                    HStack {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(profile.name)
                                                .font(.system(size: 15, weight: .semibold))
                                                .foregroundColor(.textPrimary)
                                            Text("\(profile.networkId) · \(profile.overlayIp)")
                                                .font(.system(size: 12, weight: .regular, design: .monospaced))
                                                .foregroundColor(.textSecondary)
                                        }
                                        Spacer()
                                        if isSelected {
                                            Image(systemName: "checkmark.circle.fill")
                                                .foregroundColor(.neonOrange)
                                                .font(.system(size: 18))
                                        }
                                    }
                                }
                                .buttonStyle(.plain)

                                Button(action: {
                                    editingProfile = profile
                                    showProfileSheet = false
                                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) {
                                        showProfileEditor = true
                                    }
                                }) {
                                    Image(systemName: "pencil")
                                        .font(.system(size: 14))
                                        .foregroundColor(.textSecondary)
                                        .padding(6)
                                }
                                .buttonStyle(.plain)

                                Button(action: {
                                    if vpn.removalStopsTunnel(profile.id) {
                                        confirmRemoval = profile
                                    } else {
                                        vpn.removeProfile(id: profile.id)
                                    }
                                }) {
                                    Image(systemName: "trash")
                                        .font(.system(size: 14))
                                        .foregroundColor(.red)
                                        .padding(6)
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(14)
                            .background(Color.surfaceCard)
                            .cornerRadius(12)
                            .overlay(
                                RoundedRectangle(cornerRadius: 12)
                                    .stroke(isSelected ? Color.neonOrange : Color.cardBorder, lineWidth: 1)
                            )
                        }
                    }
                }

                HStack(spacing: 10) {
                    Button(action: {
                        editingProfile = nil
                        showProfileSheet = false
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) {
                            showProfileEditor = true
                        }
                    }) {
                        HStack {
                            Spacer()
                            Image(systemName: "plus.circle")
                                .foregroundColor(.neonOrange)
                                .font(.system(size: 16))
                            Text("Add Profile")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundColor(.textPrimary)
                            Spacer()
                        }
                        .padding(14)
                        .background(Color.surfaceCard)
                        .cornerRadius(10)
                        .overlay(
                            RoundedRectangle(cornerRadius: 10)
                                .stroke(Color.cardBorder, lineWidth: 1)
                        )
                    }

                    Button(action: {
                        showProfileSheet = false
                        showQrScannerSheet = true
                    }) {
                        HStack {
                            Spacer()
                            Image(systemName: "qrcode.viewfinder")
                                .foregroundColor(.neonOrange)
                                .font(.system(size: 16))
                            Text("Scan QR Ticket")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundColor(.textPrimary)
                            Spacer()
                        }
                        .padding(14)
                        .background(Color.surfaceCard)
                        .cornerRadius(10)
                        .overlay(
                            RoundedRectangle(cornerRadius: 10)
                                .stroke(Color.cardBorder, lineWidth: 1)
                        )
                    }
                }

                Spacer()
            }
            .padding(20)
        }
        .presentationDetents([.medium, .large])
    }

    private var proxyBanner: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                HStack(spacing: 6) {
                    Circle()
                        .fill(Color.neonOrange)
                        .frame(width: 8, height: 8)
                    Text("DIRECT PROXY DISABLED (NOT A VPN)")
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .foregroundColor(.neonOrange)
                }
                Spacer()
            }

            Text("System VPN (NetworkExtension) is required to encrypt traffic over the yip mesh. The unauthenticated local proxy bypass has been disabled.")
                .font(.system(size: 11))
                .foregroundColor(.textSecondary)
        }
        .padding(14)
        .background(Color.surfaceCard)
        .cornerRadius(10)
        .overlay(
            RoundedRectangle(cornerRadius: 10).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private func errorBanner(_ message: String) -> some View {
        Text(message)
            .font(.system(size: 12, weight: .medium, design: .monospaced))
            .foregroundColor(.white)
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.disconnectedRed.opacity(0.85))
            .cornerRadius(8)
    }

    private func toastBanner(_ message: String) -> some View {
        Text(message)
            .font(.system(size: 12, weight: .medium))
            .foregroundColor(.connectedGreen)
            .padding(10)
            .background(Color.surfaceElevated)
            .cornerRadius(8)
            .overlay(
                RoundedRectangle(cornerRadius: 8).stroke(Color.connectedGreen.opacity(0.5), lineWidth: 1)
            )
    }

    // MARK: - Helpers

    private var badgeColor: Color {
        switch vpn.status {
        case .connected:
            return .connectedGreen
        case .connecting, .reasserting:
            return .neonOrange
        default:
            return .disconnectedGray
        }
    }

    private var badgeText: String {
        switch vpn.status {
        case .connected:
            return "CONNECTED"
        case .connecting:
            return "CONNECTING..."
        case .reasserting:
            return "REASSERTING..."
        case .disconnecting:
            return "DISCONNECTING..."
        default:
            return "DISCONNECTED"
        }
    }

    private var buttonGlowColor: Color {
        switch vpn.status {
        case .connected:
            return .connectedGreen
        case .connecting:
            return .neonOrange
        default:
            return .neonOrange
        }
    }

    private var buttonTitle: String {
        switch vpn.status {
        case .connected:
            return "DISCONNECT"
        case .connecting, .reasserting:
            return "CONNECTING..."
        default:
            return "CONNECT"
        }
    }

    private func triggerHaptic() {
        #if canImport(UIKit)
        let generator = UIImpactFeedbackGenerator(style: .medium)
        generator.prepare()
        generator.impactOccurred()
        #endif
    }

    private func copyToClipboard(_ text: String) {
        #if canImport(UIKit)
        UIPasteboard.general.string = text
        #elseif canImport(AppKit)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #endif
    }
}

private struct ScaleButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.90 : 1.0)
            .animation(.spring(response: 0.35, dampingFraction: 0.6), value: configuration.isPressed)
    }
}

private struct ProfileEditorSheet: View {
    let existing: Profile?
    let onSave: (Profile) -> Void
    let onCancel: () -> Void

    @State private var name: String
    @State private var networkId: String
    @State private var overlayIp: String
    @State private var endpoint: String
    @State private var routeMode: RouteMode

    init(existing: Profile?, onSave: @escaping (Profile) -> Void, onCancel: @escaping () -> Void) {
        self.existing = existing
        self.onSave = onSave
        self.onCancel = onCancel
        _name = State(initialValue: existing?.name ?? "")
        _networkId = State(initialValue: existing?.networkId ?? "sandbox-mesh")
        _overlayIp = State(initialValue: existing?.overlayIp ?? "fd00:7969:70::42/64")
        _endpoint = State(initialValue: existing?.endpoint ?? "94.156.238.77:4444")
        _routeMode = State(initialValue: existing?.routeMode.effective ?? .meshOnly)
    }

    var body: some View {
        ZStack {
            Color.surfaceElevated.ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text(existing == nil ? "Add Network Profile" : "Edit Network Profile")
                        .font(.system(size: 18, weight: .bold))
                        .foregroundColor(.textPrimary)

                    fieldRow(title: "NAME", placeholder: "Home Mesh", text: $name)
                    fieldRow(title: "NETWORK ID", placeholder: "sandbox-mesh", text: $networkId, mono: true)
                    fieldRow(title: "OVERLAY IPV6", placeholder: "fd00:7969:70::42/64", text: $overlayIp, mono: true)
                    fieldRow(title: "ENDPOINT", placeholder: "94.156.238.77:4444", text: $endpoint, mono: true)

                    VStack(alignment: .leading, spacing: 6) {
                        Text("TUNNELING MODE")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundColor(.textSecondary)
                        HStack(spacing: 8) {
                            ForEach(RouteMode.selectableCases) { mode in
                                let selected = routeMode == mode
                                Button {
                                    routeMode = mode
                                } label: {
                                    Text(mode.label)
                                        .font(.system(size: 11, weight: .semibold))
                                        .foregroundColor(selected ? Color.oledBlack : Color.textPrimary)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 8)
                                        .background(selected ? Color.neonOrange : Color.surfaceCard)
                                        .cornerRadius(8)
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 8)
                                                .stroke(selected ? Color.neonOrange : Color.cardBorder, lineWidth: 1)
                                        )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    HStack(spacing: 12) {
                        Button("Cancel", action: onCancel)
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundColor(.textSecondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                            .background(Color.surfaceCard)
                            .cornerRadius(10)

                        Button("Save") {
                            let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
                            let cleanNet = networkId.trimmingCharacters(in: .whitespacesAndNewlines)
                            let cleanIp = overlayIp.trimmingCharacters(in: .whitespacesAndNewlines)
                            let cleanEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !cleanNet.isEmpty, !cleanIp.isEmpty else { return }
                            let profile = Profile.edited(
                                existing,
                                name: cleanName.isEmpty ? cleanNet : cleanName,
                                networkId: cleanNet,
                                overlayIp: cleanIp,
                                endpoint: cleanEndpoint,
                                routeMode: routeMode
                            )
                            onSave(profile)
                        }
                        .font(.system(size: 14, weight: .bold))
                        .foregroundColor(.oledBlack)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                        .background(Color.neonOrange)
                        .cornerRadius(10)
                    }
                    .padding(.top, 8)
                }
                .padding(20)
            }
        }
        .presentationDetents([.large])
    }

    private func fieldRow(title: String, placeholder: String, text: Binding<String>, mono: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundColor(.textSecondary)
            TextField(placeholder, text: text)
                .font(.system(size: 13, weight: .medium, design: mono ? .monospaced : .default))
                .foregroundColor(.textPrimary)
                #if os(iOS)
                .autocapitalization(.none)
                #endif
                .disableAutocorrection(true)
                .padding(10)
                .background(Color.surfaceCard)
                .cornerRadius(8)
                .overlay(
                    RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1)
                )
        }
    }
}
