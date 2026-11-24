import SwiftUI
import YipShared
#if canImport(UIKit)
import UIKit
#endif

public struct TunnelView: View {
    @ObservedObject private var vpn = VpnManager.shared
    @State private var showProfileSheet = false
    @State private var showQrScannerSheet = false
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

                    // Active Profile Card
                    activeProfileCard

                    if vpn.isProxyRunning || vpn.isUsingFallbackEngine {
                        proxyBanner
                    }

                    if let err = vpn.lastError {
                        errorBanner(err)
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
        }
        .sheet(isPresented: $showQrScannerSheet) {
            QrScannerSheet()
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
                if vpn.activeProfile == nil {
                    vpn.lastError = "No profile enrolled. Scan a QR ticket to connect."
                    showQrScannerSheet = true
                } else {
                    vpn.toggleTunnel()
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
            if vpn.activeProfile == nil {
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
                value: String(format: "%.1f", vpn.downMbps),
                unit: "Mbps",
                icon: "arrow.down",
                color: .connectedGreen
            )

            throughputChip(
                label: "UP",
                value: String(format: "%.1f", vpn.upMbps),
                unit: "Mbps",
                icon: "arrow.up",
                color: .neonOrange
            )

            throughputChip(
                label: "RTT",
                value: String(format: "%.1f", vpn.rttMs),
                unit: "ms",
                icon: "speedometer",
                color: vpn.rttMs < 30.0 ? .connectedGreen : .neonOrange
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

                    Text(vpn.activeProfile?.name ?? "No Profile Enrolled")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(.textPrimary)

                    Text(vpn.activeProfile?.networkId ?? "Scan QR or tap to enroll")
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
                                            .font(.system(size: 20))
                                    }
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

                Spacer()
            }
            .padding(20)
        }
        .presentationDetents([.medium])
    }

    private var proxyBanner: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                HStack(spacing: 6) {
                    Circle()
                        .fill(Color.neonOrange)
                        .frame(width: 8, height: 8)
                    Text("USER-SPACE PROXY ACTIVE")
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .foregroundColor(.neonOrange)
                }
                Spacer()
                Button(action: copyProxyEndpoint) {
                    Text("COPY SOCKS5")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundColor(.neonOrange)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(Color.surfaceElevated)
                        .cornerRadius(4)
                }
            }

            Text("socks5://\(vpn.proxyEndpoint) (HTTP CONNECT supported)")
                .font(.system(size: 12, weight: .medium, design: .monospaced))
                .foregroundColor(.textPrimary)

            Text("Tunnel running in user-space without Apple NetworkExtension entitlements. Configure your browser or apps to use 127.0.0.1:1080.")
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

    private func copyProxyEndpoint() {
        copyToClipboard("socks5://\(vpn.proxyEndpoint)")
        copiedToast = true
        triggerHaptic()
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            copiedToast = false
        }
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
