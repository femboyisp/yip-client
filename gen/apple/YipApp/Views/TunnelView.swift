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

    public init() {}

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

                    if let err = vpn.lastError {
                        errorBanner(err)
                    }

                    if copiedToast {
                        toastBanner("Overlay IPv6 copied to clipboard")
                    }
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 16)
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
                Text("YIP MESH")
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
            Text(badgeText)
                .font(.system(size: 11, weight: .bold, design: .monospaced))
                .foregroundColor(badgeColor)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(Color.surfaceCard)
        .clipShape(Capsule())
        .overlay(
            Capsule().stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private var powerButton: some View {
        VStack(spacing: 14) {
            Button(action: {
                triggerHaptic()
                vpn.toggleTunnel()
            }) {
                ZStack {
                    // Outer Ring
                    Circle()
                        .stroke(buttonGlowColor.opacity(0.35), lineWidth: 6)
                        .frame(width: 172, height: 172)

                    // Inner Circle
                    Circle()
                        .fill(Color.surfaceElevated)
                        .frame(width: 154, height: 154)
                        .overlay(
                            Circle().stroke(buttonGlowColor, lineWidth: 2)
                        )

                    // Icon and Label
                    VStack(spacing: 8) {
                        Image(systemName: "power")
                            .font(.system(size: 44, weight: .bold))
                            .foregroundColor(buttonGlowColor)

                        Text(buttonTitle)
                            .font(.system(size: 11, weight: .bold, design: .monospaced))
                            .foregroundColor(.textPrimary)
                    }
                }
            }
            .buttonStyle(ScaleButtonStyle())
        }
    }

    private var overlayIpPill: some View {
        Button(action: {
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
            showProfileSheet = true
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

                    Image(systemName: "network")
                        .font(.system(size: 20))
                        .foregroundColor(.neonOrange)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text("ACTIVE PROFILE")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundColor(.textSecondary)

                    Text(vpn.activeProfile.name)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(.textPrimary)

                    Text(vpn.activeProfile.networkId)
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

                VStack(spacing: 8) {
                    ForEach(vpn.profiles) { profile in
                        let isSelected = profile.id == vpn.activeProfile.id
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

                Button(action: {
                    showProfileSheet = false
                    showQrScannerSheet = true
                }) {
                    HStack {
                        Image(systemName: "qrcode.viewfinder")
                            .foregroundColor(.neonOrange)
                            .font(.system(size: 16))
                        Text("Scan QR Ticket to Enroll")
                            .font(.system(size: 13, weight: .bold))
                            .foregroundColor(.neonOrange)
                        Spacer()
                    }
                    .padding(14)
                    .background(Color.surfaceCard)
                    .cornerRadius(12)
                    .overlay(
                        RoundedRectangle(cornerRadius: 12)
                            .stroke(Color.neonOrange.opacity(0.5), lineWidth: 1)
                    )
                }

                Spacer()
            }
            .padding(20)
        }
        .presentationDetents([.medium])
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
        case .connecting:
            return "CONNECTING"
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
            .scaleEffect(configuration.isPressed ? 0.94 : 1.0)
            .animation(.easeInOut(duration: 0.15), value: configuration.isPressed)
    }
}
