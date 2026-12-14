import SwiftUI
import YipShared
#if canImport(CYipCore)
import CYipCore
#endif
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

public struct SettingsView: View {
    @ObservedObject private var vpn = VpnManager.shared
    @State private var showMnemonicSheet: Bool = false
    @State private var showQrScannerSheet: Bool = false
    @State private var toastMessage: String?
    @State private var recoveryMnemonic: String = ""

    public init() {}

    public var body: some View {
        ZStack {
            Color.oledBlack.ignoresSafeArea()

            ScrollView {
                VStack(spacing: 16) {
                    // Header Bar
                    headerBar

                    // 1. Hardware Keychain Card
                    hardwareKeychainCard

                    // 2. Tunnel Routing Mode Card
                    tunnelModeCard

                    // 3. Split Tunneling Card
                    splitTunnelingCard

                    // 3. DAITA Traffic Shaping Card
                    daitaCard

                    // 4. Network Actions Card
                    networkActionsCard

                    if let toast = toastMessage {
                        toastBanner(toast)
                    }
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 16)
            }
        }
        .sheet(isPresented: $showMnemonicSheet) {
            mnemonicSheet
        }
        .sheet(isPresented: $showQrScannerSheet) {
            QrScannerSheet()
        }
        .onAppear {
            loadOrGenerateMnemonic()
        }
    }

    // MARK: - Subviews

    private var headerBar: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("SETTINGS & SECURITY")
                    .font(.system(size: 20, weight: .bold, design: .monospaced))
                    .foregroundColor(.textPrimary)
                Text("Cryptographic Enclave & Tunnel Routing")
                    .font(.system(size: 13, weight: .regular))
                    .foregroundColor(.textSecondary)
            }
            Spacer()
        }
    }

    // MARK: - 1. Hardware Keychain

    private var hardwareKeychainCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                HStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 6)
                            .fill(Color.surfaceElevated)
                            .frame(width: 28, height: 28)
                            .overlay(
                                RoundedRectangle(cornerRadius: 6).stroke(Color.cardBorder, lineWidth: 1)
                            )
                        Image(systemName: "shield.fill")
                            .font(.system(size: 14))
                            .foregroundColor(.connectedGreen)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Text("HARDWARE KEYCHAIN")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundColor(.textSecondary)
                        Text("Apple Secure Enclave (CryptoKit)")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundColor(.textPrimary)
                    }
                }
                Spacer()
                Text("ENFORCED")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundColor(.connectedGreen)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Color.surfaceElevated)
                    .cornerRadius(6)
                    .overlay(
                        RoundedRectangle(cornerRadius: 6).stroke(Color.cardBorder, lineWidth: 1)
                    )
            }

            VStack(spacing: 8) {
                keystoreDetailRow(label: "ALGORITHM", value: "ML-KEM-768 / Kyber + Ed25519")
                keystoreDetailRow(label: "SECURITY LEVEL", value: "Apple Secure Enclave Processor (SEP)")
                keystoreDetailRow(label: "KEY ALIAS", value: "com.femboyisp.yip.identity")
            }
            .padding(12)
            .background(Color.surfaceElevated)
            .cornerRadius(8)
            .overlay(
                RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1)
            )

            Text("Cryptographic private keys are bound to isolated secure hardware and cannot be extracted from this device.")
                .font(.system(size: 11))
                .foregroundColor(.textSecondary)
        }
        .padding(16)
        .background(Color.surfaceCard)
        .cornerRadius(16)
        .overlay(
            RoundedRectangle(cornerRadius: 16).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private func keystoreDetailRow(label: String, value: String) -> some View {
        HStack {
            Text(label)
                .font(.system(size: 10, design: .monospaced))
                .foregroundColor(.textSecondary)
            Spacer()
            Text(value)
                .font(.system(size: 11, weight: .medium, design: .monospaced))
                .foregroundColor(.textPrimary)
        }
    }

    // MARK: - 2. Tunnel Routing Mode

    private var tunnelModeCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 6)
                        .fill(Color.surfaceElevated)
                        .frame(width: 28, height: 28)
                        .overlay(
                            RoundedRectangle(cornerRadius: 6).stroke(Color.cardBorder, lineWidth: 1)
                        )
                    Image(systemName: "network")
                        .font(.system(size: 14))
                        .foregroundColor(.neonOrange)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text("ROUTING ENGINE")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundColor(.textSecondary)
                    Text("Tunnel Mode & Fallback")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(.textPrimary)
                }
            }

            VStack(alignment: .leading, spacing: 10) {
                Picker("Connection Mode", selection: $vpn.connectionMode) {
                    ForEach(ConnectionMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.menu)
                .accentColor(.neonOrange)

                VStack(alignment: .leading, spacing: 4) {
                    Text(proxyModeTitle)
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .foregroundColor(.neonOrange)
                    Text(proxyModeDescription)
                        .font(.system(size: 11))
                        .foregroundColor(.textSecondary)
                }
                .padding(10)
                .background(Color.surfaceElevated)
                .cornerRadius(6)
            }
        }
        .padding(16)
        .background(Color.surfaceCard)
        .cornerRadius(12)
        .overlay(
            RoundedRectangle(cornerRadius: 12).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private var isProxyModeActive: Bool {
        vpn.connectionMode == .inAppProxy || vpn.isUsingFallbackEngine
    }

    private var proxyModeTitle: String {
        isProxyModeActive ? "In-App Proxy Forwarder Active" : "System VPN Mode"
    }

    private var proxyModeDescription: String {
        isProxyModeActive
            ? "Bypasses Apple Developer NetworkExtension entitlement restrictions on personal free accounts. Listens on 127.0.0.1:1080."
            : "Routes all system traffic through NEPacketTunnelProvider (requires paid Apple Developer Program membership)."
    }

    // MARK: - 2. Split Tunneling

    private var splitTunnelingCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                HStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 6)
                            .fill(Color.surfaceElevated)
                            .frame(width: 28, height: 28)
                            .overlay(
                                RoundedRectangle(cornerRadius: 6).stroke(Color.cardBorder, lineWidth: 1)
                            )
                        Image(systemName: "arrow.triangle.swap")
                            .font(.system(size: 14))
                            .foregroundColor(.neonOrange)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Text("TUNNELING MODE")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundColor(.textSecondary)
                        Text(vpn.settings.routeMode.effective.label)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(.textPrimary)
                    }
                }
                Spacer()
            }

            HStack(spacing: 8) {
                ForEach(RouteMode.selectableCases) { mode in
                    let isSelected = vpn.settings.routeMode.effective == mode
                    Button {
                        vpn.setRouteMode(mode)
                    } label: {
                        Text(mode.label)
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundColor(isSelected ? Color.oledBlack : Color.textPrimary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                            .background(isSelected ? Color.neonOrange : Color.surfaceElevated)
                            .cornerRadius(8)
                            .overlay(
                                RoundedRectangle(cornerRadius: 8)
                                    .stroke(isSelected ? Color.neonOrange : Color.cardBorder, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                }
            }

            Text(vpn.settings.routeMode.effective.description)
                .font(.system(size: 11))
                .foregroundColor(.textSecondary)

            if !vpn.settings.routeMode.isAvailable {
                Text(RouteMode.unavailableNote)
                    .font(.system(size: 11))
                    .foregroundColor(.neonOrange)
            }

            if vpn.settings.routeMode == .splitTunnel {
                VStack(alignment: .leading, spacing: 4) {
                    Text("EXCLUDED LOCAL SUBNETS")
                        .font(.system(size: 9, weight: .bold, design: .monospaced))
                        .foregroundColor(.textSecondary)
                    Text(vpn.settings.bypassLanSubnets)
                        .font(.system(size: 11, weight: .medium, design: .monospaced))
                        .foregroundColor(.connectedGreen)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
                .background(Color.surfaceElevated)
                .cornerRadius(8)
                .overlay(
                    RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1)
                )
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("DNS SERVERS (COMMA-SEPARATED)")
                    .font(.system(size: 9, weight: .bold, design: .monospaced))
                    .foregroundColor(.textSecondary)
                TextField("1.1.1.1, 8.8.8.8", text: Binding(
                    get: { vpn.settings.dnsServers },
                    set: { vpn.setDnsServers($0) }
                ))
                .font(.system(size: 12, weight: .medium, design: .monospaced))
                .foregroundColor(.textPrimary)
                #if os(iOS)
                .keyboardType(.numbersAndPunctuation)
                .autocapitalization(.none)
                #endif
                .disableAutocorrection(true)
                .padding(10)
                .background(Color.surfaceElevated)
                .cornerRadius(8)
                .overlay(
                    RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1)
                )
            }
        }
        .padding(16)
        .background(Color.surfaceCard)
        .cornerRadius(16)
        .overlay(
            RoundedRectangle(cornerRadius: 16).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    // MARK: - 3. DAITA Traffic Shaping

    private var daitaCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 6)
                        .fill(Color.surfaceElevated)
                        .frame(width: 28, height: 28)
                        .overlay(
                            RoundedRectangle(cornerRadius: 6).stroke(Color.cardBorder, lineWidth: 1)
                        )
                    Image(systemName: "slider.horizontal.3")
                        .font(.system(size: 14))
                        .foregroundColor(.neonOrange)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text("DAITA TRAFFIC SHAPING")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundColor(.textSecondary)
                    Text("Defense Against AI Traffic Analysis")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(.textPrimary)
                }
            }

            Text("DAITA injects decoy chaff and normalizes frame sizes to prevent AI-based packet flow classification.")
                .font(.system(size: 11))
                .foregroundColor(.textSecondary)

            VStack(spacing: 8) {
                ForEach(DaitaMode.allCases) { mode in
                    let isSelected = mode == vpn.settings.daitaMode
                    Button(action: {
                        vpn.setDaitaMode(mode)
                    }) {
                        HStack(alignment: .top) {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 8) {
                                    Text(mode.label)
                                        .font(.system(size: 13, weight: .bold))
                                        .foregroundColor(isSelected ? .neonOrange : .textPrimary)

                                    if mode == .conservative {
                                        Text("RECOMMENDED")
                                            .font(.system(size: 9, weight: .bold, design: .monospaced))
                                            .foregroundColor(.connectedGreen)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(Color.cardBorder)
                                            .cornerRadius(4)
                                    }
                                }

                                Text(mode.description)
                                    .font(.system(size: 11))
                                    .foregroundColor(.textSecondary)
                                    .multilineTextAlignment(.leading)
                            }
                            Spacer()

                            if isSelected {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundColor(.neonOrange)
                                    .font(.system(size: 18))
                            }
                        }
                        .padding(12)
                        .background(isSelected ? Color.surfaceElevated : Color(hex: 0x141414))
                        .cornerRadius(10)
                        .overlay(
                            RoundedRectangle(cornerRadius: 10)
                                .stroke(isSelected ? Color.neonOrange : Color.cardBorder, lineWidth: 1)
                        )
                    }
                }
            }
        }
        .padding(16)
        .background(Color.surfaceCard)
        .cornerRadius(16)
        .overlay(
            RoundedRectangle(cornerRadius: 16).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    // MARK: - 4. Network Actions

    private var networkActionsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("NETWORK ACTIONS")
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundColor(.textSecondary)

            actionRow(
                icon: "qrcode.viewfinder",
                iconColor: .neonOrange,
                title: "Scan QR Ticket",
                subtitle: "Enroll mesh network via camera ticket QR code",
                action: {
                    showQrScannerSheet = true
                }
            )

            actionRow(
                icon: "doc.text",
                iconColor: .connectedGreen,
                title: "Import .yipnet File",
                subtitle: "Load signed network configuration from disk",
                action: {
                    showToast("Select a .yipnet network profile file")
                }
            )

            actionRow(
                icon: "key",
                iconColor: .warningYellow,
                title: "Backup Mnemonic",
                subtitle: "Display 24-word post-quantum seed phrase",
                action: {
                    showMnemonicSheet = true
                }
            )
        }
        .padding(16)
        .background(Color.surfaceCard)
        .cornerRadius(16)
        .overlay(
            RoundedRectangle(cornerRadius: 16).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private func actionRow(
        icon: String,
        iconColor: Color,
        title: String,
        subtitle: String,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 8)
                        .fill(Color(hex: 0x141414))
                        .frame(width: 34, height: 34)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1)
                        )
                    Image(systemName: icon)
                        .font(.system(size: 16))
                        .foregroundColor(iconColor)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(.textPrimary)
                    Text(subtitle)
                        .font(.system(size: 11))
                        .foregroundColor(.textSecondary)
                }

                Spacer()

                Image(systemName: "chevron.right")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(.textSecondary)
            }
            .padding(12)
            .background(Color.surfaceElevated)
            .cornerRadius(10)
            .overlay(
                RoundedRectangle(cornerRadius: 10).stroke(Color.cardBorder, lineWidth: 1)
            )
        }
    }

    // MARK: - Mnemonic Sheet

    private var mnemonicSheet: some View {
        ZStack {
            Color.surfaceElevated.ignoresSafeArea()

            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 10) {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 20))
                        .foregroundColor(.warningYellow)
                    Text("Post-Quantum Recovery Seed")
                        .font(.system(size: 16, weight: .bold))
                        .foregroundColor(.textPrimary)
                }

                Text("Do not share this 24-word phrase with anyone. It can regenerate your ML-KEM-768 mesh identity keypair.")
                    .font(.system(size: 12))
                    .foregroundColor(.textSecondary)

                Text(recoveryMnemonic.isEmpty ? "Generating hardware-protected identity..." : recoveryMnemonic)
                    .font(.system(size: 13, weight: .regular, design: .monospaced))
                    .foregroundColor(.textPrimary)
                    .lineSpacing(6)
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.oledBlack)
                    .cornerRadius(12)
                    .overlay(
                        RoundedRectangle(cornerRadius: 12).stroke(Color.cardBorder, lineWidth: 1)
                    )

                Button(action: {
                    copyToClipboard(recoveryMnemonic)
                    showMnemonicSheet = false
                    showToast("Recovery seed copied to clipboard")
                }) {
                    HStack(spacing: 8) {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 14))
                        Text("COPY RECOVERY SEED")
                            .font(.system(size: 12, weight: .bold, design: .monospaced))
                    }
                    .foregroundColor(.neonOrange)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(Color.surfaceCard)
                    .cornerRadius(10)
                    .overlay(
                        RoundedRectangle(cornerRadius: 10).stroke(Color.cardBorder, lineWidth: 1)
                    )
                }

                Spacer()
            }
            .padding(20)
        }
        .presentationDetents([.medium])
    }

    private func toastBanner(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 12, weight: .medium))
            .foregroundColor(.connectedGreen)
            .padding(10)
            .background(Color.surfaceElevated)
            .cornerRadius(8)
            .overlay(
                RoundedRectangle(cornerRadius: 8).stroke(Color.connectedGreen.opacity(0.5), lineWidth: 1)
            )
    }

    private func showToast(_ message: String) {
        withAnimation {
            toastMessage = message
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
            withAnimation {
                if toastMessage == message {
                    toastMessage = nil
                }
            }
        }
    }

    private func copyToClipboard(_ text: String) {
        #if canImport(UIKit)
        UIPasteboard.general.string = text
        #elseif canImport(AppKit)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #endif
    }

    private func loadOrGenerateMnemonic() {
        if !recoveryMnemonic.isEmpty { return }
        let vault = KeychainVault()
        if let data = try? vault.loadSecret(key: KeychainVault.KnownKey.nodeIdentitySeed),
           let saved = String(data: data, encoding: .utf8), !saved.isEmpty {
            self.recoveryMnemonic = saved
            return
        }

        #if canImport(CYipCore)
        if let ptr = yip_mobile_generate_mnemonic() {
            let jsonString = String(cString: ptr)
            yip_mobile_tunnel_free_string(ptr)
            if let data = jsonString.data(using: .utf8),
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let phrase = json["phrase"] as? String {
                self.recoveryMnemonic = phrase
                if let phraseData = phrase.data(using: .utf8) {
                    try? vault.saveSecret(key: KeychainVault.KnownKey.nodeIdentitySeed, secretData: phraseData)
                }
            }
        }
        #endif
    }
}
