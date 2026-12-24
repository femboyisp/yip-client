import SwiftUI
import YipShared

public struct PeersView: View {
    @ObservedObject private var vpn = VpnManager.shared
    @State private var searchQuery: String = ""

    public init() {}

    private var filteredPeers: [PeerInfo] {
        if searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return vpn.peers
        }
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return vpn.peers.filter { peer in
            (peer.alias?.lowercased().contains(query) == true) ||
            peer.id.lowercased().contains(query) ||
            peer.endpoint.lowercased().contains(query)
        }
    }

    /// The peers' real session state, instead of assuming ML-KEM.
    private var kemSummary: String {
        let states = Array(Set(vpn.peers.map { $0.pqKyberState }))
        if states.isEmpty { return "-" }
        return states.count == 1 ? states[0] : "mixed"
    }

    /// Measured peers only; nil when none is measured (not 0.0 ms).
    private var avgLatency: Double? {
        let measured = vpn.peers.compactMap(\.rttMs)
        guard !measured.isEmpty else { return nil }
        return measured.reduce(0.0, +) / Double(measured.count)
    }

    public var body: some View {
        ZStack {
            Color.oledBlack.ignoresSafeArea()

            VStack(spacing: 16) {
                // Header Bar
                headerBar

                // Search / Filter Field
                searchBar

                // Telemetry Summary Chips
                telemetrySummaryRow

                // Peer List or Empty State
                if filteredPeers.isEmpty {
                    emptyState
                } else {
                    peerList
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 16)
        }
    }

    // MARK: - Subviews

    private var headerBar: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 2) {
                Text("ACTIVE PEERS")
                    .font(.system(size: 20, weight: .bold, design: .monospaced))
                    .foregroundColor(.textPrimary)
                Text("Mesh Topology")
                    .font(.system(size: 13, weight: .regular))
                    .foregroundColor(.textSecondary)
            }
            Spacer()
            onlineBadge
        }
    }

    private var onlineBadge: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(Color.connectedGreen)
                .frame(width: 6, height: 6)
            // Online: peers a handshake completed with, not every peer registered.
            Text("\(countOnlinePeers(vpn.peers)) ONLINE")
                .font(.system(size: 11, weight: .bold, design: .monospaced))
                .foregroundColor(.connectedGreen)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(Color.surfaceCard)
        .clipShape(Capsule())
        .overlay(
            Capsule().stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private var searchBar: some View {
        HStack(spacing: 10) {
            Image(systemName: "magnifyingglass")
                .foregroundColor(.textSecondary)
                .font(.system(size: 15))

            TextField("Filter peers by alias, IP, or fingerprint...", text: $searchQuery)
                .font(.system(size: 13))
                .foregroundColor(.textPrimary)
                #if os(iOS)
                .autocapitalization(.none)
                #endif
                .disableAutocorrection(true)

            if !searchQuery.isEmpty {
                Button(action: {
                    searchQuery = ""
                }) {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundColor(.textSecondary)
                        .font(.system(size: 14))
                }
            }
        }
        .padding(12)
        .background(Color.surfaceCard)
        .cornerRadius(12)
        .overlay(
            RoundedRectangle(cornerRadius: 12).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private var telemetrySummaryRow: some View {
        HStack(spacing: 10) {
            summaryTag(
                label: "AVG LATENCY",
                value: formatRtt(avgLatency) ?? "not measured",
                color: avgLatency.map { $0 < 50.0 ? Color.connectedGreen : Color.neonOrange } ?? .textSecondary
            )

            summaryTag(
                label: "PEER SESSIONS",
                value: kemSummary,
                color: kemSummary.hasPrefix("PQNoise") ? .connectedGreen : .neonOrange
            )
        }
    }

    private func summaryTag(label: String, value: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.system(size: 9, weight: .bold, design: .monospaced))
                .foregroundColor(.textSecondary)
            Text(value)
                .font(.system(size: 12, weight: .bold, design: .monospaced))
                .foregroundColor(color)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color.surfaceCard)
        .cornerRadius(10)
        .overlay(
            RoundedRectangle(cornerRadius: 10).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private var emptyState: some View {
        VStack(spacing: 12) {
            Spacer()
            Image(systemName: "point.3.filled.connected.trianglepath.dotted")
                .font(.system(size: 36))
                .foregroundColor(.textSecondary)
            Text(searchQuery.isEmpty ? "No connected peers" : "No peers match \"\(searchQuery)\"")
                .font(.system(size: 14, weight: .medium))
                .foregroundColor(.textSecondary)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var peerList: some View {
        ScrollView {
            LazyVStack(spacing: 12) {
                ForEach(filteredPeers) { peer in
                    peerCard(peer)
                }
            }
            .padding(.bottom, 24)
        }
    }

    private func peerCard(_ peer: PeerInfo) -> some View {
        let latencyColor: Color = {
            guard let rtt = peer.rttMs else {
                return Color.textSecondary
            }
            if rtt < 30.0 {
                return Color.connectedGreen
            } else if rtt < 80.0 {
                return Color.warningYellow
            } else {
                return Color.neonOrange
            }
        }()

        let displayAlias = peer.alias ?? "peer-\(peer.id.prefix(8))"
        let displayFingerprint = peer.id.count > 16
            ? "\(peer.id.prefix(8))...\(peer.id.suffix(8))"
            : peer.id

        return VStack(alignment: .leading, spacing: 10) {
            // Alias and Latency Pill
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 2) {
                    // A long name shortens; the marker beside it stays.
                    HStack(spacing: 6) {
                        Text(displayAlias)
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundColor(.textPrimary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                        if peer.nameUnverified {
                            Text("(unverified name)")
                                .font(.system(size: 11))
                                .foregroundColor(.neonOrange)
                                .lineLimit(1)
                                .fixedSize()
                        }
                    }
                    Text(displayFingerprint)
                        .font(.system(size: 12, weight: .regular, design: .monospaced))
                        .foregroundColor(.textSecondary)
                }
                Spacer()

                HStack(spacing: 6) {
                    Circle()
                        .fill(latencyColor)
                        .frame(width: 6, height: 6)
                    Text(formatRtt(peer.rttMs) ?? "not measured")
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .foregroundColor(latencyColor)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(Color(hex: 0x141414))
                .clipShape(Capsule())
                .overlay(
                    Capsule().stroke(latencyColor.opacity(0.45), lineWidth: 1)
                )
            }

            // Endpoint
            HStack(spacing: 8) {
                Image(systemName: "wifi.router")
                    .font(.system(size: 12))
                    .foregroundColor(.textSecondary)
                Text(peer.endpoint)
                    .font(.system(size: 13, weight: .regular, design: .monospaced))
                    .foregroundColor(.textPrimary)
            }

            // Post-Quantum Kyber Rekey Status
            HStack(spacing: 8) {
                Image(systemName: "lock.fill")
                    .font(.system(size: 12))
                    .foregroundColor(.connectedGreen)
                Text(
                    peer.handshakeSeen
                        ? "\(peer.pqKyberState) rekey \(peer.handshakeSecsAgo)s ago"
                        : "\(peer.pqKyberState) (no handshake yet)"
                )
                    .font(.system(size: 12, weight: .regular, design: .monospaced))
                    .foregroundColor(.textSecondary)
            }
        }
        .padding(16)
        .background(Color.surfaceCard)
        .cornerRadius(14)
        .overlay(
            RoundedRectangle(cornerRadius: 14).stroke(Color.cardBorder, lineWidth: 1)
        )
    }
}
