import SwiftUI
import Charts
import YipShared

private struct ThroughputPoint: Identifiable {
    let id = UUID()
    let index: Int
    let value: Double
    let stream: String
    /// The run of measured samples this point belongs to: each run is its
    /// own line, so an unmeasured sample is a gap, not a line through 0.
    let run: Int
}

private struct LatencyPoint: Identifiable {
    let id = UUID()
    let index: Int
    let value: Double
}

public struct StatsView: View {
    @ObservedObject private var vpn = VpnManager.shared

    public init() {}

    private func throughputPoints(_ history: [Double?], stream: String) -> [ThroughputPoint] {
        measuredRuns(history).enumerated().flatMap { run, samples in
            samples.map { ThroughputPoint(index: $0.index, value: $0.value, stream: stream, run: run) }
        }
    }

    private var downDataPoints: [ThroughputPoint] {
        throughputPoints(vpn.telemetry.downHistory, stream: "RX")
    }

    private var upDataPoints: [ThroughputPoint] {
        throughputPoints(vpn.telemetry.upHistory, stream: "TX")
    }

    private var latencyDataPoints: [LatencyPoint] {
        measuredLatency.enumerated().map { index, val in
            LatencyPoint(index: index, value: val)
        }
    }

    /// The history holds measured readings only (0 is one below 1 ms).
    /// nil is shown as "not measured", never as 0.0 ms.
    private var measuredLatency: [Double] {
        vpn.telemetry.latencyHistory.filter { $0.isFinite }
    }

    private var minLatency: Double? { measuredLatency.min() }

    private var maxLatency: Double? { measuredLatency.max() }

    private var avgLatency: Double? {
        let m = measuredLatency
        guard !m.isEmpty else { return nil }
        return m.reduce(0.0, +) / Double(m.count)
    }

    /// No jitter tile: the readings are the engine's smoothed RTT averaged
    /// over peers and polled, not packet samples, so their spread is not
    /// jitter.
    private func msText(_ v: Double?) -> String {
        formatRtt(v) ?? "not measured"
    }

    /// Over measured samples only; nil when none is measured.
    private var peakThroughput: Double? {
        (vpn.telemetry.downHistory.compactMap { $0 } + vpn.telemetry.upHistory.compactMap { $0 }).max()
    }

    public var body: some View {
        ZStack {
            Color.oledBlack.ignoresSafeArea()

            ScrollView {
                VStack(spacing: 16) {
                    // Header Bar
                    headerBar

                    // 1. Real-time Throughput Curves Card
                    throughputCard

                    // 2. Latency Jitter Metrics Card
                    latencyCard

                    // 3. Reed-Solomon FEC Recovery Stats Card
                    packetCountersCard

                    // 4. NAT Traversal Probe Card: only with a real probe result.
                    if vpn.telemetry.natProbe.hasResult {
                        natProbeCard
                    }
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 16)
            }
        }
    }

    // MARK: - Subviews

    private var headerBar: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 2) {
                Text("TELEMETRY")
                    .font(.system(size: 20, weight: .bold, design: .monospaced))
                    .foregroundColor(.textPrimary)
                Text("Real-time Mesh Link Metrics")
                    .font(.system(size: 13, weight: .regular))
                    .foregroundColor(.textSecondary)
            }
            Spacer()
            liveBadge
        }
    }

    private var liveBadge: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(vpn.status == .connected ? Color.connectedGreen : Color.textSecondary)
                .frame(width: 6, height: 6)
            Text(vpn.status == .connected ? "LIVE STREAM" : "OFFLINE")
                .font(.system(size: 11, weight: .bold, design: .monospaced))
                .foregroundColor(vpn.status == .connected ? Color.connectedGreen : Color.textSecondary)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(Color.surfaceCard)
        .cornerRadius(8)
        .overlay(
            RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    // MARK: - 1. Throughput Dynamics

    private var throughputCard: some View {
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
                        Image(systemName: "speedometer")
                            .font(.system(size: 14))
                            .foregroundColor(.connectedGreen)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Text("THROUGHPUT DYNAMICS")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundColor(.textSecondary)
                        Text("Downlink / Uplink Stream")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(.textPrimary)
                    }
                }
                Spacer()
                Text("30s WINDOW")
                    .font(.system(size: 10, weight: .regular, design: .monospaced))
                    .foregroundColor(.textSecondary)
            }

            // Live Rate Pills
            HStack(spacing: 12) {
                ratePill(
                    label: "DOWN",
                    // Not measured yet (the first reading): a dash, not 0.0 Mbps.
                    value: formatMbps(vpn.downMbps).map { "\($0) Mbps" } ?? noDataDash,
                    color: .connectedGreen,
                    icon: "arrow.down"
                )

                ratePill(
                    label: "UP",
                    value: formatMbps(vpn.upMbps).map { "\($0) Mbps" } ?? noDataDash,
                    color: .neonOrange,
                    icon: "arrow.up"
                )
            }

            // SwiftUI Charts Graph
            Chart {
                ForEach(downDataPoints) { point in
                    LineMark(
                        x: .value("Sample", point.index),
                        y: .value("Mbps", point.value),
                        series: .value("Stream", "Down-\(point.run)")
                    )
                    .foregroundStyle(Color.connectedGreen)
                    .lineStyle(StrokeStyle(lineWidth: 2))
                }

                ForEach(upDataPoints) { point in
                    LineMark(
                        x: .value("Sample", point.index),
                        y: .value("Mbps", point.value),
                        series: .value("Stream", "Up-\(point.run)")
                    )
                    .foregroundStyle(Color.neonOrange)
                    .lineStyle(StrokeStyle(lineWidth: 2))
                }
            }
            .chartXAxis(.hidden)
            .chartYAxis {
                AxisMarks(position: .leading) { _ in
                    AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5, dash: [4, 4]))
                        .foregroundStyle(Color.cardBorder)
                    AxisValueLabel()
                        .foregroundStyle(Color.textSecondary)
                        .font(.system(size: 9, design: .monospaced))
                }
            }
            .frame(height: 140)
            .padding(8)
            .background(Color.oledBlack)
            .cornerRadius(8)
            .overlay(
                RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1)
            )

            // Legend
            HStack {
                HStack(spacing: 6) {
                    Circle().fill(Color.connectedGreen).frame(width: 8, height: 8)
                    Text("RX (Downlink)")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.textSecondary)
                }

                Spacer().frame(width: 14)

                HStack(spacing: 6) {
                    Circle().fill(Color.neonOrange).frame(width: 8, height: 8)
                    Text("TX (Uplink)")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.textSecondary)
                }

                Spacer()

                Text(peakThroughput.map { String(format: "Peak: %.0f Mbps", $0) } ?? "Peak: \(noDataDash)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.textSecondary)
            }
        }
        .padding(16)
        .background(Color.surfaceCard)
        .cornerRadius(16)
        .overlay(
            RoundedRectangle(cornerRadius: 16).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private func ratePill(label: String, value: String, color: Color, icon: String) -> some View {
        HStack(spacing: 6) {
            Image(systemName: icon)
                .font(.system(size: 11, weight: .bold))
                .foregroundColor(color)
            Text(label)
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundColor(.textSecondary)
            Text(value)
                .font(.system(size: 12, weight: .bold, design: .monospaced))
                .foregroundColor(color)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(Color.surfaceElevated)
        .cornerRadius(6)
        .overlay(
            RoundedRectangle(cornerRadius: 6).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    // MARK: - 2. Latency Jitter Metrics

    private var latencyCard: some View {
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
                        Image(systemName: "waveform.path.ecg")
                            .font(.system(size: 14))
                            .foregroundColor(.warningYellow)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Text("ROUND-TRIP LATENCY")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundColor(.textSecondary)
                        Text("Transport RTT")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(.textPrimary)
                    }
                }
                Spacer()
                Text(formatRtt(vpn.rttMs) ?? "not measured")
                    .font(.system(size: 15, weight: .bold, design: .monospaced))
                    .foregroundColor(vpn.rttMs.map { $0 < 35.0 ? Color.connectedGreen : Color.warningYellow } ?? .textSecondary)
            }

            // Latency Chart
            Chart {
                ForEach(latencyDataPoints) { point in
                    LineMark(
                        x: .value("Sample", point.index),
                        y: .value("ms", point.value)
                    )
                    .foregroundStyle(Color.warningYellow)
                    .lineStyle(StrokeStyle(lineWidth: 2))

                    AreaMark(
                        x: .value("Sample", point.index),
                        y: .value("ms", point.value)
                    )
                    .foregroundStyle(
                        LinearGradient(
                            colors: [Color.warningYellow.opacity(0.25), Color.warningYellow.opacity(0.0)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )
                }
            }
            .chartXAxis(.hidden)
            .chartYAxis {
                AxisMarks(position: .leading) { _ in
                    AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5, dash: [4, 4]))
                        .foregroundStyle(Color.cardBorder)
                    AxisValueLabel()
                        .foregroundStyle(Color.textSecondary)
                        .font(.system(size: 9, design: .monospaced))
                }
            }
            .frame(height: 110)
            .padding(8)
            .background(Color.oledBlack)
            .cornerRadius(8)
            .overlay(
                RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1)
            )

            // Metrics Grid
            HStack(spacing: 8) {
                latencyStatItem(label: "MIN", value: msText(minLatency))
                latencyStatItem(label: "AVG", value: msText(avgLatency))
                latencyStatItem(label: "MAX", value: msText(maxLatency))
            }
        }
        .padding(16)
        .background(Color.surfaceCard)
        .cornerRadius(16)
        .overlay(
            RoundedRectangle(cornerRadius: 16).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private func latencyStatItem(label: String, value: String) -> some View {
        VStack(spacing: 2) {
            Text(label)
                .font(.system(size: 9, weight: .regular, design: .monospaced))
                .foregroundColor(.textSecondary)
            Text(value)
                .font(.system(size: 11, weight: .bold, design: .monospaced))
                .foregroundColor(.textPrimary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
        .background(Color.surfaceElevated)
        .cornerRadius(8)
        .overlay(
            RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    // MARK: - 3. Packet counters (rx packets and replay drops; no FEC yet)

    private var packetCountersCard: some View {
        let stats = vpn.telemetry.packetStats

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 6)
                        .fill(Color.surfaceElevated)
                        .frame(width: 28, height: 28)
                        .overlay(
                            RoundedRectangle(cornerRadius: 6).stroke(Color.cardBorder, lineWidth: 1)
                        )
                    Image(systemName: "shield.checkerboard")
                        .font(.system(size: 14))
                        .foregroundColor(.connectedGreen)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text("PACKET COUNTERS")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundColor(.textSecondary)
                    Text("No FEC in this client yet")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(.textPrimary)
                }
                Spacer()
            }

            VStack(alignment: .leading, spacing: 8) {
                fecPacketRow(label: "Received Packets", count: "\(stats.rxPackets)", color: .connectedGreen)
                fecPacketRow(label: "Replay Drops", count: "\(stats.replayDrops)", color: .disconnectedRed)
            }
        }
        .padding(16)
        .background(Color.surfaceCard)
        .cornerRadius(16)
        .overlay(
            RoundedRectangle(cornerRadius: 16).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private func fecPacketRow(label: String, count: String, color: Color) -> some View {
        HStack(spacing: 6) {
            Circle().fill(color).frame(width: 6, height: 6)
            Text("\(label):")
                .font(.system(size: 12, design: .monospaced))
                .foregroundColor(.textSecondary)
            Text(count)
                .font(.system(size: 12, weight: .bold, design: .monospaced))
                .foregroundColor(color)
        }
    }

    // MARK: - 4. NAT Traversal Probe Card

    private var natProbeCard: some View {
        let probe = vpn.telemetry.natProbe

        return VStack(alignment: .leading, spacing: 14) {
            HStack {
                HStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 6)
                            .fill(Color.surfaceElevated)
                            .frame(width: 28, height: 28)
                            .overlay(
                                RoundedRectangle(cornerRadius: 6).stroke(Color.cardBorder, lineWidth: 1)
                            )
                        Image(systemName: "checkmark.circle")
                            .font(.system(size: 14))
                            .foregroundColor(.connectedGreen)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Text("NAT TRAVERSAL PROBE")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundColor(.textSecondary)
                        Text("STUN Discovery & Hole Punching")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(.textPrimary)
                    }
                }
                Spacer()
                Text(probe.holePunchStatus ?? "unknown")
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
                natPropertyRow(label: "STUN NAT TYPE", value: probe.stunType?.label ?? "unknown", color: .textPrimary)
                natPropertyRow(label: "PUBLIC ENDPOINT", value: probe.publicEndpoint, color: .connectedGreen)
                natPropertyRow(label: "LOCAL ENDPOINT", value: probe.localEndpoint, color: .textSecondary)
                natPropertyRow(
                    label: "STUN SERVER RTT",
                    value: probe.stunRttMs.map { String(format: "%.1f ms", $0) } ?? "not measured",
                    color: .textPrimary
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

    private func natPropertyRow(label: String, value: String, color: Color) -> some View {
        HStack {
            Text(label)
                .font(.system(size: 10, weight: .regular, design: .monospaced))
                .foregroundColor(.textSecondary)
            Spacer()
            Text(value)
                .font(.system(size: 11, weight: .medium, design: .monospaced))
                .foregroundColor(color)
        }
    }
}
