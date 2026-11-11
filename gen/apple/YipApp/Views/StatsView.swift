import SwiftUI
import Charts
import YipShared

private struct ThroughputPoint: Identifiable {
    let id = UUID()
    let index: Int
    let value: Double
    let stream: String
}

private struct LatencyPoint: Identifiable {
    let id = UUID()
    let index: Int
    let value: Double
}

public struct StatsView: View {
    @ObservedObject private var vpn = VpnManager.shared

    public init() {}

    private var downDataPoints: [ThroughputPoint] {
        vpn.telemetry.downHistory.enumerated().map { index, val in
            ThroughputPoint(index: index, value: val, stream: "RX")
        }
    }

    private var upDataPoints: [ThroughputPoint] {
        vpn.telemetry.upHistory.enumerated().map { index, val in
            ThroughputPoint(index: index, value: val, stream: "TX")
        }
    }

    private var latencyDataPoints: [LatencyPoint] {
        vpn.telemetry.latencyHistory.enumerated().map { index, val in
            LatencyPoint(index: index, value: val)
        }
    }

    private var minLatency: Double {
        vpn.telemetry.latencyHistory.min() ?? vpn.rttMs
    }

    private var maxLatency: Double {
        vpn.telemetry.latencyHistory.max() ?? vpn.rttMs
    }

    private var avgLatency: Double {
        guard !vpn.telemetry.latencyHistory.isEmpty else { return vpn.rttMs }
        return vpn.telemetry.latencyHistory.reduce(0.0, +) / Double(vpn.telemetry.latencyHistory.count)
    }

    private var jitter: Double {
        let history = vpn.telemetry.latencyHistory
        guard history.count > 1 else { return 1.2 }
        var diffSum = 0.0
        for i in 0..<(history.count - 1) {
            diffSum += abs(history[i + 1] - history[i])
        }
        return diffSum / Double(history.count - 1)
    }

    private var peakThroughput: Double {
        let maxDown = vpn.telemetry.downHistory.max() ?? 0.0
        let maxUp = vpn.telemetry.upHistory.max() ?? 0.0
        return max(maxDown, maxUp)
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
                    fecRecoveryCard

                    // 4. NAT Traversal Probe Card
                    natProbeCard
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
                    value: String(format: "%.1f Mbps", vpn.status == .connected ? vpn.downMbps : 842.1),
                    color: .connectedGreen,
                    icon: "arrow.down"
                )

                ratePill(
                    label: "UP",
                    value: String(format: "%.1f Mbps", vpn.status == .connected ? vpn.upMbps : 419.8),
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
                        series: .value("Stream", "Down")
                    )
                    .foregroundStyle(Color.connectedGreen)
                    .lineStyle(StrokeStyle(lineWidth: 2))
                }

                ForEach(upDataPoints) { point in
                    LineMark(
                        x: .value("Sample", point.index),
                        y: .value("Mbps", point.value),
                        series: .value("Stream", "Up")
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

                Text(String(format: "Peak: %.0f Mbps", peakThroughput))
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
                        Text("ROUND-TRIP LATENCY & JITTER")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundColor(.textSecondary)
                        Text("ICMP / Transport RTT Jitter")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(.textPrimary)
                    }
                }
                Spacer()
                Text(String(format: "%.1f ms", vpn.status == .connected ? vpn.rttMs : 24.5))
                    .font(.system(size: 15, weight: .bold, design: .monospaced))
                    .foregroundColor(vpn.rttMs < 35.0 ? .connectedGreen : .warningYellow)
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
                latencyStatItem(label: "MIN", value: String(format: "%.1f ms", minLatency))
                latencyStatItem(label: "AVG", value: String(format: "%.1f ms", avgLatency))
                latencyStatItem(label: "MAX", value: String(format: "%.1f ms", maxLatency))
                latencyStatItem(label: "JITTER", value: String(format: "+/-%.1f ms", jitter))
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

    // MARK: - 3. Reed-Solomon FEC Recovery Stats

    private var fecRecoveryCard: some View {
        let fec = vpn.telemetry.fecStats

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
                        Image(systemName: "shield.checkerboard")
                            .font(.system(size: 14))
                            .foregroundColor(.connectedGreen)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Text("REED-SOLOMON FEC PROTECTION")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundColor(.textSecondary)
                        Text("10/14 Systematic Erasure Coding")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(.textPrimary)
                    }
                }
                Spacer()
                Text("ACTIVE")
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

            HStack(spacing: 20) {
                // Arc Gauge
                ZStack {
                    Circle()
                        .trim(from: 0.15, to: 0.85)
                        .stroke(Color.cardBorder, style: StrokeStyle(lineWidth: 10, lineCap: .round))
                        .rotationEffect(.degrees(90))
                        .frame(width: 105, height: 105)

                    Circle()
                        .trim(from: 0.15, to: 0.15 + 0.70 * (fec.recoveryRate / 100.0))
                        .stroke(Color.connectedGreen, style: StrokeStyle(lineWidth: 10, lineCap: .round))
                        .rotationEffect(.degrees(90))
                        .frame(width: 105, height: 105)

                    VStack(spacing: 2) {
                        Text(String(format: "%.1f%%", fec.recoveryRate))
                            .font(.system(size: 18, weight: .bold, design: .monospaced))
                            .foregroundColor(.connectedGreen)
                        Text("RECOVERED")
                            .font(.system(size: 8, weight: .bold, design: .monospaced))
                            .foregroundColor(.textSecondary)
                    }
                }
                .padding(.leading, 8)

                Spacer()

                // Packet Count Breakdown
                VStack(alignment: .leading, spacing: 8) {
                    fecPacketRow(label: "Recovered", count: "\(fec.recoveredPackets)", color: .connectedGreen)
                    fecPacketRow(label: "Unrecoverable", count: "\(fec.unrecoverablePackets)", color: .disconnectedRed)
                    fecPacketRow(label: "Total FEC", count: "\(fec.totalPackets)", color: .textPrimary)
                }
                .padding(.trailing, 8)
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
                Text(probe.holePunchStatus)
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
                natPropertyRow(label: "STUN NAT TYPE", value: probe.stunType.label, color: .textPrimary)
                natPropertyRow(label: "PUBLIC ENDPOINT", value: probe.publicEndpoint, color: .connectedGreen)
                natPropertyRow(label: "LOCAL ENDPOINT", value: probe.localEndpoint, color: .textSecondary)
                natPropertyRow(label: "STUN SERVER RTT", value: String(format: "%.1f ms", probe.stunRttMs), color: .textPrimary)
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
