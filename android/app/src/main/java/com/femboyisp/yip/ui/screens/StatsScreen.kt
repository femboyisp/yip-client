package com.femboyisp.yip.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.femboyisp.yip.data.VpnRepository
import com.femboyisp.yip.ui.components.DualSparklineChart
import com.femboyisp.yip.ui.components.SparklineChart
import com.femboyisp.yip.ui.theme.CardBorder
import com.femboyisp.yip.ui.theme.ConnectedGreen
import com.femboyisp.yip.ui.theme.DisconnectedRed
import com.femboyisp.yip.ui.theme.NeonOrange
import com.femboyisp.yip.ui.theme.OledBlack
import com.femboyisp.yip.ui.theme.SurfaceCard
import com.femboyisp.yip.ui.theme.SurfaceElevated
import com.femboyisp.yip.ui.theme.TextPrimary
import com.femboyisp.yip.ui.theme.TextSecondary
import com.femboyisp.yip.ui.theme.WarningYellow
import java.util.Locale

@Composable
fun StatsScreen(
    repository: VpnRepository = VpnRepository.current,
    modifier: Modifier = Modifier
) {
    val vpnState by repository.vpnState.collectAsStateWithLifecycle()
    val telemetry by repository.telemetry.collectAsStateWithLifecycle()

    val scrollState = rememberScrollState()

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(OledBlack)
            .verticalScroll(scrollState)
            .padding(horizontal = 20.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // Screen Header
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 20.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text(
                    text = "TELEMETRY",
                    style = MaterialTheme.typography.titleLarge,
                    color = TextPrimary,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.sp
                )
                Text(
                    text = "Real-time Mesh Link Metrics",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )
            }

            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .background(SurfaceCard)
                    .border(1.dp, CardBorder, RoundedCornerShape(8.dp))
                    .padding(horizontal = 10.dp, vertical = 6.dp)
            ) {
                Text(
                    text = if (vpnState.connected) "LIVE STREAM" else "OFFLINE",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    color = if (vpnState.connected) ConnectedGreen else TextSecondary
                )
            }
        }

        // 1. Real-time Throughput Sparkline Card
        ThroughputChartCard(
            downMbps = vpnState.downMbps,
            upMbps = vpnState.upMbps,
            downHistory = telemetry.downHistory,
            upHistory = telemetry.upHistory
        )

        Spacer(modifier = Modifier.height(16.dp))

        // 2. Latency Jitter Graph Card
        LatencyJitterCard(
            currentRtt = vpnState.rttMs,
            latencyHistory = telemetry.latencyHistory
        )

        Spacer(modifier = Modifier.height(16.dp))

        // 3. Reed-Solomon FEC Recovery Rate Gauge Card
        FecRecoveryCard(fecStats = telemetry.fecStats)

        Spacer(modifier = Modifier.height(16.dp))

        // 4. NAT Traversal Probe Card
        NatProbeCard(natProbe = telemetry.natProbe)

        Spacer(modifier = Modifier.height(24.dp))
    }
}

@Composable
private fun ThroughputChartCard(
    downMbps: Double,
    upMbps: Double,
    downHistory: List<Float>,
    upHistory: List<Float>
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, CardBorder, RoundedCornerShape(16.dp)),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceCard)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(28.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .background(SurfaceElevated)
                            .border(1.dp, CardBorder, RoundedCornerShape(6.dp)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Speed,
                            contentDescription = "Throughput",
                            tint = ConnectedGreen,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(10.dp))
                    Column {
                        Text(
                            text = "THROUGHPUT DYNAMICS",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            color = TextSecondary
                        )
                        Text(
                            text = "Downlink / Uplink Stream",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                    }
                }

                Text(
                    text = "30s WINDOW",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    color = TextSecondary
                )
            }

            Spacer(modifier = Modifier.height(14.dp))

            // Live rate indicators
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                RatePill(
                    label = "DOWN",
                    value = String.format(Locale.US, "%.1f Mbps", downMbps),
                    color = ConnectedGreen,
                    icon = Icons.Filled.ArrowDownward
                )
                RatePill(
                    label = "UP",
                    value = String.format(Locale.US, "%.1f Mbps", upMbps),
                    color = NeonOrange,
                    icon = Icons.Filled.ArrowUpward
                )
            }

            Spacer(modifier = Modifier.height(14.dp))

            // Canvas Sparkline Graph
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(140.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .border(1.dp, CardBorder, RoundedCornerShape(8.dp))
            ) {
                DualSparklineChart(
                    series1 = downHistory,
                    series2 = upHistory,
                    color1 = ConnectedGreen,
                    color2 = NeonOrange,
                    modifier = Modifier.fillMaxSize()
                )
            }

            Spacer(modifier = Modifier.height(10.dp))

            // Legend Row
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(ConnectedGreen)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "RX (Downlink)",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = TextSecondary
                    )

                    Spacer(modifier = Modifier.width(16.dp))

                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(NeonOrange)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "TX (Uplink)",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = TextSecondary
                    )
                }

                val peak = maxOf(downHistory.maxOrNull() ?: 0f, upHistory.maxOrNull() ?: 0f)
                Text(
                    text = String.format(Locale.US, "Peak: %.0f Mbps", peak),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    color = TextSecondary
                )
            }
        }
    }
}

@Composable
private fun RatePill(
    label: String,
    value: String,
    color: Color,
    icon: ImageVector
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(SurfaceElevated)
            .border(1.dp, CardBorder, RoundedCornerShape(6.dp))
            .padding(horizontal = 8.dp, vertical = 4.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = label,
            tint = color,
            modifier = Modifier.size(14.dp)
        )
        Spacer(modifier = Modifier.width(6.dp))
        Text(
            text = label,
            fontFamily = FontFamily.Monospace,
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            color = TextSecondary
        )
        Spacer(modifier = Modifier.width(6.dp))
        Text(
            text = value,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            color = color
        )
    }
}

@Composable
private fun LatencyJitterCard(
    currentRtt: Double,
    latencyHistory: List<Float>
) {
    val minRtt = latencyHistory.minOrNull() ?: currentRtt.toFloat()
    val maxRtt = latencyHistory.maxOrNull() ?: currentRtt.toFloat()
    val avgRtt = if (latencyHistory.isNotEmpty()) latencyHistory.average().toFloat() else currentRtt.toFloat()
    val jitter = if (latencyHistory.size > 1) {
        val diffs = latencyHistory.zipWithNext { a, b -> kotlin.math.abs(a - b) }
        diffs.average().toFloat()
    } else {
        1.2f
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, CardBorder, RoundedCornerShape(16.dp)),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceCard)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(28.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .background(SurfaceElevated)
                            .border(1.dp, CardBorder, RoundedCornerShape(6.dp)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Filled.NetworkCheck,
                            contentDescription = "Latency",
                            tint = WarningYellow,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(10.dp))
                    Column {
                        Text(
                            text = "ROUND-TRIP LATENCY & JITTER",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            color = TextSecondary
                        )
                        Text(
                            text = "ICMP / Transport RTT Jitter",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                    }
                }

                Text(
                    text = String.format(Locale.US, "%.1f ms", currentRtt),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                    color = if (currentRtt < 35.0) ConnectedGreen else WarningYellow
                )
            }

            Spacer(modifier = Modifier.height(14.dp))

            // Canvas Sparkline Graph
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(110.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .border(1.dp, CardBorder, RoundedCornerShape(8.dp))
            ) {
                SparklineChart(
                    dataPoints = latencyHistory,
                    lineColor = WarningYellow,
                    modifier = Modifier.fillMaxSize()
                )
            }

            Spacer(modifier = Modifier.height(14.dp))

            // Latency metrics grid
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                LatencyStatItem(
                    label = "MIN",
                    value = String.format(Locale.US, "%.1f ms", minRtt),
                    modifier = Modifier.weight(1f)
                )
                LatencyStatItem(
                    label = "AVG",
                    value = String.format(Locale.US, "%.1f ms", avgRtt),
                    modifier = Modifier.weight(1f)
                )
                LatencyStatItem(
                    label = "MAX",
                    value = String.format(Locale.US, "%.1f ms", maxRtt),
                    modifier = Modifier.weight(1f)
                )
                LatencyStatItem(
                    label = "JITTER",
                    value = String.format(Locale.US, "+/-%.1f ms", jitter),
                    modifier = Modifier.weight(1f)
                )
            }
        }
    }
}

@Composable
private fun LatencyStatItem(
    label: String,
    value: String,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .background(SurfaceElevated)
            .border(1.dp, CardBorder, RoundedCornerShape(8.dp))
            .padding(horizontal = 8.dp, vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = label,
            fontFamily = FontFamily.Monospace,
            fontSize = 10.sp,
            color = TextSecondary
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = value,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            color = TextPrimary
        )
    }
}

@Composable
private fun FecRecoveryCard(fecStats: com.femboyisp.yip.data.FecStats) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, CardBorder, RoundedCornerShape(16.dp)),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceCard)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(28.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .background(SurfaceElevated)
                            .border(1.dp, CardBorder, RoundedCornerShape(6.dp)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Security,
                            contentDescription = "FEC Protection",
                            tint = ConnectedGreen,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(10.dp))
                    Column {
                        Text(
                            text = "PACKET INTEGRITY & ANTI-REPLAY",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            color = TextSecondary
                        )
                        Text(
                            text = "10/14 Systematic Erasure Coding",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                    }
                }

                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .background(SurfaceElevated)
                        .border(1.dp, CardBorder, RoundedCornerShape(6.dp))
                        .padding(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    Text(
                        text = "ACTIVE",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        color = ConnectedGreen
                    )
                }
            }

            Spacer(modifier = Modifier.height(20.dp))

            // Circular Recovery Rate Gauge
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceAround
            ) {
                // Arc Gauge
                Box(
                    modifier = Modifier.size(120.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        val stroke = 12.dp.toPx()
                        val padding = stroke / 2f
                        val arcSize = size.width - stroke

                        // Background track
                        drawArc(
                            color = CardBorder,
                            startAngle = 135f,
                            sweepAngle = 270f,
                            useCenter = false,
                            topLeft = androidx.compose.ui.geometry.Offset(padding, padding),
                            size = androidx.compose.ui.geometry.Size(arcSize, arcSize),
                            style = Stroke(width = stroke, cap = StrokeCap.Round)
                        )

                        // Progress arc
                        val progressSweep = (fecStats.recoveryRate.toFloat() / 100f) * 270f
                        drawArc(
                            color = ConnectedGreen,
                            startAngle = 135f,
                            sweepAngle = progressSweep,
                            useCenter = false,
                            topLeft = androidx.compose.ui.geometry.Offset(padding, padding),
                            size = androidx.compose.ui.geometry.Size(arcSize, arcSize),
                            style = Stroke(width = stroke, cap = StrokeCap.Round)
                        )
                    }

                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(
                            text = String.format(Locale.US, "%.1f%%", fecStats.recoveryRate),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 20.sp,
                            fontWeight = FontWeight.Bold,
                            color = ConnectedGreen
                        )
                        Text(
                            text = "RECOVERED",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 9.sp,
                            color = TextSecondary
                        )
                    }
                }

                // Packet Count Breakdown
                Column(
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    FecPacketStatRow(
                        label = "Verified Packets",
                        count = String.format(Locale.US, "%,d", fecStats.recoveredPackets),
                        color = ConnectedGreen
                    )
                    FecPacketStatRow(
                        label = "Replay Drops",
                        count = String.format(Locale.US, "%,d", fecStats.unrecoverablePackets),
                        color = DisconnectedRed
                    )
                    FecPacketStatRow(
                        label = "Total Packets",
                        count = String.format(Locale.US, "%,d", fecStats.totalPackets),
                        color = TextPrimary
                    )
                }
            }
        }
    }
}

@Composable
private fun FecPacketStatRow(
    label: String,
    count: String,
    color: Color
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Box(
            modifier = Modifier
                .size(6.dp)
                .clip(CircleShape)
                .background(color)
        )
        Text(
            text = "$label:",
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            color = TextSecondary
        )
        Text(
            text = count,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            color = color
        )
    }
}

@Composable
private fun NatProbeCard(natProbe: com.femboyisp.yip.data.NatProbeInfo) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, CardBorder, RoundedCornerShape(16.dp)),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceCard)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(28.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .background(SurfaceElevated)
                            .border(1.dp, CardBorder, RoundedCornerShape(6.dp)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Filled.CheckCircle,
                            contentDescription = "NAT Status",
                            tint = ConnectedGreen,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(10.dp))
                    Column {
                        Text(
                            text = "NAT TRAVERSAL PROBE",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            color = TextSecondary
                        )
                        Text(
                            text = "STUN Discovery & Hole Punching",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                    }
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .background(SurfaceElevated)
                        .border(1.dp, CardBorder, RoundedCornerShape(6.dp))
                        .padding(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(ConnectedGreen)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = natProbe.holePunchStatus,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        color = ConnectedGreen
                    )
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            Column(
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                NatPropertyRow(
                    label = "STUN NAT TYPE",
                    value = natProbe.stunType.label,
                    valueColor = TextPrimary
                )
                NatPropertyRow(
                    label = "PUBLIC ENDPOINT",
                    value = natProbe.publicEndpoint,
                    valueColor = ConnectedGreen,
                    isMonospace = true
                )
                NatPropertyRow(
                    label = "LOCAL ENDPOINT",
                    value = natProbe.localEndpoint,
                    valueColor = TextSecondary,
                    isMonospace = true
                )
                NatPropertyRow(
                    label = "STUN SERVER RTT",
                    value = String.format(Locale.US, "%.1f ms", natProbe.stunRttMs),
                    valueColor = TextPrimary,
                    isMonospace = true
                )
            }
        }
    }
}

@Composable
private fun NatPropertyRow(
    label: String,
    value: String,
    valueColor: Color,
    isMonospace: Boolean = false
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(SurfaceElevated)
            .border(1.dp, CardBorder, RoundedCornerShape(8.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            color = TextSecondary
        )
        Text(
            text = value,
            fontFamily = if (isMonospace) FontFamily.Monospace else FontFamily.Default,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            color = valueColor
        )
    }
}
