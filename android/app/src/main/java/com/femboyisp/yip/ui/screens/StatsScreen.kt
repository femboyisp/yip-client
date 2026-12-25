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
import com.femboyisp.yip.data.NO_DATA_DASH
import com.femboyisp.yip.data.formatMbps
import com.femboyisp.yip.data.formatRtt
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

        // 2. Latency Graph Card (no jitter measurement exists)
        LatencyJitterCard(
            currentRtt = vpnState.rttMs,
            latencyHistory = telemetry.latencyHistory
        )

        Spacer(modifier = Modifier.height(16.dp))

        // 3. Packet counters (rx packets and replay drops; no FEC yet)
        PacketCountersCard(packetStats = telemetry.packetStats)

        Spacer(modifier = Modifier.height(16.dp))

        // 4. NAT Traversal Probe Card: only with a real probe result.
        if (telemetry.natProbe.hasResult) {
            NatProbeCard(natProbe = telemetry.natProbe)
            Spacer(modifier = Modifier.height(24.dp))
        }
    }
}

@Composable
private fun ThroughputChartCard(
    downMbps: Double?,
    upMbps: Double?,
    downHistory: List<Float?>,
    upHistory: List<Float?>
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
                // Not measured yet (the first reading): a dash, not 0.0 Mbps.
                RatePill(
                    label = "DOWN",
                    value = formatMbps(downMbps)?.let { "$it Mbps" } ?: NO_DATA_DASH,
                    color = ConnectedGreen,
                    icon = Icons.Filled.ArrowDownward
                )
                RatePill(
                    label = "UP",
                    value = formatMbps(upMbps)?.let { "$it Mbps" } ?: NO_DATA_DASH,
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

                // Over measured samples only; none measured: a dash.
                val peak = (downHistory.filterNotNull() + upHistory.filterNotNull()).maxOrNull()
                Text(
                    text = peak?.let { String.format(Locale.US, "Peak: %.0f Mbps", it) } ?: "Peak: $NO_DATA_DASH",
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

/**
 * Min, average and max of the readings; null when there are none. The
 * history holds measured readings only (0 is one below 1 ms). No jitter:
 * the readings are the engine's smoothed RTT averaged over peers and
 * polled, not packet samples, so their spread is not jitter.
 */
internal data class LatencyStats(val min: Float?, val avg: Float?, val max: Float?)

internal fun latencyStats(history: List<Float>): LatencyStats {
    val measured = history.filter { !it.isNaN() }
    return LatencyStats(
        min = measured.minOrNull(),
        avg = measured.takeIf { it.isNotEmpty() }?.average()?.toFloat(),
        max = measured.maxOrNull()
    )
}

@Composable
private fun LatencyJitterCard(
    currentRtt: Double?,
    latencyHistory: List<Float>
) {
    // null is shown as "not measured", never as 0.0 ms; below 1 ms "<1 ms".
    val stats = latencyStats(latencyHistory)
    fun ms(v: Float?) = formatRtt(v?.toDouble()) ?: "not measured"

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
                            text = "ROUND-TRIP LATENCY",
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            color = TextSecondary
                        )
                        Text(
                            text = "Transport RTT",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                    }
                }

                Text(
                    text = formatRtt(currentRtt) ?: "not measured",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                    color = when {
                        currentRtt == null -> TextSecondary
                        currentRtt < 35.0 -> ConnectedGreen
                        else -> WarningYellow
                    }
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
                    value = ms(stats.min),
                    modifier = Modifier.weight(1f)
                )
                LatencyStatItem(
                    label = "AVG",
                    value = ms(stats.avg),
                    modifier = Modifier.weight(1f)
                )
                LatencyStatItem(
                    label = "MAX",
                    value = ms(stats.max),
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
private fun PacketCountersCard(packetStats: com.femboyisp.yip.data.PacketStats) {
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
                        contentDescription = "Packet counters",
                        tint = ConnectedGreen,
                        modifier = Modifier.size(16.dp)
                    )
                }
                Spacer(modifier = Modifier.width(10.dp))
                Column {
                    Text(
                        text = "PACKET COUNTERS",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        color = TextSecondary
                    )
                    Text(
                        text = "No FEC in this client yet",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextPrimary
                    )
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                FecPacketStatRow(
                    label = "Received Packets",
                    count = String.format(Locale.US, "%,d", packetStats.rxPackets),
                    color = ConnectedGreen
                )
                FecPacketStatRow(
                    label = "Replay Drops",
                    count = String.format(Locale.US, "%,d", packetStats.replayDrops),
                    color = DisconnectedRed
                )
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
                        text = natProbe.holePunchStatus ?: "unknown",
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
                    value = natProbe.stunType?.label ?: "unknown",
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
                    value = natProbe.stunRttMs?.let { String.format(Locale.US, "%.1f ms", it) } ?: "not measured",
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
