use crate::profile::DaitaMode;
use serde::{Deserialize, Serialize};

/// Detailed counters for Reed-Solomon / packet FEC recovery.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct FecCounters {
    pub transmitted_symbols: u64,
    pub recovered_packets: u64,
    pub unrecoverable_burst_drops: u64,
    #[serde(default)]
    pub data_symbols: u64,
    #[serde(default)]
    pub parity_symbols: u64,
    #[serde(default)]
    pub current_redundancy_pct: u32,
}

/// An entry in the active overlay routing table.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct RouteEntry {
    pub prefix: String,
    pub next_hop: String,
    pub peer_name: String,
    pub direct: bool,
    pub mtu: u16,
    pub margin: u16,
    pub metric: u32,
}

/// Bucketed latency distribution with percentile rankings and jitter over a rolling window.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Default)]
pub struct JitterHistogram {
    pub buckets: Vec<(String, u32)>,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p99_ms: f64,
    pub jitter_ms: f64,
    /// How many RTT samples the figures come from. 0 means nothing was
    /// measured, and the figures must be shown as no data, not as 0 ms.
    /// Nothing records samples yet: yipd's per-peer `rtt_ms` is the round
    /// trip of the last handshake or rekey, one reading per handshake, and
    /// a poll cannot tell a new reading from the same one read again (on
    /// mobile it is the engine's smoothed estimate). Percentiles or jitter
    /// over polled copies would not mean what they say.
    #[serde(default)]
    pub sample_count: usize,
}

impl JitterHistogram {
    /// Compute percentile metrics and bucket distribution from raw RTT observations.
    pub fn compute(samples: &[f64]) -> Self {
        let valid_samples: Vec<f64> = samples
            .iter()
            .copied()
            .filter(|s| !s.is_nan() && *s >= 0.0)
            .collect();

        if valid_samples.is_empty() {
            return Self {
                buckets: vec![
                    ("< 5ms".to_string(), 0),
                    ("5-10ms".to_string(), 0),
                    ("10-25ms".to_string(), 0),
                    ("25-50ms".to_string(), 0),
                    ("50-100ms".to_string(), 0),
                    ("> 100ms".to_string(), 0),
                ],
                p50_ms: 0.0,
                p90_ms: 0.0,
                p99_ms: 0.0,
                jitter_ms: 0.0,
                sample_count: 0,
            };
        }

        let mut sorted = valid_samples.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let n = sorted.len();
        let p50_idx = ((n - 1) as f64 * 0.50).round() as usize;
        let p90_idx = ((n - 1) as f64 * 0.90).round() as usize;
        let p99_idx = ((n - 1) as f64 * 0.99).round() as usize;

        let p50_ms = sorted[p50_idx];
        let p90_ms = sorted[p90_idx];
        let p99_ms = sorted[p99_idx];

        // RFC 3550 style interarrival jitter
        let jitter_ms = if valid_samples.len() > 1 {
            let mut diff_sum = 0.0;
            for w in valid_samples.windows(2) {
                diff_sum += (w[1] - w[0]).abs();
            }
            diff_sum / (valid_samples.len() - 1) as f64
        } else {
            0.0
        };

        let mut b_under_5 = 0;
        let mut b_5_to_10 = 0;
        let mut b_10_to_25 = 0;
        let mut b_25_to_50 = 0;
        let mut b_50_to_100 = 0;
        let mut b_over_100 = 0;

        for &val in &valid_samples {
            if val < 5.0 {
                b_under_5 += 1;
            } else if val < 10.0 {
                b_5_to_10 += 1;
            } else if val < 25.0 {
                b_10_to_25 += 1;
            } else if val < 50.0 {
                b_25_to_50 += 1;
            } else if val < 100.0 {
                b_50_to_100 += 1;
            } else {
                b_over_100 += 1;
            }
        }

        let buckets = vec![
            ("< 5ms".to_string(), b_under_5),
            ("5-10ms".to_string(), b_5_to_10),
            ("10-25ms".to_string(), b_10_to_25),
            ("25-50ms".to_string(), b_25_to_50),
            ("50-100ms".to_string(), b_50_to_100),
            ("> 100ms".to_string(), b_over_100),
        ];

        Self {
            sample_count: valid_samples.len(),
            buckets,
            p50_ms,
            p90_ms,
            p99_ms,
            jitter_ms,
        }
    }
}

/// Telemetry statistics for split-tunnel bypass filtering.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct BypassStats {
    pub bypassed_packets: u64,
    pub bypassed_bytes: u64,
    pub overlay_routed_packets: u64,
    pub overlay_routed_bytes: u64,
    pub active_excluded_apps: u32,
    pub active_excluded_cidrs: u32,
    pub active_excluded_domains: u32,
}

/// Detailed statistics tracking DAITA defense packet length quantization and cover traffic overhead.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Default)]
pub struct DaitaStats {
    #[serde(default)]
    pub active_mode: DaitaMode,
    pub authentic_packets: u64,
    pub authentic_bytes: u64,
    pub padding_bytes: u64,
    pub cover_packets: u64,
    pub cover_bytes: u64,
    pub overhead_percent: f64,
    pub current_burst_jitter_ms: u32,
}

/// Normalized telemetry snapshot with rolling sparkline history, FEC counters, route table, and jitter histogram.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Default)]
pub struct TelemetrySnapshot {
    /// `None` (JSON null, shown as NO DATA) until a rate is measured
    /// between two counter readings; never a made-up 0.
    #[serde(default)]
    pub down_mbps: Option<f64>,
    /// As `down_mbps`.
    #[serde(default)]
    pub up_mbps: Option<f64>,
    pub fec_recovery_rate: f64,
    /// `None` (NO DATA) until a peer's RTT is measured. yipd counts whole
    /// milliseconds, so `Some(0.0)` is a real reading below 1 ms ("<1 ms").
    #[serde(default)]
    pub avg_rtt_ms: Option<f64>,
    pub sparkline_samples: Vec<u8>, // Scaled 0..100
    /// `None` until something reports counters: shown as no data, never
    /// as zeros (#110).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec_counters: Option<FecCounters>,
    #[serde(default)]
    pub routes: Vec<RouteEntry>,
    #[serde(default)]
    pub histogram: JitterHistogram,
    #[serde(default = "default_active_kem")]
    pub active_kem: String,
    #[serde(default = "default_pqc_handshakes")]
    pub pqc_handshakes: u64,
    #[serde(default = "default_hybrid_security_bits")]
    pub hybrid_security_bits: u32,
    #[serde(default)]
    pub bypass_stats: BypassStats,
    #[serde(default)]
    pub daita_stats: DaitaStats,
    /// Path loss before FEC. yipd does not report it yet, so this is `None`
    /// ("no data") rather than an invented 0.00% (#110).
    #[serde(default)]
    pub clean_loss_pct: Option<f64>,
    #[serde(default)]
    pub crypto_workers: usize,
}

/// No KEM has been reported: do not claim one.
fn default_active_kem() -> String {
    "unknown".to_string()
}

/// No handshake counted yet: 0, not a made-up 1.
fn default_pqc_handshakes() -> u64 {
    0
}

/// No KEM reported, so no security margin either.
fn default_hybrid_security_bits() -> u32 {
    0
}

/// In-memory rolling telemetry engine maintaining throughput history, RTT jitter window, and routing diagnostics.
#[derive(Debug, Clone)]
pub struct TelemetryEngine {
    samples: Vec<u8>,
    max_samples: usize,
    rtt_samples: Vec<f64>,
    max_rtt_samples: usize,
    fec_counters: Option<FecCounters>,
    routes: Vec<RouteEntry>,
    active_kem: String,
    pqc_handshakes: u64,
    hybrid_security_bits: u32,
    bypass_stats: BypassStats,
    daita_stats: DaitaStats,
    crypto_workers: usize,
}

impl TelemetryEngine {
    /// Create a new telemetry engine that retains up to `max_samples` history points.
    pub fn new(max_samples: usize) -> Self {
        Self {
            samples: Vec::with_capacity(max_samples),
            max_samples,
            rtt_samples: Vec::with_capacity(60),
            max_rtt_samples: 60,
            fec_counters: None,
            routes: Vec::new(),
            active_kem: default_active_kem(),
            pqc_handshakes: default_pqc_handshakes(),
            hybrid_security_bits: default_hybrid_security_bits(),
            bypass_stats: BypassStats::default(),
            daita_stats: DaitaStats::default(),
            crypto_workers: 0,
        }
    }

    pub fn crypto_workers(&self) -> usize {
        self.crypto_workers
    }

    pub fn set_crypto_workers(&mut self, workers: usize) {
        self.crypto_workers = workers;
    }

    /// Maximum capacity of sparkline samples retained.
    pub fn max_samples(&self) -> usize {
        self.max_samples
    }

    /// Read-only slice of collected sparkline samples.
    pub fn samples(&self) -> &[u8] {
        &self.samples
    }

    /// Read-only slice of collected RTT latency samples.
    pub fn rtt_samples(&self) -> &[f64] {
        &self.rtt_samples
    }

    /// Record a throughput observation scaled against `max_expected_mbps` into 0..100 range.
    pub fn record_sample(&mut self, current_mbps: f64, max_expected_mbps: f64) {
        if self.max_samples == 0 {
            return;
        }
        let ratio =
            if max_expected_mbps > 0.0 && !current_mbps.is_nan() && !max_expected_mbps.is_nan() {
                (current_mbps / max_expected_mbps).clamp(0.0, 1.0)
            } else {
                0.0
            };
        let normalized = (ratio * 100.0) as u8;
        if self.samples.len() >= self.max_samples {
            self.samples.remove(0);
        }
        self.samples.push(normalized);
    }

    /// Record an RTT latency observation in milliseconds into the rolling window.
    pub fn record_rtt_sample(&mut self, rtt_ms: f64) {
        if self.max_rtt_samples == 0 || rtt_ms.is_nan() || rtt_ms < 0.0 {
            return;
        }
        if self.rtt_samples.len() >= self.max_rtt_samples {
            self.rtt_samples.remove(0);
        }
        self.rtt_samples.push(rtt_ms);
    }

    /// Update FEC symbol transmission, recovery, and burst drop counters.
    pub fn set_fec_counters(&mut self, counters: FecCounters) {
        self.fec_counters = Some(counters);
    }

    /// Update active overlay routes.
    pub fn set_routes(&mut self, routes: Vec<RouteEntry>) {
        self.routes = routes;
    }

    /// Update active KEM algorithm and hybrid security margin bits.
    pub fn set_active_kem(&mut self, kem: impl Into<String>, security_bits: u32) {
        self.active_kem = kem.into();
        self.hybrid_security_bits = security_bits;
    }

    /// Record a completed post-quantum hybrid wire handshake.
    pub fn increment_pqc_handshakes(&mut self) {
        self.pqc_handshakes = self.pqc_handshakes.saturating_add(1);
    }

    /// Current active KEM algorithm string.
    pub fn active_kem(&self) -> &str {
        &self.active_kem
    }

    /// Total count of completed post-quantum hybrid handshakes.
    pub fn pqc_handshakes(&self) -> u64 {
        self.pqc_handshakes
    }

    /// Compute the current JitterHistogram from rolling RTT samples.
    pub fn compute_jitter_histogram(&self) -> JitterHistogram {
        JitterHistogram::compute(&self.rtt_samples)
    }

    /// Produce an immutable snapshot of current telemetry state. With no FEC
    /// measurement the recovery rate is 0 (no data), never an assumed 100%.
    /// A rate that was not measured is `None`.
    pub fn snapshot(
        &self,
        down_mbps: Option<f64>,
        up_mbps: Option<f64>,
        avg_rtt_ms: Option<f64>,
    ) -> TelemetrySnapshot {
        self.snapshot_with_fec(down_mbps, up_mbps, 0.0, avg_rtt_ms)
    }

    /// Produce an immutable snapshot of current telemetry state with custom FEC recovery rate and diagnostics.
    pub fn snapshot_with_fec(
        &self,
        down_mbps: Option<f64>,
        up_mbps: Option<f64>,
        fec_recovery_rate: f64,
        avg_rtt_ms: Option<f64>,
    ) -> TelemetrySnapshot {
        TelemetrySnapshot {
            down_mbps,
            up_mbps,
            fec_recovery_rate,
            avg_rtt_ms,
            sparkline_samples: self.samples.clone(),
            fec_counters: self.fec_counters.clone(),
            routes: self.routes.clone(),
            histogram: self.compute_jitter_histogram(),
            active_kem: self.active_kem.clone(),
            pqc_handshakes: self.pqc_handshakes,
            hybrid_security_bits: self.hybrid_security_bits,
            bypass_stats: self.bypass_stats.clone(),
            daita_stats: self.daita_stats.clone(),
            clean_loss_pct: None,
            crypto_workers: self.crypto_workers,
        }
    }

    /// Clear all recorded sparkline and RTT samples.
    pub fn clear(&mut self) {
        self.samples.clear();
        self.rtt_samples.clear();
    }

    /// Record bypassed traffic (packets and bytes).
    pub fn record_bypass(&mut self, bytes: u64) {
        self.bypass_stats.bypassed_packets = self.bypass_stats.bypassed_packets.saturating_add(1);
        self.bypass_stats.bypassed_bytes = self.bypass_stats.bypassed_bytes.saturating_add(bytes);
    }

    /// Record overlay routed traffic (packets and bytes).
    pub fn record_overlay_traffic(&mut self, bytes: u64) {
        self.bypass_stats.overlay_routed_packets =
            self.bypass_stats.overlay_routed_packets.saturating_add(1);
        self.bypass_stats.overlay_routed_bytes =
            self.bypass_stats.overlay_routed_bytes.saturating_add(bytes);
    }

    /// Set full bypass statistics snapshot.
    pub fn set_bypass_stats(&mut self, stats: BypassStats) {
        self.bypass_stats = stats;
    }

    /// Read-only reference to current bypass statistics.
    pub fn bypass_stats(&self) -> &BypassStats {
        &self.bypass_stats
    }

    /// Record authentic payload and padding overhead.
    pub fn record_authentic_traffic(&mut self, payload_bytes: u64, padding_bytes: u64) {
        self.daita_stats.authentic_packets = self.daita_stats.authentic_packets.saturating_add(1);
        self.daita_stats.authentic_bytes = self
            .daita_stats
            .authentic_bytes
            .saturating_add(payload_bytes);
        self.daita_stats.padding_bytes =
            self.daita_stats.padding_bytes.saturating_add(padding_bytes);
        self.recompute_daita_overhead();
    }

    /// Record decoy cover packet and overhead bytes.
    pub fn record_cover_traffic(&mut self, cover_bytes: u64) {
        self.daita_stats.cover_packets = self.daita_stats.cover_packets.saturating_add(1);
        self.daita_stats.cover_bytes = self.daita_stats.cover_bytes.saturating_add(cover_bytes);
        self.recompute_daita_overhead();
    }

    fn recompute_daita_overhead(&mut self) {
        let total_overhead = self
            .daita_stats
            .padding_bytes
            .saturating_add(self.daita_stats.cover_bytes);
        let total_traffic = self
            .daita_stats
            .authentic_bytes
            .saturating_add(total_overhead);
        self.daita_stats.overhead_percent = if total_traffic > 0 {
            (total_overhead as f64 / total_traffic as f64) * 100.0
        } else {
            0.0
        };
    }

    /// Set full DAITA statistics.
    pub fn set_daita_stats(&mut self, stats: DaitaStats) {
        self.daita_stats = stats;
    }

    /// Read-only reference to current DAITA statistics.
    pub fn daita_stats(&self) -> &DaitaStats {
        &self.daita_stats
    }
}

/// Node in the peer topology graph.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct TopologyNode {
    pub id: String,
    pub label: String,
    pub ip: String,
    pub is_self: bool,
    pub is_relay: bool,
    /// `None` until measured.
    pub rtt_ms: Option<f64>,
    pub kem_algo: String,
    /// `None` (NO DATA) when nothing counted this node's bytes: the local
    /// node, or a mobile peer that shares the tunnel's counters.
    #[serde(default)]
    pub rx_bytes: Option<u64>,
    /// As `rx_bytes`.
    #[serde(default)]
    pub tx_bytes: Option<u64>,
    /// Whether the peer has an established session (see
    /// [`crate::ipc::PeerInfo::is_connected`]). A peer that is not connected
    /// is neither direct nor relayed. Always true for the local node.
    #[serde(default)]
    pub connected: bool,
    /// Where yipd's name for the peer comes from, and whether the label is
    /// unverified (as in the peer list).
    #[serde(default)]
    pub name_source: Option<String>,
    #[serde(default)]
    pub name_unverified: bool,
}

/// Link/edge between nodes in the topology graph.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct TopologyLink {
    pub source: String,
    pub target: String,
    /// Direct path to a connected peer. False for a relayed peer and for a
    /// peer that is not connected (see `connected`).
    pub direct: bool,
    /// Whether the peer has an established session.
    #[serde(default)]
    pub connected: bool,
    pub rtt_ms: Option<f64>,
    /// The route metric yipd reported for this peer; `None` when there is
    /// no such route (nothing is made up).
    pub metric: Option<u32>,
    pub latency_category: LatencyCategory,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
pub enum LatencyCategory {
    #[default]
    Optimal, // < 15ms
    Normal,   // 15 - 50ms
    Elevated, // > 50ms
    /// No RTT measured yet.
    Unmeasured,
}

impl LatencyCategory {
    /// The category of a reading; `None` (not measured) is `Unmeasured`.
    /// A reading of 0 is a real one below 1 ms.
    pub fn from_rtt(rtt_ms: Option<f64>) -> Self {
        let Some(rtt_ms) = rtt_ms.filter(|v| v.is_finite()) else {
            return Self::Unmeasured;
        };
        if rtt_ms < 15.0 {
            Self::Optimal
        } else if rtt_ms <= 50.0 {
            Self::Normal
        } else {
            Self::Elevated
        }
    }
}

/// Complete network mesh topology projection.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Default)]
pub struct MeshTopologyGraph {
    pub nodes: Vec<TopologyNode>,
    pub links: Vec<TopologyLink>,
    pub total_peers: usize,
    /// Connected peers over a direct path.
    pub direct_peers: usize,
    /// Connected peers over a relay.
    pub relay_peers: usize,
    /// Peers without an established session: never reached, or still
    /// handshaking. Counted neither as direct nor as relay.
    #[serde(default)]
    pub unconnected_peers: usize,
    /// Over the measured peers; `None` when none is measured.
    pub avg_rtt_ms: Option<f64>,
}

/// Project peer connections and active routes into an interactive topology graph.
pub fn build_mesh_topology(
    self_ip: Option<&str>,
    self_name: Option<&str>,
    peers: &[crate::ipc::PeerInfo],
    routes: &[RouteEntry],
) -> MeshTopologyGraph {
    let self_id = "node-self".to_string();
    let self_node = TopologyNode {
        id: self_id.clone(),
        label: self_name.unwrap_or("Local Node").to_string(),
        ip: self_ip.unwrap_or("::/128").to_string(),
        is_self: true,
        is_relay: false,
        rtt_ms: None,
        kem_algo: "unknown".to_string(),
        // Nothing counts the local node's own bytes: NO DATA, not 0 B.
        rx_bytes: None,
        tx_bytes: None,
        connected: true,
        name_source: None,
        name_unverified: false,
    };

    let mut nodes = vec![self_node];
    let mut links = Vec::new();
    let mut direct_peers = 0;
    let mut relay_peers = 0;
    let mut unconnected_peers = 0;
    let mut total_rtt = 0.0;
    let mut measured = 0usize;
    let total_peers = peers.len();
    let mut used_ids = std::collections::HashSet::new();

    for (i, peer) in peers.iter().enumerate() {
        // By the peer's id: addresses can repeat ("relayed"). Two peers
        // without an id at the same address still get two nodes.
        let mut peer_id = format!("node-{}", peer.key().replace([':', '.'], "-"));
        if !used_ids.insert(peer_id.clone()) {
            peer_id = format!("{peer_id}-{i}");
            used_ids.insert(peer_id.clone());
        }
        // A peer without a session is neither direct nor relayed.
        let connected = peer.is_connected();
        let direct = connected && peer.direct;
        let is_relay = connected && !peer.direct;
        if !connected {
            unconnected_peers += 1;
        } else if direct {
            direct_peers += 1;
        } else {
            relay_peers += 1;
        }
        // An unmeasured peer (None) does not pull the average down.
        if let Some(rtt) = peer.rtt_ms {
            total_rtt += rtt;
            measured += 1;
        }

        nodes.push(TopologyNode {
            id: peer_id.clone(),
            label: peer.name.clone(),
            ip: peer.ip.clone(),
            is_self: false,
            is_relay,
            rtt_ms: peer.rtt_ms,
            kem_algo: peer.kem_algo.clone(),
            rx_bytes: peer.rx_bytes,
            tx_bytes: peer.tx_bytes,
            connected,
            name_source: peer.name_source.clone(),
            name_unverified: peer.name_unverified,
        });

        let metric = routes
            .iter()
            .find(|r| r.peer_name == peer.name || r.next_hop == peer.ip)
            .map(|r| r.metric);

        links.push(TopologyLink {
            source: self_id.clone(),
            target: peer_id,
            direct,
            connected,
            rtt_ms: peer.rtt_ms,
            metric,
            latency_category: LatencyCategory::from_rtt(peer.rtt_ms),
        });
    }

    // A float division by zero cannot panic; `measured > 0` keeps it from
    // reporting NaN.
    let avg_rtt_ms = (measured > 0).then_some(total_rtt / measured as f64);

    MeshTopologyGraph {
        nodes,
        links,
        total_peers,
        direct_peers,
        relay_peers,
        unconnected_peers,
        avg_rtt_ms,
    }
}

/// Detailed state of an individual packet or shard slot in a Reed-Solomon block.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub enum PacketSlotStatus {
    DataIntact,
    DataRecovered,
    DataUnrecoverable,
    ParityIntact,
    ParityLost,
}

/// Result of a simulated packet loss and Reed-Solomon erasure reconstruction.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct FecSimulationResult {
    pub total_shards: usize,
    pub data_shards: usize,
    pub parity_shards: usize,
    pub dropped_count: usize,
    pub recovered_count: usize,
    pub unrecoverable_count: usize,
    pub recovery_successful: bool,
    pub loss_ratio_pct: f64,
    pub effective_goodput_pct: f64,
    pub packet_slots: Vec<PacketSlotStatus>,
}

/// Simulates wire packet erasure and Reed-Solomon algebraic reconstruction.
///
/// In an (N, K) = (K+M, K) Reed-Solomon erasure code:
/// - K is data shards, M is parity shards.
/// - Any dropped data shards can be 100% reconstructed without retransmission
///   if and only if at least K shards survive (i.e., dropped_count <= M).
pub fn simulate_fec_recovery(
    data_shards: usize,
    parity_shards: usize,
    dropped_indices: &[usize],
) -> FecSimulationResult {
    let k = data_shards.max(1);
    let m = parity_shards;
    let n = k + m;

    let mut dropped_set = std::collections::BTreeSet::new();
    for &idx in dropped_indices {
        if idx < n {
            dropped_set.insert(idx);
        }
    }

    let dropped_count = dropped_set.len();
    let recovery_successful = dropped_count <= m;

    let mut recovered_count = 0;
    let mut unrecoverable_count = 0;
    let mut packet_slots = Vec::with_capacity(n);

    for i in 0..n {
        let is_data = i < k;
        let is_dropped = dropped_set.contains(&i);

        let status = if is_data {
            if is_dropped {
                if recovery_successful {
                    recovered_count += 1;
                    PacketSlotStatus::DataRecovered
                } else {
                    unrecoverable_count += 1;
                    PacketSlotStatus::DataUnrecoverable
                }
            } else {
                PacketSlotStatus::DataIntact
            }
        } else if is_dropped {
            PacketSlotStatus::ParityLost
        } else {
            PacketSlotStatus::ParityIntact
        };

        packet_slots.push(status);
    }

    let loss_ratio_pct = if n > 0 {
        (dropped_count as f64 / n as f64) * 100.0
    } else {
        0.0
    };

    let delivered_data = if recovery_successful {
        k
    } else {
        k.saturating_sub(unrecoverable_count)
    };

    let effective_goodput_pct = if n > 0 {
        (delivered_data as f64 / n as f64) * 100.0
    } else {
        0.0
    };

    FecSimulationResult {
        total_shards: n,
        data_shards: k,
        parity_shards: m,
        dropped_count,
        recovered_count,
        unrecoverable_count,
        recovery_successful,
        loss_ratio_pct,
        effective_goodput_pct,
        packet_slots,
    }
}
