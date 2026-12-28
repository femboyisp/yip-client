use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use tokio::runtime::Runtime;
use yip_core::certificate::hex_encode;
use yip_core::ipc::{DaemonStatus, PeerInfo};
use yip_core::mobile::{
    EgressProtector, MobileConfig, MobilePeer, MobileStats, MobileTunnelEngine, MobileTunnelHandle,
    MockPacketChannel, MockPacketController, DEFAULT_IOS_MTU,
};
use yip_core::profile::{Profile, RouteMode};
use yip_core::telemetry::{TelemetryEngine, TelemetrySnapshot};

static FALLBACK_RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// The embedded mobile engine here runs on an in-memory `MockPacketChannel`
/// with no system tunnel, so it is a preview only: it exists in tests and in
/// builds with the `mobile-preview` feature, never in a release (#110). The
/// shipped mobile apps are the native iOS and Android ones.
pub const MOBILE_PREVIEW: bool = cfg!(any(test, feature = "mobile-preview"));

/// Default Apple App Group identifier for cross-process coordination with NetworkExtension.
pub const DEFAULT_IOS_APP_GROUP: &str = "group.com.femboyisp.yip";

/// Target mobile platform for platform-specific VPN extension control and configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[allow(dead_code)]
pub enum PlatformMobileTarget {
    Android,
    Ios,
    GenericMock,
}

#[allow(dead_code)]
pub type MobilePlatform = PlatformMobileTarget;

/// Serializable payload matching the iOS PacketTunnelProvider configuration format.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IosProviderConfig {
    #[serde(flatten)]
    pub config: MobileConfig,
    pub peers: Vec<MobilePeer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind_addr: Option<String>,
}

/// Derives or resolves self-certifying overlay IPv6 address for the profile.
pub fn derive_overlay_ipv6(profile: &Profile) -> String {
    if let Some(ref ip) = profile.assigned_ip {
        if !ip.trim().is_empty() {
            return ip.clone();
        }
    }
    let hash = blake3::hash(profile.network_id.as_bytes());
    let mut ip_bytes = [0u8; 16];
    ip_bytes[0] = 0xfd;
    ip_bytes[1] = 0x00;
    ip_bytes[2] = 0x79; // 'y'
    ip_bytes[3] = 0x69; // 'i'
    ip_bytes[4] = 0x70; // 'p'
    ip_bytes[5..16].copy_from_slice(&hash.as_bytes()[0..11]);
    std::net::Ipv6Addr::from(ip_bytes).to_string()
}

/// The profile's rendezvous as the initial peer. The traffic secret is a
/// zeroed placeholder: no key material is ever derived from `network_id`
/// (#74). The engine cannot transmit until a real PQNoise IK session exists.
/// A profile without a parseable endpoint yields no peers.
pub fn resolve_profile_peers(profile: &Profile) -> Result<Vec<MobilePeer>, String> {
    let mut peers = Vec::new();
    if let Some(ref ep) = profile.endpoint {
        if let Ok(addr) = ep.parse::<SocketAddr>() {
            let hash = blake3::hash(profile.network_id.as_bytes());
            let mut peer_id = [0u8; 8];
            peer_id.copy_from_slice(&hash.as_bytes()[..8]);
            peers.push(MobilePeer::new(peer_id, addr, [0u8; 32]));
        }
    }
    Ok(peers)
}

/// Resolves route mode string for mobile configuration when no exit gateway or netmap is configured.
pub fn resolve_route_mode(route_mode: &RouteMode) -> String {
    match route_mode {
        // Without an explicit exit gateway or netmap control plane, connect mesh-only
        // so full-tunnel traffic is never blackholed (#63).
        RouteMode::ExitNode => "mesh".to_string(),
        RouteMode::SplitTunnel => "split".to_string(),
        RouteMode::MeshOnly => "mesh".to_string(),
    }
}

/// Resolves the effective mobile route mode for a full `Profile`, preserving `"exit"` when
/// an explicit exit gateway (including partial configs that must fail closed) or a `yip-ctrl`
/// netmap (`control_url`) is configured (#63).
fn resolve_profile_route_mode(profile: &Profile) -> String {
    let has_exit_source = profile
        .exit_gateway_endpoint
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || profile
            .exit_gateway_public_key
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        || profile
            .exit_gateway_pq_public_key
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        || profile
            .control_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    if profile.route_mode == RouteMode::ExitNode && has_exit_source {
        "exit".to_string()
    } else {
        resolve_route_mode(&profile.route_mode)
    }
}

/// Manages embedded mobile VPN tunnel lifecycle, status queries, and metrics.
pub struct MobileVpnBridge {
    is_mobile: AtomicBool,
    platform: Mutex<PlatformMobileTarget>,
    tunnel_handle: Mutex<Option<MobileTunnelHandle>>,
    active_profile: Mutex<Option<Profile>>,
    mock_controller: Mutex<Option<MockPacketController>>,
    telemetry: Mutex<TelemetryEngine>,
    /// The byte counters at the last telemetry read, for a measured rate.
    last_bytes: Mutex<Option<ByteSample>>,
}

/// Whether the mobile engine reaches a peer at this endpoint directly: a
/// relayed peer has port 0, an address that is not its own.
fn is_direct_endpoint(endpoint: &SocketAddr) -> bool {
    endpoint.port() != 0
}

/// Tunnel byte counters at one moment.
#[derive(Debug, Clone, Copy)]
struct ByteSample {
    at: std::time::Instant,
    rx: u64,
    tx: u64,
}

/// Mbit/s between two counter readings; `None` (no measurement) for the
/// first reading, a counter reset or no time passed, never a made-up 0.0
/// nor a cumulative total shown as a rate.
fn mbps_between(prev: Option<ByteSample>, now: ByteSample) -> (Option<f64>, Option<f64>) {
    let Some(prev) = prev else {
        return (None, None);
    };
    let secs = now.at.saturating_duration_since(prev.at).as_secs_f64();
    if secs <= 0.0 || now.rx < prev.rx || now.tx < prev.tx {
        return (None, None);
    }
    let rate = |delta: u64| (delta as f64 * 8.0) / 1_000_000.0 / secs;
    (Some(rate(now.rx - prev.rx)), Some(rate(now.tx - prev.tx)))
}

/// The mobile engine's peers as the peer list shows them. The engine
/// counts bytes for the whole tunnel, not per peer: they are a peer's own
/// only when it is the one peer, otherwise `None` (NO DATA), not 0 B. A
/// peer is `established` once a handshake with it completed, else `idle`
/// (not connected: not online, not a relay hop).
fn mobile_peer_infos(stats: &MobileStats, peers: Vec<MobilePeer>) -> Vec<PeerInfo> {
    let summaries: std::collections::HashMap<&str, &yip_core::mobile::engine::MobilePeerSummary> =
        stats.peers.iter().map(|s| (s.id.as_str(), s)).collect();
    let single_peer = peers.len() == 1;
    peers
        .into_iter()
        .enumerate()
        .map(|(i, p)| {
            let id_hex = hex_encode(&p.peer_id);
            let display_id = if id_hex.len() >= 4 {
                &id_hex[..4]
            } else {
                &id_hex
            };
            let summary = summaries.get(id_hex.as_str()).copied();
            // The controller's name for the peer is a suggestion nobody
            // signed: shown with the unverified marker.
            let controller_name = summary
                .filter(|s| s.name_unverified && !s.alias.is_empty())
                .map(|s| s.alias.clone());
            let name = controller_name
                .clone()
                .unwrap_or_else(|| format!("mobile-peer-{}-{}", i + 1, display_id));
            let connected = summary.is_some_and(|s| s.handshake_seen);
            // The engine marks a peer it reaches through a relay with port
            // 0 (no address of its own).
            let direct = is_direct_endpoint(&p.endpoint);
            PeerInfo {
                name,
                name_unverified: controller_name.is_some(),
                name_source: controller_name
                    .as_ref()
                    .map(|_| "controller_name".to_string()),
                controller_name,
                id: id_hex.clone(),
                ip: if direct {
                    p.endpoint.to_string()
                } else if connected {
                    "relayed".to_string()
                } else {
                    // Never reached: not a relayed peer either.
                    "not connected".to_string()
                },
                // What the engine measured and negotiated; `None` and
                // "unknown" when it has not (no made-up figures).
                rtt_ms: summary.and_then(|s| s.rtt_ms),
                rx_bytes: single_peer.then_some(stats.rx_bytes),
                tx_bytes: single_peer.then_some(stats.tx_bytes),
                direct,
                state: Some(if connected { "established" } else { "idle" }.to_string()),
                kem_algo: summary
                    .map_or_else(|| "unknown".to_string(), |s| s.pq_kyber_state.clone()),
                pqc_hybrid: summary.is_some_and(|s| s.pq_kyber_state.contains("ML-KEM")),
                ..Default::default()
            }
        })
        .collect()
}

impl Default for MobileVpnBridge {
    fn default() -> Self {
        Self::new(false)
    }
}

impl MobileVpnBridge {
    /// Creates a new MobileVpnBridge with specified initial mobile mode.
    pub fn new(is_mobile: bool) -> Self {
        let default_platform = if cfg!(target_os = "ios") {
            PlatformMobileTarget::Ios
        } else if cfg!(target_os = "android") {
            PlatformMobileTarget::Android
        } else {
            PlatformMobileTarget::GenericMock
        };
        Self::with_platform(is_mobile, default_platform)
    }

    /// Creates a new MobileVpnBridge with specified mobile mode and platform target.
    #[allow(dead_code)]
    pub fn with_platform(is_mobile: bool, platform: PlatformMobileTarget) -> Self {
        Self {
            is_mobile: AtomicBool::new(is_mobile && MOBILE_PREVIEW),
            platform: Mutex::new(platform),
            tunnel_handle: Mutex::new(None),
            active_profile: Mutex::new(None),
            mock_controller: Mutex::new(None),
            telemetry: Mutex::new(TelemetryEngine::new(30)),
            last_bytes: Mutex::new(None),
        }
    }

    /// Returns current platform target.
    #[allow(dead_code)]
    pub fn platform(&self) -> PlatformMobileTarget {
        self.platform
            .lock()
            .map(|p| *p)
            .unwrap_or(PlatformMobileTarget::GenericMock)
    }

    /// Sets the platform mobile target.
    #[allow(dead_code)]
    pub fn set_platform(&self, platform: PlatformMobileTarget) {
        if let Ok(mut p) = self.platform.lock() {
            *p = platform;
        }
    }

    /// Returns true if mobile VPN dispatch mode is active.
    pub fn is_mobile(&self) -> bool {
        self.is_mobile.load(Ordering::SeqCst)
    }

    /// Sets whether mobile VPN dispatch mode is active.
    #[allow(dead_code)]
    pub fn set_mobile_mode(&self, enabled: bool) {
        self.is_mobile
            .store(enabled && MOBILE_PREVIEW, Ordering::SeqCst);
    }

    /// Returns default iOS App Group container identifier.
    pub fn get_ios_app_group_path(&self) -> String {
        DEFAULT_IOS_APP_GROUP.to_string()
    }

    /// Builds and serializes the iOS provider configuration JSON.
    pub fn build_ios_provider_config(&self, profile: &Profile) -> Result<String, String> {
        let peers = resolve_profile_peers(profile)?;
        let route_mode_str = resolve_profile_route_mode(profile);
        let overlay_ipv6 = derive_overlay_ipv6(profile);

        let config = MobileConfig {
            overlay_ipv6,
            route_mode: route_mode_str,
            mtu: DEFAULT_IOS_MTU,
            keepalive_interval_secs: 25,
            excluded_apps: profile
                .split_tunnel
                .as_ref()
                .map(|st| st.apps.clone())
                .unwrap_or_default(),
            crypto_workers: profile.crypto_workers,
            network_id: profile.network_id.clone(),
            endpoint: profile.endpoint.clone().unwrap_or_default(),
            ca_public: profile.ca_root_pubkey.clone().unwrap_or_default(),
            cert: profile.member_cert_hex.clone().unwrap_or_default(),
            roots: profile.roots_hex.clone().unwrap_or_default(),
            local_private: profile.local_private_hex.clone().unwrap_or_default(),
            local_pq_seed: profile.local_pq_seed_hex.clone().unwrap_or_default(),
            member_sign_private: profile.member_sign_private_hex.clone().unwrap_or_default(),
            obf_psk: profile.obf_psk_hex.clone().unwrap_or_default(),
            control_url: profile.control_url.clone().unwrap_or_default(),
            control_mesh_id: profile.control_mesh_id.clone().unwrap_or_default(),
            control_node_id: profile.control_node_id.clone().unwrap_or_default(),
            control_sign_private: profile.control_sign_private_hex.clone().unwrap_or_default(),
            relays: profile.relays.clone(),
            split_include_cidrs: profile
                .split_tunnel
                .as_ref()
                .filter(|st| st.enabled && matches!(st.mode, yip_core::profile::SplitMode::Include))
                .map(|st| st.cidrs.clone())
                .unwrap_or_default(),
            split_exclude_cidrs: profile
                .split_tunnel
                .as_ref()
                .filter(|st| st.enabled && matches!(st.mode, yip_core::profile::SplitMode::Exclude))
                .map(|st| st.cidrs.clone())
                .unwrap_or_default(),
            exit_gateway_endpoint: profile.exit_gateway_endpoint.clone().unwrap_or_default(),
            exit_gateway_public_key: profile.exit_gateway_public_key.clone().unwrap_or_default(),
            exit_gateway_pq_public_key: profile
                .exit_gateway_pq_public_key
                .clone()
                .unwrap_or_default(),
            device_name: profile
                .device_name
                .as_deref()
                .map(yip_core::dns::sanitize_dns_label)
                .unwrap_or_else(yip_core::dns::default_device_name),
            mdns_enabled: profile.mdns_enabled,
            ..MobileConfig::default()
        };

        let provider_config = IosProviderConfig {
            config: config.clone(),
            peers,
            bind_addr: None,
        };

        serde_json::to_string(&provider_config)
            .map_err(|e| format!("Failed to serialize iOS provider config: {e}"))
    }

    /// Launches a live embedded tunnel engine for the given profile.
    pub fn connect_mobile_profile(&self, profile: &Profile) -> Result<(), String> {
        if !MOBILE_PREVIEW {
            return Err(
                "The embedded mobile engine is a preview with no system tunnel; use the native yip app"
                    .to_string(),
            );
        }
        self.disconnect_mobile()?;

        let peers = resolve_profile_peers(profile)?;
        let route_mode_str = resolve_profile_route_mode(profile);
        let overlay_ipv6 = derive_overlay_ipv6(profile);

        let config = MobileConfig {
            overlay_ipv6,
            route_mode: route_mode_str,
            mtu: DEFAULT_IOS_MTU,
            keepalive_interval_secs: 25,
            excluded_apps: profile
                .split_tunnel
                .as_ref()
                .map(|st| st.apps.clone())
                .unwrap_or_default(),
            crypto_workers: profile.crypto_workers,
            network_id: profile.network_id.clone(),
            endpoint: profile.endpoint.clone().unwrap_or_default(),
            ca_public: profile.ca_root_pubkey.clone().unwrap_or_default(),
            cert: profile.member_cert_hex.clone().unwrap_or_default(),
            roots: profile.roots_hex.clone().unwrap_or_default(),
            local_private: profile.local_private_hex.clone().unwrap_or_default(),
            local_pq_seed: profile.local_pq_seed_hex.clone().unwrap_or_default(),
            member_sign_private: profile.member_sign_private_hex.clone().unwrap_or_default(),
            obf_psk: profile.obf_psk_hex.clone().unwrap_or_default(),
            control_url: profile.control_url.clone().unwrap_or_default(),
            control_mesh_id: profile.control_mesh_id.clone().unwrap_or_default(),
            control_node_id: profile.control_node_id.clone().unwrap_or_default(),
            control_sign_private: profile.control_sign_private_hex.clone().unwrap_or_default(),
            relays: profile.relays.clone(),
            split_include_cidrs: profile
                .split_tunnel
                .as_ref()
                .filter(|st| st.enabled && matches!(st.mode, yip_core::profile::SplitMode::Include))
                .map(|st| st.cidrs.clone())
                .unwrap_or_default(),
            split_exclude_cidrs: profile
                .split_tunnel
                .as_ref()
                .filter(|st| st.enabled && matches!(st.mode, yip_core::profile::SplitMode::Exclude))
                .map(|st| st.cidrs.clone())
                .unwrap_or_default(),
            exit_gateway_endpoint: profile.exit_gateway_endpoint.clone().unwrap_or_default(),
            exit_gateway_public_key: profile.exit_gateway_public_key.clone().unwrap_or_default(),
            exit_gateway_pq_public_key: profile
                .exit_gateway_pq_public_key
                .clone()
                .unwrap_or_default(),
            device_name: profile
                .device_name
                .as_deref()
                .map(yip_core::dns::sanitize_dns_label)
                .unwrap_or_else(yip_core::dns::default_device_name),
            mdns_enabled: profile.mdns_enabled,
            ..MobileConfig::default()
        };

        let (channel, controller) = MockPacketChannel::pair(128);
        let protector = EgressProtector::default();

        let engine = MobileTunnelEngine::new(Box::new(channel), protector, config, peers)
            .map_err(|e| format!("Failed to initialize MobileTunnelEngine: {e}"))?;

        let handle = match tokio::runtime::Handle::try_current() {
            Ok(_) => engine.start(),
            Err(_) => {
                let rt = FALLBACK_RUNTIME.get_or_init(|| {
                    tokio::runtime::Builder::new_multi_thread()
                        .enable_all()
                        .build()
                        .expect("Failed to initialize fallback Tokio runtime")
                });
                let _guard = rt.enter();
                engine.start()
            }
        };

        let mut handle_guard = self
            .tunnel_handle
            .lock()
            .map_err(|_| "Failed to lock tunnel handle".to_string())?;
        *handle_guard = Some(handle);

        let mut ctrl_guard = self
            .mock_controller
            .lock()
            .map_err(|_| "Failed to lock mock controller".to_string())?;
        *ctrl_guard = Some(controller);

        let mut prof_guard = self
            .active_profile
            .lock()
            .map_err(|_| "Failed to lock active profile".to_string())?;
        *prof_guard = Some(profile.clone());

        Ok(())
    }

    /// Stops the active tunnel and clears tunnel state.
    pub fn disconnect_mobile(&self) -> Result<(), String> {
        let mut handle_guard = self
            .tunnel_handle
            .lock()
            .map_err(|_| "Failed to lock tunnel handle".to_string())?;
        if let Some(handle) = handle_guard.take() {
            handle.stop();
        }

        let mut prof_guard = self
            .active_profile
            .lock()
            .map_err(|_| "Failed to lock active profile".to_string())?;
        *prof_guard = None;

        let mut ctrl_guard = self
            .mock_controller
            .lock()
            .map_err(|_| "Failed to lock mock controller".to_string())?;
        *ctrl_guard = None;

        // The next tunnel's first reading must not be compared with this
        // one's last.
        if let Ok(mut last) = self.last_bytes.lock() {
            *last = None;
        }

        Ok(())
    }

    /// Returns the current mobile daemon status.
    pub fn get_mobile_status(&self) -> Result<DaemonStatus, String> {
        let handle_guard = self
            .tunnel_handle
            .lock()
            .map_err(|_| "Failed to lock tunnel handle".to_string())?;
        let prof_guard = self
            .active_profile
            .lock()
            .map_err(|_| "Failed to lock active profile".to_string())?;

        let is_running = handle_guard.as_ref().is_some_and(|h| h.is_running());
        if is_running && prof_guard.is_some() {
            let prof = prof_guard.as_ref().unwrap();
            let overlay_ip = Some(derive_overlay_ipv6(prof));
            Ok(DaemonStatus {
                connected: true,
                overlay_ip,
                network_id: Some(prof.network_id.clone()),
                active_kem: None,
                crypto_workers: prof.crypto_workers,
            })
        } else {
            Ok(DaemonStatus {
                connected: false,
                overlay_ip: None,
                network_id: None,
                active_kem: None,
                crypto_workers: 0,
            })
        }
    }

    /// Returns a telemetry snapshot from the mobile tunnel engine.
    pub fn get_mobile_telemetry(&self) -> Result<TelemetrySnapshot, String> {
        let handle_guard = self
            .tunnel_handle
            .lock()
            .map_err(|_| "Failed to lock tunnel handle".to_string())?;
        let is_running = handle_guard.as_ref().is_some_and(|h| h.is_running());

        let telem = self
            .telemetry
            .lock()
            .map_err(|_| "Failed to lock telemetry engine".to_string())?;

        if is_running {
            let stats = handle_guard.as_ref().map(|h| h.stats()).unwrap_or_default();
            // Only measured values: the rate since the last read (the
            // counters are totals; the first read has none), and there is
            // no RTT or FEC measurement here, so those are not reported.
            let now = ByteSample {
                at: std::time::Instant::now(),
                rx: stats.rx_bytes,
                tx: stats.tx_bytes,
            };
            let prev = self
                .last_bytes
                .lock()
                .ok()
                .and_then(|mut last| last.replace(now));
            let (down_mbps, up_mbps) = mbps_between(prev, now);
            Ok(telem.snapshot(down_mbps, up_mbps, None))
        } else {
            if let Ok(mut last) = self.last_bytes.lock() {
                *last = None;
            }
            Ok(telem.snapshot(None, None, None))
        }
    }

    /// Returns peer status list for the mobile tunnel.
    pub fn list_mobile_peers(&self) -> Vec<PeerInfo> {
        let handle_guard = match self.tunnel_handle.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };

        match *handle_guard {
            Some(ref handle) => mobile_peer_infos(&handle.stats(), handle.peers()),
            None => Vec::new(),
        }
    }

    /// Clones the active MobileTunnelHandle if running.
    #[allow(dead_code)]
    pub fn tunnel_handle(&self) -> Option<MobileTunnelHandle> {
        self.tunnel_handle.lock().ok().and_then(|g| g.clone())
    }

    /// Clones the active Profile if connected.
    #[allow(dead_code)]
    pub fn active_profile(&self) -> Option<Profile> {
        self.active_profile.lock().ok().and_then(|g| g.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relayed_mobile_peer_is_not_shown_as_direct() {
        assert!(is_direct_endpoint(&"203.0.113.9:4444".parse().unwrap()));
        assert!(!is_direct_endpoint(&"[::]:0".parse().unwrap()));
        assert!(!is_direct_endpoint(&"127.0.0.1:0".parse().unwrap()));
    }

    #[test]
    fn disconnect_forgets_the_last_throughput_reading() {
        let bridge = MobileVpnBridge::with_platform(true, PlatformMobileTarget::GenericMock);
        *bridge.last_bytes.lock().unwrap() = Some(ByteSample {
            at: std::time::Instant::now(),
            rx: 1,
            tx: 1,
        });
        bridge.disconnect_mobile().unwrap();
        assert!(bridge.last_bytes.lock().unwrap().is_none());
    }

    #[test]
    fn mobile_throughput_is_a_rate_between_readings_not_the_byte_total() {
        let t0 = std::time::Instant::now();
        let first = ByteSample {
            at: t0,
            rx: 50_000_000,
            tx: 10_000_000,
        };
        // The first reading has nothing to compare with: no rate, not 0.
        assert_eq!(mbps_between(None, first), (None, None));
        // 2 s later: 1 MB down and 0.5 MB up, so 4 and 2 Mbit/s.
        let second = ByteSample {
            at: t0 + std::time::Duration::from_secs(2),
            rx: 51_000_000,
            tx: 10_500_000,
        };
        assert_eq!(mbps_between(Some(first), second), (Some(4.0), Some(2.0)));
        // A counter reset (a new tunnel) or no time passed is no reading.
        let reset = ByteSample {
            at: second.at + std::time::Duration::from_secs(1),
            rx: 10,
            tx: 10,
        };
        assert_eq!(mbps_between(Some(second), reset), (None, None));
        assert_eq!(mbps_between(Some(second), second), (None, None));
    }

    fn mobile_peer(id: u8, endpoint: &str) -> MobilePeer {
        MobilePeer {
            peer_id: [id; 8],
            endpoint: endpoint.parse().unwrap(),
            ..Default::default()
        }
    }

    fn summary(id: u8, handshake_seen: bool) -> yip_core::mobile::engine::MobilePeerSummary {
        yip_core::mobile::engine::MobilePeerSummary {
            id: hex_encode(&[id; 8]),
            endpoint: String::new(),
            rtt_ms: None,
            handshake_secs_ago: 0,
            pq_kyber_state: "unknown".to_string(),
            alias: String::new(),
            name_unverified: false,
            handshake_seen,
        }
    }

    #[test]
    fn two_mobile_peers_have_no_byte_counts_not_zero() {
        let stats = MobileStats {
            rx_bytes: 5000,
            tx_bytes: 3000,
            peers: vec![summary(1, true), summary(2, true)],
            ..Default::default()
        };
        let peers = mobile_peer_infos(
            &stats,
            vec![
                mobile_peer(1, "203.0.113.1:4444"),
                mobile_peer(2, "203.0.113.2:4444"),
            ],
        );
        assert_eq!(peers.len(), 2);
        for p in &peers {
            // The tunnel's totals are not either peer's: NO DATA, not 0 B.
            assert_eq!(p.rx_bytes, None, "{}", p.name);
            assert_eq!(p.tx_bytes, None, "{}", p.name);
        }
        let json = serde_json::to_value(&peers[0]).unwrap();
        assert!(json["rx_bytes"].is_null());

        // The one peer of a tunnel owns its totals.
        let one = mobile_peer_infos(&stats, vec![mobile_peer(1, "203.0.113.1:4444")]);
        assert_eq!(one[0].rx_bytes, Some(5000));
        assert_eq!(one[0].tx_bytes, Some(3000));
    }

    #[test]
    fn a_mobile_peer_without_a_handshake_is_not_connected_nor_relayed() {
        let stats = MobileStats {
            peers: vec![summary(1, false), summary(2, true)],
            ..Default::default()
        };
        let peers = mobile_peer_infos(
            &stats,
            vec![mobile_peer(1, "[::]:0"), mobile_peer(2, "[::]:0")],
        );
        assert!(!peers[0].is_connected());
        assert_eq!(peers[0].state.as_deref(), Some("idle"));
        assert_eq!(peers[0].ip, "not connected");
        // Handshake done through a relay: connected and relayed.
        assert!(peers[1].is_connected());
        assert!(!peers[1].direct);
        assert_eq!(peers[1].ip, "relayed");
    }

    #[test]
    fn test_platform_mobile_target_and_app_group() {
        let bridge = MobileVpnBridge::with_platform(true, PlatformMobileTarget::Ios);
        assert_eq!(bridge.platform(), PlatformMobileTarget::Ios);
        assert_eq!(bridge.get_ios_app_group_path(), DEFAULT_IOS_APP_GROUP);

        bridge.set_platform(PlatformMobileTarget::Android);
        assert_eq!(bridge.platform(), PlatformMobileTarget::Android);

        bridge.set_platform(PlatformMobileTarget::GenericMock);
        assert_eq!(bridge.platform(), PlatformMobileTarget::GenericMock);
    }

    #[test]
    fn test_peers_never_derive_key_material_from_network_id() {
        let mut profile = Profile::new("n".into(), "net-secret".into(), RouteMode::MeshOnly);
        assert!(resolve_profile_peers(&profile).unwrap().is_empty());
        profile.endpoint = Some("203.0.113.5:443".into());
        let peers = resolve_profile_peers(&profile).unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].traffic_secret, [0u8; 32]);
        assert_ne!(
            peers[0].traffic_secret,
            *blake3::hash(b"net-secret").as_bytes()
        );
    }

    #[test]
    fn test_mock_engine_is_preview_only() {
        let bridge = MobileVpnBridge::new(true);
        assert!(bridge.is_mobile());
    }

    #[test]
    fn test_derive_overlay_ipv6_fallback() {
        let profile_no_ip = Profile::new(
            "Node-Without-IP".to_string(),
            "net-alpha-mesh".to_string(),
            RouteMode::MeshOnly,
        );
        let derived = derive_overlay_ipv6(&profile_no_ip);
        assert!(
            derived.starts_with("fd00:7969:"),
            "Derived IPv6 should start with fd00:7969:, got {derived}"
        );

        let mut profile_with_ip = Profile::new(
            "Node-With-IP".to_string(),
            "net-beta-mesh".to_string(),
            RouteMode::MeshOnly,
        );
        profile_with_ip.assigned_ip = Some("fd00:7969:70::1337".to_string());
        assert_eq!(derive_overlay_ipv6(&profile_with_ip), "fd00:7969:70::1337");
    }
}
