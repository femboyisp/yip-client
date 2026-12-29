use crate::errors::YipError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
pub enum RouteMode {
    #[default]
    MeshOnly,
    #[serde(rename = "ExitNode", alias = "FullExitNode")]
    ExitNode,
    SplitTunnel,
}

impl RouteMode {
    #[allow(non_upper_case_globals)]
    pub const FullExitNode: RouteMode = RouteMode::ExitNode;

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MeshOnly => "MeshOnly",
            Self::ExitNode => "ExitNode",
            Self::SplitTunnel => "SplitTunnel",
        }
    }
}

fn default_route_mode() -> RouteMode {
    RouteMode::MeshOnly
}

fn default_true() -> bool {
    true
}

fn default_created_at() -> String {
    "2026-10-27T20:00:00Z".to_string()
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
pub enum SplitMode {
    #[default]
    Exclude,
    Include,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
pub enum DaitaMode {
    #[default]
    #[serde(alias = "Disabled", alias = "disabled", alias = "off")]
    Off,
    #[serde(
        alias = "LowOverhead",
        alias = "low_overhead",
        alias = "conservative",
        alias = "Balanced",
        alias = "balanced"
    )]
    Conservative,
    #[serde(
        alias = "Aggressive",
        alias = "aggressive",
        alias = "MaxResilience",
        alias = "max_resilience",
        alias = "max"
    )]
    Aggressive,
}

impl DaitaMode {
    #[allow(non_upper_case_globals)]
    pub const Disabled: DaitaMode = DaitaMode::Off;
    #[allow(non_upper_case_globals)]
    pub const LowOverhead: DaitaMode = DaitaMode::Conservative;
    #[allow(non_upper_case_globals)]
    pub const Balanced: DaitaMode = DaitaMode::Conservative;
    #[allow(non_upper_case_globals)]
    pub const MaxResilience: DaitaMode = DaitaMode::Aggressive;

    pub const fn default_buckets(&self) -> &'static [usize] {
        match self {
            Self::Off => &[],
            Self::Conservative => &[256, 512, 1024, 1420],
            Self::Aggressive => &[512, 1420],
        }
    }

    pub const fn default_cover_interval_ms(&self) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::Conservative => Some(500),
            Self::Aggressive => Some(150),
        }
    }

    pub const fn default_burst_max(&self) -> u32 {
        match self {
            Self::Off => 0,
            Self::Conservative => 2,
            Self::Aggressive => 4,
        }
    }

    pub const fn default_jitter_max_ms(&self) -> u32 {
        match self {
            Self::Off => 0,
            Self::Conservative => 2,
            Self::Aggressive => 4,
        }
    }

    pub const fn expected_overhead_range(&self) -> (u32, u32) {
        match self {
            Self::Off => (0, 0),
            Self::Conservative => (15, 25),
            Self::Aggressive => (40, 80),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct DaitaConfig {
    #[serde(default)]
    pub mode: DaitaMode,
    #[serde(default = "default_true")]
    pub padding_enabled: bool,
    #[serde(default = "default_true")]
    pub cover_traffic_enabled: bool,
    #[serde(default)]
    pub custom_buckets: Vec<usize>,
    #[serde(default)]
    pub cover_interval_ms: Option<u64>,
    #[serde(default)]
    pub max_burst_packets: u32,
    #[serde(default)]
    pub max_jitter_ms: u32,
}

impl Default for DaitaConfig {
    fn default() -> Self {
        Self::for_mode(DaitaMode::Aggressive)
    }
}

impl DaitaConfig {
    pub fn for_mode(mode: DaitaMode) -> Self {
        Self {
            mode,
            padding_enabled: mode != DaitaMode::Off,
            cover_traffic_enabled: mode != DaitaMode::Off,
            custom_buckets: Vec::new(),
            cover_interval_ms: mode.default_cover_interval_ms(),
            max_burst_packets: mode.default_burst_max(),
            max_jitter_ms: mode.default_jitter_max_ms(),
        }
    }

    pub fn active_buckets(&self) -> &[usize] {
        if !self.custom_buckets.is_empty() {
            &self.custom_buckets
        } else {
            self.mode.default_buckets()
        }
    }

    pub fn active_cover_interval_ms(&self) -> Option<u64> {
        if self.cover_interval_ms.is_some() {
            self.cover_interval_ms
        } else {
            self.mode.default_cover_interval_ms()
        }
    }

    /// Round raw packet length up to discrete quantization bucket (DAITA), bounded by mtu.
    pub fn quantize_packet_len(&self, raw_len: usize, mtu: usize) -> usize {
        if !self.padding_enabled || self.mode == DaitaMode::Off {
            return raw_len;
        }
        let buckets = self.active_buckets();
        if buckets.is_empty() {
            return raw_len;
        }
        for &b in buckets {
            if b >= raw_len {
                if b <= mtu {
                    return b;
                } else {
                    return mtu.max(raw_len);
                }
            }
        }
        mtu.max(raw_len)
    }

    /// Calculate required padding bytes for an outbound packet.
    pub fn calculate_padding_bytes(&self, raw_len: usize, mtu: usize) -> usize {
        let target_len = self.quantize_packet_len(raw_len, mtu);
        target_len.saturating_sub(raw_len)
    }

    /// Validate DAITA parameters.
    pub fn validate(&self) -> Result<(), YipError> {
        for &b in &self.custom_buckets {
            if b == 0 || b > 65535 {
                return Err(YipError::Profile(format!(
                    "Invalid DAITA bucket size {b}: must be between 1 and 65535"
                )));
            }
        }
        if self.max_burst_packets > 64 {
            return Err(YipError::Profile(
                "DAITA max_burst_packets cannot exceed 64 packets".to_string(),
            ));
        }
        if self.max_jitter_ms > 1000 {
            return Err(YipError::Profile(
                "DAITA max_jitter_ms cannot exceed 1000 ms".to_string(),
            ));
        }
        Ok(())
    }
}

/// Client-side Cover Traffic & Burst Scheduler.
#[derive(Debug, Clone)]
pub struct DaitaCoverScheduler {
    config: DaitaConfig,
    last_egress_ms: u64,
    prng_state: u64,
}

impl DaitaCoverScheduler {
    pub fn new(config: DaitaConfig, initial_time_ms: u64) -> Self {
        Self {
            config,
            last_egress_ms: initial_time_ms,
            prng_state: initial_time_ms | 1,
        }
    }

    pub fn config(&self) -> &DaitaConfig {
        &self.config
    }

    pub fn update_config(&mut self, config: DaitaConfig) {
        self.config = config;
    }

    pub fn record_egress(&mut self, now_ms: u64) {
        self.last_egress_ms = now_ms;
    }

    fn next_prng(&mut self) -> u64 {
        let mut x = self.prng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.prng_state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Check if idle cover burst is due. If due, returns vector of decoy packet sizes to generate.
    pub fn poll_cover_burst(&mut self, now_ms: u64, mtu: usize) -> Option<Vec<usize>> {
        if !self.config.cover_traffic_enabled || self.config.mode == DaitaMode::Off {
            return None;
        }
        let interval = self.config.active_cover_interval_ms()?;
        if now_ms < self.last_egress_ms.saturating_add(interval) {
            return None;
        }

        self.last_egress_ms = now_ms;
        let max_burst = self.config.max_burst_packets.max(1) as usize;
        let count = 1 + (self.next_prng() as usize % max_burst);

        let buckets = self.config.active_buckets().to_vec();
        let mut sizes = Vec::with_capacity(count);
        for _ in 0..count {
            let size = if !buckets.is_empty() {
                let idx = self.next_prng() as usize % buckets.len();
                buckets[idx].min(mtu)
            } else {
                256.min(mtu)
            };
            sizes.push(size);
        }
        Some(sizes)
    }
}

/// Reed-Solomon Forward Error Correction (FEC) operational mode.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
pub enum FecMode {
    #[default]
    #[serde(alias = "adaptive")]
    Adaptive,
    #[serde(alias = "off")]
    Off,
    #[serde(alias = "low")]
    Low,
    #[serde(alias = "HostileWan", alias = "hostile_wan", alias = "hostile")]
    Hostile,
}

impl FecMode {
    #[allow(non_upper_case_globals)]
    pub const HostileWan: FecMode = FecMode::Hostile;
}

/// Reed-Solomon Forward Error Correction configuration for wire-speed loss recovery.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct FecConfig {
    pub mode: FecMode,
    pub redundancy_pct: u32,
    pub data_shards: usize,
    pub parity_shards: usize,
    pub adaptive_scaling: bool,
    pub max_burst_recovery: usize,
}

impl Default for FecConfig {
    fn default() -> Self {
        Self::for_mode(FecMode::Adaptive)
    }
}

impl FecConfig {
    pub fn for_mode(mode: FecMode) -> Self {
        match mode {
            FecMode::Off => Self {
                mode,
                redundancy_pct: 0,
                data_shards: 10,
                parity_shards: 0,
                adaptive_scaling: false,
                max_burst_recovery: 0,
            },
            FecMode::Low => Self {
                mode,
                redundancy_pct: 5,
                data_shards: 20,
                parity_shards: 1,
                adaptive_scaling: false,
                max_burst_recovery: 1,
            },
            FecMode::Adaptive => Self {
                mode,
                redundancy_pct: 12,
                data_shards: 10,
                parity_shards: 2,
                adaptive_scaling: true,
                max_burst_recovery: 2,
            },
            FecMode::Hostile => Self {
                mode,
                redundancy_pct: 30,
                data_shards: 7,
                parity_shards: 3,
                adaptive_scaling: false,
                max_burst_recovery: 3,
            },
        }
    }

    pub fn validate(&self) -> Result<(), YipError> {
        if self.data_shards == 0 {
            return Err(YipError::Profile(
                "Data shards (K) must be at least 1".to_string(),
            ));
        }
        if self
            .data_shards
            .checked_add(self.parity_shards)
            .is_none_or(|total| total > 256)
        {
            return Err(YipError::Profile(
                "Total block shards (K+M) must be <= 256 for GF(2^8) Reed-Solomon".to_string(),
            ));
        }
        Ok(())
    }

    pub fn effective_overhead_pct(&self) -> f64 {
        if self.data_shards == 0 {
            0.0
        } else {
            (self.parity_shards as f64 / self.data_shards as f64) * 100.0
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct SplitTunnelConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: SplitMode,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub apps: Vec<String>,
}

fn parse_cidr(cidr_str: &str) -> Result<(IpAddr, u8), String> {
    let parts: Vec<&str> = cidr_str.trim().split('/').collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err(format!("Invalid CIDR syntax: '{cidr_str}'"));
    }
    let ip: IpAddr = parts[0]
        .parse()
        .map_err(|e| format!("Invalid IP address '{}': {e}", parts[0]))?;
    let prefix = if parts.len() == 2 {
        let p: u8 = parts[1]
            .parse()
            .map_err(|e| format!("Invalid prefix '{}': {e}", parts[1]))?;
        match ip {
            IpAddr::V4(_) if p > 32 => {
                return Err(format!("IPv4 prefix /{p} must be <= 32"));
            }
            IpAddr::V6(_) if p > 128 => {
                return Err(format!("IPv6 prefix /{p} must be <= 128"));
            }
            _ => p,
        }
    } else {
        match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    };
    Ok((ip, prefix))
}

fn ip_in_cidr(target: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (target, net) {
        (IpAddr::V4(t), IpAddr::V4(n)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 32 {
                return false;
            }
            let mask = !0u32 << (32 - prefix);
            (u32::from(t) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(t), IpAddr::V6(n)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 128 {
                return false;
            }
            let mask = !0u128 << (128 - prefix);
            (u128::from(t) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

fn domain_matches(target: &str, pattern: &str) -> bool {
    let target = target.trim().to_lowercase();
    let mut pattern = pattern.trim().to_lowercase();
    if pattern.starts_with("*.") {
        pattern = pattern[2..].to_string();
    } else if pattern.starts_with('.') {
        pattern = pattern[1..].to_string();
    }
    if target == pattern {
        return true;
    }
    target.ends_with(&format!(".{pattern}"))
}

fn app_matches(target: &str, pattern: &str) -> bool {
    let target = target.trim().to_lowercase();
    let pattern = pattern.trim().to_lowercase();
    if target == pattern {
        return true;
    }
    if target.ends_with(&format!("/{pattern}")) || target.ends_with(&format!("\\{pattern}")) {
        return true;
    }
    if pattern.ends_with(&format!("/{target}")) || pattern.ends_with(&format!("\\{target}")) {
        return true;
    }
    false
}

impl SplitTunnelConfig {
    pub fn validate(&self) -> Result<(), YipError> {
        for cidr in &self.cidrs {
            parse_cidr(cidr)
                .map_err(|e| YipError::Profile(format!("Invalid CIDR '{cidr}': {e}")))?;
        }
        for domain in &self.domains {
            let trimmed = domain.trim();
            if trimmed.is_empty() || trimmed.contains(' ') {
                return Err(YipError::Profile(format!(
                    "Invalid domain pattern '{domain}': cannot be empty or contain whitespace"
                )));
            }
        }
        for app in &self.apps {
            let trimmed = app.trim();
            if trimmed.is_empty() {
                return Err(YipError::Profile(
                    "Application rule cannot be empty or whitespace".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Evaluates routing policy for a flow.
    /// Returns `true` if traffic should route over the overlay mesh, or `false` to bypass.
    pub fn should_route_overlay(
        &self,
        ip: Option<&str>,
        domain: Option<&str>,
        app: Option<&str>,
    ) -> bool {
        if !self.enabled {
            return true;
        }

        let mut matched = false;

        if let Some(ip_str) = ip {
            if let Ok(parsed_ip) = ip_str.trim().parse::<IpAddr>() {
                for cidr in &self.cidrs {
                    if let Ok((net, prefix)) = parse_cidr(cidr) {
                        if ip_in_cidr(parsed_ip, net, prefix) {
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }

        if !matched {
            if let Some(dom) = domain {
                for pattern in &self.domains {
                    if domain_matches(dom, pattern) {
                        matched = true;
                        break;
                    }
                }
            }
        }

        if !matched {
            if let Some(target_app) = app {
                for pattern in &self.apps {
                    if app_matches(target_app, pattern) {
                        matched = true;
                        break;
                    }
                }
            }
        }

        match self.mode {
            SplitMode::Exclude => !matched,
            SplitMode::Include => matched,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub network_id: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub assigned_ip: Option<String>,
    #[serde(default = "default_route_mode")]
    pub route_mode: RouteMode,
    #[serde(default)]
    pub split_tunnel: Option<SplitTunnelConfig>,
    #[serde(default = "default_true")]
    pub daita_enabled: bool,
    #[serde(default)]
    pub daita_config: Option<DaitaConfig>,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub certificate: Option<crate::certificate::MeshCertificate>,
    #[serde(default)]
    pub ca_server: Option<String>,
    #[serde(default)]
    pub ca_root_pubkey: Option<String>,
    #[serde(default)]
    pub member_cert_hex: Option<String>,
    #[serde(default)]
    pub roots_hex: Option<String>,
    #[serde(default)]
    pub local_private_hex: Option<String>,
    /// The device's ML-KEM seed (64 bytes), as yipd's `local_pq_seed`.
    /// Never made up for a profile that lacks one: its peers know the key
    /// derived from `local_private_hex`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_pq_seed_hex: Option<String>,
    #[serde(default)]
    pub member_sign_private_hex: Option<String>,
    #[serde(default)]
    pub obf_psk_hex: Option<String>,
    /// `yip-ctrl` coordination server URL for key-free enrollment & sync (#75).
    #[serde(default)]
    pub control_url: Option<String>,
    /// One-time/multi-use enrollment ticket for `POST /v1/enroll` (#75).
    #[serde(default)]
    pub control_ticket: Option<String>,
    /// Mesh ID returned by `yip-ctrl` enrollment.
    #[serde(default)]
    pub control_mesh_id: Option<String>,
    /// Node ID returned by `yip-ctrl` enrollment.
    #[serde(default)]
    pub control_node_id: Option<String>,
    /// Hex-encoded Ed25519 signing seed generated on-device for `YipSig` auth.
    #[serde(default)]
    pub control_sign_private_hex: Option<String>,
    /// Ordered relay URIs (`[primary, secondary]`) assigned by `yip-ctrl` (#89).
    #[serde(default)]
    pub relays: Vec<String>,
    /// Explicit exit-gateway UDP endpoint (`host:port` or `[ipv6]:port`) for `ExitNode` mode (#63).
    #[serde(default)]
    pub exit_gateway_endpoint: Option<String>,
    /// Hex-encoded 32-byte X25519 static public key of the exit gateway (#63).
    #[serde(default)]
    pub exit_gateway_public_key: Option<String>,
    /// Hex-encoded ML-KEM-768 encapsulation key of the exit gateway (#63).
    #[serde(default)]
    pub exit_gateway_pq_public_key: Option<String>,
    /// Sanitized DNS-label device name advertised at enrolment and in peer lists (#64).
    #[serde(default)]
    pub device_name: Option<String>,
    /// Per-network opt-in mesh mDNS discovery toggle (off by default, #64).
    #[serde(default)]
    pub mdns_enabled: bool,
    #[serde(default)]
    pub fec_config: Option<FecConfig>,
    #[serde(default)]
    pub magic_dns: Option<crate::dns::MagicDnsConfig>,
    #[serde(default)]
    pub mnemonic_backup: Option<crate::mnemonic::MnemonicBackupStatus>,
    #[serde(default)]
    pub crypto_workers: usize,
    /// yipmesh.tech peer-directory node ID (#111), set by the mobile apps.
    /// Not secret, but sealed in key backups with the rest of the profile
    /// (#114); the desktop app keeps it unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_node_id: Option<String>,
    #[serde(default = "default_created_at")]
    pub created_at: String,
}

/// A fresh profile id: 16 random bytes from the OS, hex. For profiles that
/// must not collide with an existing one, such as an imported ticket
/// (`Profile::new` derives the id from the name and network ID).
pub fn random_profile_id() -> Result<String, YipError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| YipError::Profile(format!("No randomness for a profile id: {e}")))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

impl Profile {
    /// Check the settings the app later applies or pushes to yipd (split
    /// rules, DAITA, FEC, DNS). Used on profiles that did not come through
    /// the editors, such as one restored from a backup.
    pub fn validate_settings(&self) -> Result<(), YipError> {
        if let Some(split) = &self.split_tunnel {
            split.validate()?;
        }
        if let Some(daita) = &self.daita_config {
            daita.validate()?;
        }
        if let Some(fec) = &self.fec_config {
            fec.validate()?;
        }
        if let Some(dns) = &self.magic_dns {
            dns.validate()?;
        }
        Ok(())
    }

    /// Resets every settings section that fails [`Self::validate_settings`]
    /// to its default, so a backup's keys can always be restored (#113).
    /// Returns one display-safe message per reset section: the error is
    /// escaped (and cut) before the reset note is added, so the note is
    /// always shown.
    pub fn reset_invalid_settings(&mut self) -> Vec<String> {
        let mut reset = Vec::new();
        if let Some(Err(e)) = self.split_tunnel.as_ref().map(SplitTunnelConfig::validate) {
            reset.push(format!(
                "split tunnel: {} (reset: split tunnel off)",
                crate::key_backup::display_safe(&e.to_string())
            ));
            self.split_tunnel = None;
        }
        if let Some(Err(e)) = self.daita_config.as_ref().map(DaitaConfig::validate) {
            reset.push(format!(
                "DAITA: {} (reset: balanced)",
                crate::key_backup::display_safe(&e.to_string())
            ));
            self.daita_config = Some(DaitaConfig::for_mode(DaitaMode::Balanced));
        }
        if let Some(Err(e)) = self.fec_config.as_ref().map(FecConfig::validate) {
            reset.push(format!(
                "FEC: {} (reset: adaptive)",
                crate::key_backup::display_safe(&e.to_string())
            ));
            self.fec_config = Some(FecConfig::for_mode(FecMode::Adaptive));
        }
        if let Some(Err(e)) = self
            .magic_dns
            .as_ref()
            .map(crate::dns::MagicDnsConfig::validate)
        {
            reset.push(format!(
                "DNS: {} (reset: defaults)",
                crate::key_backup::display_safe(&e.to_string())
            ));
            self.magic_dns = Some(crate::dns::MagicDnsConfig::default());
        }
        reset
    }

    pub fn new(name: String, network_id: String, route_mode: RouteMode) -> Self {
        Self {
            id: blake3::hash(format!("{}:{}", name, network_id).as_bytes())
                .to_hex()
                .to_string(),
            name,
            network_id,
            endpoint: None,
            assigned_ip: None,
            route_mode,
            split_tunnel: None,
            daita_enabled: true,
            daita_config: Some(DaitaConfig::for_mode(DaitaMode::Balanced)),
            fec_config: Some(FecConfig::for_mode(FecMode::Adaptive)),
            magic_dns: Some(crate::dns::MagicDnsConfig::default()),
            auto_connect: false,
            certificate: None,
            ca_server: None,
            ca_root_pubkey: None,
            member_cert_hex: None,
            roots_hex: None,
            local_private_hex: None,
            local_pq_seed_hex: None,
            member_sign_private_hex: None,
            obf_psk_hex: None,
            control_url: None,
            control_ticket: None,
            control_mesh_id: None,
            control_node_id: None,
            control_sign_private_hex: None,
            relays: Vec::new(),
            exit_gateway_endpoint: None,
            exit_gateway_public_key: None,
            exit_gateway_pq_public_key: None,
            device_name: Some(crate::dns::default_device_name()),
            mdns_enabled: false,
            mnemonic_backup: None,
            crypto_workers: 0,
            directory_node_id: None,
            created_at: crate::clock::now_rfc3339(),
        }
    }

    pub fn with_crypto_workers(mut self, workers: usize) -> Self {
        self.crypto_workers = workers;
        self
    }
}

#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq)]
struct ProfileData {
    active_profile_id: Option<String>,
    profiles: Vec<Profile>,
}

#[derive(Debug, Clone)]
pub struct ProfileStore {
    path: PathBuf,
    data: ProfileData,
    /// Why the file at `path` couldn't be read. It is never overwritten then.
    unreadable: Option<String>,
}

/// Create `path`, which must not exist yet, owner-only (0600 on Unix).
/// `create_new` refuses an existing file or a planted symlink.
fn owner_only_file(path: &Path) -> Result<fs::File, YipError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    // The umask can only remove bits, but be explicit.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Prefix and suffix of the temporary files `save` writes next to `path`.
fn temp_affixes(path: &Path) -> (String, &'static str) {
    let stem = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("profile");
    (format!(".{stem}."), ".tmp")
}

/// Remove temporary files an interrupted `save` left next to `path`.
/// Best effort; symlinks and directories are left alone.
fn remove_stale_temp_files(path: &Path) {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let (prefix, suffix) = temp_affixes(path);
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with(&prefix)
            && name.ends_with(suffix)
            && entry.file_type().is_ok_and(|t| t.is_file())
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Remove group and other access from an existing file (Unix only).
fn restrict_to_owner(path: &Path) -> Result<(), YipError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o700))?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

impl ProfileStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            data: ProfileData::default(),
            unreadable: None,
        }
    }

    /// [`Self::load`] for the app's start: if the file is there but can't be
    /// read, the store is empty, [`Self::unreadable`] says why, and
    /// [`Self::save`] refuses, so the file and its keys stay as they are.
    pub fn open(path: PathBuf) -> Self {
        Self::load(path.clone()).unwrap_or_else(|e| Self {
            unreadable: Some(format!(
                "The saved networks in {} can't be read ({e}). The file is left as it is, \
                 and nothing can be saved. Repair or move the file, then restart the app.",
                path.display()
            )),
            ..Self::new(path)
        })
    }

    pub fn unreadable(&self) -> Option<&str> {
        self.unreadable.as_deref()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(path: PathBuf) -> Result<Self, YipError> {
        // Only a file that is certainly missing means "no networks yet".
        if !path.try_exists()? {
            return Ok(Self::new(path));
        }
        // profiles.json holds private keys: tighten a file an older build
        // left group- or world-readable.
        // Best effort: a file we cannot chmod (another owner) still loads.
        let _ = restrict_to_owner(&path);
        remove_stale_temp_files(&path);
        let content = fs::read_to_string(&path)?;
        let data: ProfileData = serde_json::from_str(&content)
            .map_err(|e| YipError::Profile(format!("JSON parse error: {e}")))?;
        Ok(Self {
            path,
            data,
            unreadable: None,
        })
    }

    pub fn save(&self) -> Result<(), YipError> {
        if let Some(why) = &self.unreadable {
            return Err(YipError::Profile(why.clone()));
        }
        let parent = self.path.parent().unwrap_or_else(|| Path::new(""));
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
        // The text holds private keys: wiped when this returns.
        let json = zeroize::Zeroizing::new(
            serde_json::to_string_pretty(&self.data)
                .map_err(|e| YipError::Profile(format!("Serialization error: {e}")))?,
        );

        // An unpredictable name, created with create_new: nobody can plant
        // a file or symlink there in advance.
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|e| YipError::Profile(format!("No randomness for a temp file: {e}")))?;
        let (prefix, suffix) = temp_affixes(&self.path);
        let name = format!(
            "{prefix}{}{suffix}",
            nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let tmp_path = if parent.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            parent.join(name)
        };

        // Created owner-only (0600 on Unix) from the first byte, written in
        // full, then renamed over the old file, so readers never see a
        // partial or world-readable profiles.json.
        let write = || -> Result<(), YipError> {
            let mut file = owner_only_file(&tmp_path)?;
            std::io::Write::write_all(&mut file, json.as_bytes())?;
            file.sync_all()?;
            Ok(())
        };
        if let Err(e) = write() {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(())
    }

    /// Add a new profile. An id that already exists is refused: adding
    /// never replaces a profile (and its keys). Use [`Self::replace`] for an
    /// edit or a confirmed restore.
    pub fn add(&mut self, profile: Profile) -> Result<(), YipError> {
        if self.get(&profile.id).is_some() {
            return Err(YipError::Profile(format!(
                "A profile with id {} already exists",
                profile.id
            )));
        }
        self.data.profiles.push(profile);
        Ok(())
    }

    /// Store `profile`, replacing the one with the same id if there is one
    /// (in place), or adding it. Only for explicit edits and confirmed
    /// restores.
    pub fn replace(&mut self, profile: Profile) -> Result<(), YipError> {
        match self.data.profiles.iter_mut().find(|p| p.id == profile.id) {
            Some(slot) => *slot = profile,
            None => self.data.profiles.push(profile),
        }
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Result<bool, YipError> {
        let prev_len = self.data.profiles.len();
        self.data.profiles.retain(|p| p.id != id);
        if self.data.active_profile_id.as_deref() == Some(id) {
            self.data.active_profile_id = None;
        }
        Ok(self.data.profiles.len() < prev_len)
    }

    pub fn list(&self) -> Vec<Profile> {
        self.data.profiles.clone()
    }

    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.data.profiles.iter().find(|p| p.id == id)
    }

    pub fn set_active(&mut self, id: Option<String>) -> Result<(), YipError> {
        if let Some(ref target_id) = id {
            if !self.data.profiles.iter().any(|p| &p.id == target_id) {
                return Err(YipError::Profile(format!(
                    "Profile {target_id} does not exist"
                )));
            }
        }
        self.data.active_profile_id = id;
        Ok(())
    }

    pub fn get_active(&self) -> Option<&Profile> {
        let active_id = self.data.active_profile_id.as_ref()?;
        self.get(active_id)
    }

    /// Evaluates all profiles' certificates and performs background renewal on any
    /// certificate meeting or exceeding the 70% elapsed TTL threshold.
    pub fn check_and_renew_certificates(
        &mut self,
        now_secs: u64,
        coordinator: &crate::certificate::ThresholdCaCoordinator,
        ttl_secs: u64,
    ) -> Vec<String> {
        let mut renewed_ids = Vec::new();
        for profile in &mut self.data.profiles {
            if let Some(ref cert) = profile.certificate {
                if !cert.is_revoked && cert.is_due_for_renewal(now_secs) {
                    if let Ok(new_cert) = coordinator.renew(cert, now_secs, ttl_secs) {
                        profile.certificate = Some(new_cert);
                        renewed_ids.push(profile.id.clone());
                    }
                }
            }
        }
        renewed_ids
    }

    /// Mark a profile's certificate as revoked with a descriptive reason.
    pub fn revoke_profile_certificate(
        &mut self,
        profile_id: &str,
        reason: String,
    ) -> Result<bool, YipError> {
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            if let Some(ref mut cert) = profile.certificate {
                cert.revoke(reason);
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Attach a newly enrolled certificate to a specific profile.
    pub fn attach_certificate(
        &mut self,
        profile_id: &str,
        cert: crate::certificate::MeshCertificate,
    ) -> Result<bool, YipError> {
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            profile.certificate = Some(cert);
            return Ok(true);
        }
        Ok(false)
    }

    /// Update or configure split-tunneling settings for a specific profile.
    pub fn update_split_tunnel(
        &mut self,
        profile_id: &str,
        config: SplitTunnelConfig,
    ) -> Result<Profile, YipError> {
        config.validate()?;
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            profile.split_tunnel = Some(config);
            Ok(profile.clone())
        } else {
            Err(YipError::Profile(format!("Profile {profile_id} not found")))
        }
    }

    /// Update or configure DAITA traffic analysis defense settings for a specific profile.
    pub fn update_daita_config(
        &mut self,
        profile_id: &str,
        config: DaitaConfig,
    ) -> Result<Profile, YipError> {
        config.validate()?;
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            profile.daita_enabled = config.mode != DaitaMode::Off;
            profile.daita_config = Some(config);
            Ok(profile.clone())
        } else {
            Err(YipError::Profile(format!("Profile {profile_id} not found")))
        }
    }

    /// Update or configure Reed-Solomon FEC redundancy settings for a specific profile.
    pub fn update_fec_config(
        &mut self,
        profile_id: &str,
        config: FecConfig,
    ) -> Result<Profile, YipError> {
        config.validate()?;
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            profile.fec_config = Some(config);
            Ok(profile.clone())
        } else {
            Err(YipError::Profile(format!("Profile {profile_id} not found")))
        }
    }

    /// Update or configure MagicDNS overlay splitting & DoH/DoT upstream settings for a specific profile.
    pub fn update_magic_dns_config(
        &mut self,
        profile_id: &str,
        config: crate::dns::MagicDnsConfig,
    ) -> Result<Profile, YipError> {
        config.validate()?;
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            profile.mdns_enabled = config.mdns_enabled;
            profile.magic_dns = Some(config);
            Ok(profile.clone())
        } else {
            Err(YipError::Profile(format!("Profile {profile_id} not found")))
        }
    }

    /// Update the sanitized DNS-label device name for a specific profile in-place (#64).
    pub fn update_device_name(
        &mut self,
        profile_id: &str,
        device_name: &str,
    ) -> Result<Profile, YipError> {
        let sanitized = crate::dns::sanitize_dns_label(device_name);
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            profile.device_name = Some(sanitized);
            Ok(profile.clone())
        } else {
            Err(YipError::Profile(format!("Profile {profile_id} not found")))
        }
    }

    /// Toggle per-network opt-in mesh mDNS discovery for a specific profile in-place (#64).
    pub fn set_mdns_enabled(
        &mut self,
        profile_id: &str,
        enabled: bool,
    ) -> Result<Profile, YipError> {
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            profile.mdns_enabled = enabled;
            if let Some(ref mut dns) = profile.magic_dns {
                dns.mdns_enabled = enabled;
            }
            Ok(profile.clone())
        } else {
            Err(YipError::Profile(format!("Profile {profile_id} not found")))
        }
    }

    /// Update or record BIP-39 mnemonic backup verification status for a specific profile.
    pub fn update_mnemonic_backup_status(
        &mut self,
        profile_id: &str,
        status: crate::mnemonic::MnemonicBackupStatus,
    ) -> Result<Profile, YipError> {
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            profile.mnemonic_backup = Some(status);
            Ok(profile.clone())
        } else {
            Err(YipError::Profile(format!("Profile {profile_id} not found")))
        }
    }

    /// Update or configure dedicated parallel crypto worker count for a specific profile.
    pub fn update_crypto_workers(
        &mut self,
        profile_id: &str,
        workers: usize,
    ) -> Result<Profile, YipError> {
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            profile.crypto_workers = workers;
            Ok(profile.clone())
        } else {
            Err(YipError::Profile(format!("Profile {profile_id} not found")))
        }
    }
}
