use crate::errors::YipError;
use crate::ipc::PeerInfo;
use serde::{Deserialize, Serialize};

/// Maximum length of a single RFC 1035 / RFC 1123 DNS label.
pub const MAX_DNS_LABEL_LEN: usize = 63;

/// Sanitizes an arbitrary user or OS hostname into a valid RFC 1123 lowercase DNS label
/// (`[a-z0-9-]`, max 63 chars, no leading/trailing hyphens, consecutive separators collapsed).
/// Falls back to `"device"` when the input contains no ASCII alphanumeric characters (#64).
pub fn sanitize_dns_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_DNS_LABEL_LEN));
    let mut prev_hyphen = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            if out.len() >= MAX_DNS_LABEL_LEN {
                break;
            }
            out.push(lower);
            prev_hyphen = false;
        } else if !out.is_empty() && !prev_hyphen && out.len() < MAX_DNS_LABEL_LEN {
            out.push('-');
            prev_hyphen = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "device".to_string()
    } else {
        out
    }
}

#[cfg(unix)]
fn read_etc_hostname() -> Option<String> {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

#[cfg(not(unix))]
fn read_etc_hostname() -> Option<String> {
    None
}

/// Returns a sanitized default device name derived from the host environment
/// (`HOSTNAME` / `COMPUTERNAME` or `/etc/hostname` on Unix), falling back to `"device"` (#64).
pub fn default_device_name() -> String {
    let raw = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(read_etc_hostname)
        .unwrap_or_default();
    sanitize_dns_label(&raw)
}

/// Builds the per-network mesh DNS suffix `<network>.yip` (#64, femboyisp/yip#383).
pub fn mesh_dns_suffix(network: &str) -> String {
    format!("{}.yip", sanitize_dns_label(network))
}

/// Builds the mesh FQDN `<device>.<network>.yip` (#64, femboyisp/yip#383).
pub fn peer_fqdn(device_name: &str, network: &str) -> String {
    format!(
        "{}.{}",
        sanitize_dns_label(device_name),
        mesh_dns_suffix(network)
    )
}

/// Android `VpnService.Builder` split-DNS configuration for `<network>.yip` (#64).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct AndroidVpnDnsConfig {
    pub dns_servers: Vec<String>,
    pub search_domains: Vec<String>,
    pub match_suffix: String,
}

/// Apple `NEDNSSettings` split-DNS configuration (`matchDomains = ["<network>.yip"]`) (#64).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct AppleNeDnsConfig {
    pub servers: Vec<String>,
    pub match_domains: Vec<String>,
    pub search_domains: Vec<String>,
}

/// Linux `systemd-resolved` per-link split-DNS configuration (`~<network>.yip`) (#64, #54).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct LinuxResolvedDnsConfig {
    pub link: String,
    pub dns_servers: Vec<String>,
    pub routing_domains: Vec<String>,
    pub mdns: bool,
}

/// Windows NRPT rule configuration for `.<network>.yip` (#64).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct WindowsNrptDnsConfig {
    pub namespace: String,
    pub name_servers: Vec<String>,
}

fn clean_dns_servers(resolver_ips: &[String]) -> Vec<String> {
    resolver_ips
        .iter()
        .map(|s| s.trim())
        .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
        .map(ToString::to_string)
        .collect()
}

/// Builds Android `VpnService.Builder` DNS settings routing `<network>.yip` to the mesh resolver.
pub fn build_android_dns_config(network: &str, resolver_ips: &[String]) -> AndroidVpnDnsConfig {
    let suffix = mesh_dns_suffix(network);
    AndroidVpnDnsConfig {
        dns_servers: clean_dns_servers(resolver_ips),
        search_domains: vec![suffix.clone()],
        match_suffix: suffix,
    }
}

/// Builds Apple `NEDNSSettings` with `matchDomains = ["<network>.yip"]`.
pub fn build_apple_dns_config(network: &str, resolver_ips: &[String]) -> AppleNeDnsConfig {
    let suffix = mesh_dns_suffix(network);
    AppleNeDnsConfig {
        servers: clean_dns_servers(resolver_ips),
        match_domains: vec![suffix.clone()],
        search_domains: vec![suffix],
    }
}

/// Builds Linux `systemd-resolved` per-link split-DNS settings (`~<network>.yip`) and mDNS flag.
pub fn build_linux_resolved_dns_config(
    link: &str,
    network: &str,
    resolver_ips: &[String],
    mdns: bool,
) -> LinuxResolvedDnsConfig {
    let suffix = mesh_dns_suffix(network);
    LinuxResolvedDnsConfig {
        link: link.trim().to_string(),
        dns_servers: clean_dns_servers(resolver_ips),
        routing_domains: vec![format!("~{suffix}")],
        mdns,
    }
}

/// Builds a Windows NRPT rule scoping `.<network>.yip` to the mesh resolver.
pub fn build_windows_nrpt_dns_config(
    network: &str,
    resolver_ips: &[String],
) -> WindowsNrptDnsConfig {
    let suffix = mesh_dns_suffix(network);
    WindowsNrptDnsConfig {
        namespace: format!(".{suffix}"),
        name_servers: clean_dns_servers(resolver_ips),
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsProtocol {
    #[default]
    DoH,
    DoT,
    PlainUdp,
}

impl DnsProtocol {
    pub const fn default_port(&self) -> u16 {
        match self {
            Self::DoH => 443,
            Self::DoT => 853,
            Self::PlainUdp => 53,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::DoH => "DNS-over-HTTPS (DoH)",
            Self::DoT => "DNS-over-TLS (DoT)",
            Self::PlainUdp => "Plain UDP (Legacy)",
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub enum DohProvider {
    #[default]
    Cloudflare,
    Quad9,
    Mullvad,
    Custom(String),
}

impl DohProvider {
    pub fn endpoint_url(&self) -> String {
        match self {
            Self::Cloudflare => "https://cloudflare-dns.com/dns-query".to_string(),
            Self::Quad9 => "https://dns.quad9.net/dns-query".to_string(),
            Self::Mullvad => "https://dns.mullvad.net/dns-query".to_string(),
            Self::Custom(url) => url.clone(),
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Cloudflare => "Cloudflare DoH",
            Self::Quad9 => "Quad9 DoH (Malware Blocking)",
            Self::Mullvad => "Mullvad DoH (Ad/Tracker Blocker)",
            Self::Custom(_) => "Custom DoH Endpoint",
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct UpstreamDns {
    pub server: String,
    pub protocol: DnsProtocol,
    pub port: u16,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub record_type: String, // "AAAA", "A", "CNAME"
    pub value: String,
    pub ttl_secs: u32,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct MagicDnsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_magic_domain")]
    pub magic_domain: String,
    #[serde(default = "default_search_domains")]
    pub search_domains: Vec<String>,
    #[serde(default = "default_upstreams")]
    pub upstreams: Vec<UpstreamDns>,
    #[serde(default)]
    pub doh_provider: DohProvider,
    #[serde(default = "default_true")]
    pub route_all_dns: bool,
    /// Opt-in per-network mesh mDNS discovery (off by default, mirroring yipd #383 / #64).
    #[serde(default)]
    pub mdns_enabled: bool,
    #[serde(
        default = "default_records",
        deserialize_with = "records_without_old_samples"
    )]
    pub records: Vec<DnsRecord>,
}

fn default_true() -> bool {
    true
}

fn default_magic_domain() -> String {
    "yip".to_string()
}

fn default_search_domains() -> Vec<String> {
    vec!["yip".to_string(), "femboy.mesh".to_string()]
}

fn default_upstreams() -> Vec<UpstreamDns> {
    vec![
        UpstreamDns {
            server: "1.1.1.1".to_string(),
            protocol: DnsProtocol::DoH,
            port: 443,
        },
        UpstreamDns {
            server: "9.9.9.9".to_string(),
            protocol: DnsProtocol::DoH,
            port: 443,
        },
    ]
}

/// No static records until the user adds some (the old sample records
/// named hosts that do not exist, with addresses that do not parse).
fn default_records() -> Vec<DnsRecord> {
    Vec::new()
}

/// The sample records older versions saved into every profile: dropped
/// when a profile is read, so they stop resolving. A record of the user's
/// with the same name and another address is kept.
const OLD_SAMPLE_RECORDS: [(&str, &str); 2] = [
    ("gateway.yip", "fd00:yip:4f9a::1"),
    ("derp.yip", "fd00:yip:4f9a::ff"),
];

fn records_without_old_samples<'de, D>(deserializer: D) -> Result<Vec<DnsRecord>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let records = Vec::<DnsRecord>::deserialize(deserializer)?;
    Ok(records
        .into_iter()
        .filter(|r| {
            !OLD_SAMPLE_RECORDS
                .iter()
                .any(|(name, value)| r.name == *name && r.value == *value)
        })
        .collect())
}

impl Default for MagicDnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            magic_domain: default_magic_domain(),
            search_domains: default_search_domains(),
            upstreams: default_upstreams(),
            doh_provider: DohProvider::default(),
            route_all_dns: true,
            mdns_enabled: false,
            records: default_records(),
        }
    }
}

/// `resolver_type` for a name outside the mesh, which the system's DNS
/// answers.
pub const NOT_IN_MESH: &str = "Not in the mesh: answered by the system's DNS";

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct DnsResolutionResult {
    pub query: String,
    pub resolved_ips: Vec<String>,
    pub resolver_type: String,
    /// The peer's measured tunnel RTT for a mesh peer answer; `None`
    /// otherwise. No DNS query is sent or timed here.
    pub latency_ms: Option<f64>,
    /// Whether the answer was DNSSEC-validated. Nothing here validates
    /// DNSSEC, so it is always false.
    pub dnssec_authenticated: bool,
    pub authority: String,
    /// For a mesh peer answer: where yipd's name for the peer comes from
    /// (`name_source`), whether the name shown for it is unverified (one
    /// the peer chose itself or the controller only suggested), and
    /// whether other peers also answer to the queried name.
    #[serde(default)]
    pub name_source: Option<String>,
    #[serde(default)]
    pub name_unverified: bool,
    #[serde(default)]
    pub name_conflict: bool,
}

/// Whether `raw` names `label`: equal ignoring case, or equal in DNS-label
/// form.
fn label_matches(label: &str, raw: &str) -> bool {
    let raw = raw.trim();
    !raw.is_empty() && (label == raw.to_lowercase() || label == sanitize_dns_label(raw))
}

/// The one peer `label` names, or `None` when none or several do.
fn only_match<'a>(
    label: &str,
    peers: &'a [PeerInfo],
    name: impl Fn(&PeerInfo) -> Option<&str>,
) -> Option<&'a PeerInfo> {
    let mut found = peers
        .iter()
        .filter(|p| name(p).is_some_and(|n| label_matches(label, n)));
    match (found.next(), found.next()) {
        (Some(peer), None) => Some(peer),
        _ => None,
    }
}

/// Which of a peer's names a MagicDNS label matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchedName {
    /// yipd's resolved name.
    Resolved,
    /// The operator's alias.
    Alias,
    /// The controller's suggested name.
    Controller,
    /// The name made from the public key (no name reported).
    KeyBased,
}

/// The peer a MagicDNS label names, which of its names matched, and
/// whether other peers answer to the same label too.
struct PeerMatch<'a> {
    peer: &'a PeerInfo,
    matched: MatchedName,
    conflict: bool,
}

impl PeerMatch<'_> {
    /// The name that matched, as the peer reports it.
    fn name(&self) -> &str {
        let p = self.peer;
        match self.matched {
            MatchedName::Resolved => p.resolved_name.as_deref().unwrap_or(&p.name),
            MatchedName::Alias => p.alias.as_deref().unwrap_or(&p.name),
            MatchedName::Controller => p.controller_name.as_deref().unwrap_or(&p.name),
            MatchedName::KeyBased => &p.name,
        }
    }

    /// Where the matched name comes from, and whether it is unverified, as
    /// the peer list judges it: yipd's resolved name by its source, the
    /// alias as the operator's own (verified), the controller's suggestion
    /// as unverified, a key-based name as verified.
    fn source_and_unverified(&self) -> (Option<String>, bool) {
        match self.matched {
            MatchedName::Resolved => (
                self.peer.name_source.clone(),
                !self.peer.resolved_name_vouched(),
            ),
            MatchedName::Alias => (Some("local_alias".to_string()), false),
            MatchedName::Controller => (Some("controller_name".to_string()), true),
            MatchedName::KeyBased => (None, false),
        }
    }
}

/// The peer a MagicDNS label names: the one yipd uses.
///
/// yipd's resolved name is unique on the node and already follows yipd's
/// ranking (alias, CA-pinned name, controller certificate, the peer's own
/// claim, the controller's suggestion), so it is tried first across all
/// peers. Without one (an older yipd): the operator's alias, the
/// controller's name and, for a peer with no reported name, its key-based
/// name, each only when exactly one peer has it. The order of the peer
/// list never decides. When other peers also answer to the label (say a
/// name a peer chose for itself that is another peer's alias), the match
/// says so, so the tester can show the conflict.
fn find_peer_by_label<'a>(label: &str, peers: &'a [PeerInfo]) -> Option<PeerMatch<'a>> {
    let resolved_is = |p: &PeerInfo| {
        p.resolved_name
            .as_deref()
            .is_some_and(|n| n.trim().eq_ignore_ascii_case(label))
    };
    let key_name = |p: &PeerInfo| (!p.has_reported_name()).then(|| p.name.clone());
    let names_it = |p: &PeerInfo| {
        resolved_is(p)
            || p.alias.as_deref().is_some_and(|n| label_matches(label, n))
            || p.controller_name
                .as_deref()
                .is_some_and(|n| label_matches(label, n))
            || key_name(p).is_some_and(|n| label_matches(label, &n))
    };
    let conflict = peers.iter().filter(|p| names_it(p)).count() > 1;

    let (peer, matched) = peers
        .iter()
        .find(|p| resolved_is(p))
        .map(|p| (p, MatchedName::Resolved))
        .or_else(|| {
            only_match(label, peers, |p| p.alias.as_deref()).map(|p| (p, MatchedName::Alias))
        })
        .or_else(|| {
            only_match(label, peers, |p| p.controller_name.as_deref())
                .map(|p| (p, MatchedName::Controller))
        })
        .or_else(|| {
            only_match(label, peers, |p| {
                (!p.has_reported_name()).then_some(p.name.as_str())
            })
            .map(|p| (p, MatchedName::KeyBased))
        })?;
    Some(PeerMatch {
        peer,
        matched,
        conflict,
    })
}

impl MagicDnsConfig {
    pub fn validate(&self) -> Result<(), YipError> {
        let domain = self.magic_domain.trim();
        if domain.is_empty() {
            return Err(YipError::Profile(
                "MagicDNS root domain cannot be empty".to_string(),
            ));
        }
        for u in &self.upstreams {
            if u.server.trim().is_empty() {
                return Err(YipError::Profile(
                    "Upstream DNS server cannot be empty".to_string(),
                ));
            }
            if u.port == 0 {
                return Err(YipError::Profile(
                    "Upstream DNS port must be greater than 0".to_string(),
                ));
            }
        }
        for r in &self.records {
            if r.name.trim().is_empty() {
                return Err(YipError::Profile(
                    "DNS record name cannot be empty".to_string(),
                ));
            }
            if r.value.trim().is_empty() {
                return Err(YipError::Profile(
                    "DNS record target value cannot be empty".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Resolves a name from the saved static records and the mesh peers. A
    /// name outside the mesh is left to the system's DNS: nothing is looked
    /// up, so the answer has no address.
    pub fn resolve_query(&self, query: &str, peers: &[PeerInfo]) -> DnsResolutionResult {
        let clean = query.trim().trim_end_matches('.').to_lowercase();

        if self.enabled {
            // 1. Direct match on local static records
            for rec in &self.records {
                let rec_name = rec.name.trim().trim_end_matches('.').to_lowercase();
                if clean == rec_name {
                    return DnsResolutionResult {
                        query: query.to_string(),
                        resolved_ips: vec![rec.value.clone()],
                        resolver_type: "MagicDNS Static Record".to_string(),
                        latency_ms: None,
                        dnssec_authenticated: false,
                        authority: format!("local-authority:{}", self.magic_domain),
                        name_source: None,
                        name_unverified: false,
                        name_conflict: false,
                    };
                }
            }

            // 2. Peer name resolution in overlay mesh:
            //    - Bare single-label query (`<peer>`), OR
            //    - Query ending in `.<magic_domain>` with 1 or 2 labels (`<peer>.<magic_domain>`
            //      or `<peer>.<network>.<magic_domain>` per #64 / femboyisp/yip#383).
            //    Never match external FQDNs (e.g. `alice.example.com`) or over-deep names.
            let norm_domain = self
                .magic_domain
                .trim()
                .trim_matches('.')
                .to_ascii_lowercase();
            let suffix = format!(".{norm_domain}");
            let candidate_label: Option<&str> = if let Some(stripped) = clean.strip_suffix(&suffix)
            {
                let mut parts = stripped.split('.');
                match (parts.next(), parts.next(), parts.next()) {
                    (Some(first), None, None) if !first.is_empty() => Some(first),
                    (Some(first), Some(net), None) if !first.is_empty() && !net.is_empty() => {
                        Some(first)
                    }
                    _ => None,
                }
            } else if !clean.is_empty() && !clean.contains('.') {
                Some(clean.as_str())
            } else {
                None
            };

            if let Some(target_label) = candidate_label {
                if let Some(m) = find_peer_by_label(target_label, peers) {
                    let peer = m.peer;
                    let (name_source, name_unverified) = m.source_and_unverified();
                    return DnsResolutionResult {
                        query: query.to_string(),
                        resolved_ips: vec![peer.ip.clone()],
                        resolver_type: "MagicDNS Peer Direct".to_string(),
                        latency_ms: (peer.rtt_ms > 0.0).then_some(peer.rtt_ms),
                        dnssec_authenticated: false,
                        // The name that matched, so name and marker
                        // belong together.
                        authority: format!("mesh-node:{}", m.name()),
                        name_source,
                        name_unverified,
                        name_conflict: m.conflict,
                    };
                }
            }
        }

        // 3. Not a mesh name: the system's DNS answers it. Nothing is
        //    looked up here, so there is no address and no timing to show.
        DnsResolutionResult {
            query: query.to_string(),
            resolved_ips: Vec::new(),
            resolver_type: NOT_IN_MESH.to_string(),
            latency_ms: None,
            dnssec_authenticated: false,
            authority: "system-dns".to_string(),
            name_source: None,
            name_unverified: false,
            name_conflict: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_dns_label_handles_case_punctuation_length_and_empty() {
        assert_eq!(
            sanitize_dns_label("Zoa's MacBook Pro!"),
            "zoa-s-macbook-pro"
        );
        assert_eq!(sanitize_dns_label("  ---My_Phone---  "), "my-phone");
        assert_eq!(sanitize_dns_label("node01.local"), "node01-local");
        assert_eq!(sanitize_dns_label("!!!"), "device");
        assert_eq!(sanitize_dns_label(""), "device");
        let long = "A".repeat(100);
        let sanitized = sanitize_dns_label(&long);
        assert_eq!(sanitized.len(), MAX_DNS_LABEL_LEN);
        assert!(sanitized.chars().all(|c| c == 'a'));
        assert!(!default_device_name().is_empty());
        assert_eq!(mesh_dns_suffix("Femboy Mesh"), "femboy-mesh.yip");
        assert_eq!(
            peer_fqdn("Zoa's Phone", "Femboy Mesh"),
            "zoa-s-phone.femboy-mesh.yip"
        );
    }

    #[test]
    fn per_platform_dns_builders_produce_expected_match_domains() {
        let resolvers = vec![
            " fd00::53 ".to_string(),
            "".to_string(),
            "100.100.100.100".to_string(),
        ];

        let android = build_android_dns_config("Home Mesh", &resolvers);
        assert_eq!(android.match_suffix, "home-mesh.yip");
        assert_eq!(android.search_domains, vec!["home-mesh.yip"]);
        assert_eq!(android.dns_servers, vec!["fd00::53", "100.100.100.100"]);

        let apple = build_apple_dns_config("Home Mesh", &resolvers);
        assert_eq!(apple.match_domains, vec!["home-mesh.yip"]);
        assert_eq!(apple.search_domains, vec!["home-mesh.yip"]);
        assert_eq!(apple.servers, vec!["fd00::53", "100.100.100.100"]);

        let linux = build_linux_resolved_dns_config(" yip0 ", "Home Mesh", &resolvers, false);
        assert_eq!(linux.link, "yip0");
        assert_eq!(linux.routing_domains, vec!["~home-mesh.yip"]);
        assert!(!linux.mdns);

        let linux_mdns = build_linux_resolved_dns_config("yip0", "Home Mesh", &resolvers, true);
        assert!(linux_mdns.mdns);

        let win = build_windows_nrpt_dns_config("Home Mesh", &resolvers);
        assert_eq!(win.namespace, ".home-mesh.yip");
        assert_eq!(win.name_servers, vec!["fd00::53", "100.100.100.100"]);
    }

    #[test]
    fn magic_dns_resolves_device_network_yip_fqdn_and_defaults_mdns_off() {
        let cfg = MagicDnsConfig::default();
        assert!(!cfg.mdns_enabled);
        let peers = vec![
            PeerInfo {
                name: "Zoa Laptop".to_string(),
                ip: "fd00::42".to_string(),
                rtt_ms: 4.5,
                ..PeerInfo::default()
            },
            PeerInfo {
                name: "   ".to_string(),
                ip: "fd00::99".to_string(),
                rtt_ms: 1.0,
                ..PeerInfo::default()
            },
        ];
        let res = cfg.resolve_query("zoa-laptop.home-mesh.yip", &peers);
        assert_eq!(res.resolved_ips, vec!["fd00::42"]);
        assert_eq!(res.resolver_type, "MagicDNS Peer Direct");

        // A peer shown by its alias still resolves by yipd's resolved name.
        let mut named = PeerInfo {
            alias: Some("Mum's laptop".to_string()),
            resolved_name: Some("laptop-7".to_string()),
            name_source: Some("ca_pinned".to_string()),
            ip: "fd00::77".to_string(),
            ..PeerInfo::default()
        };
        named.relabel();
        let res = cfg.resolve_query("laptop-7.home-mesh.yip", &[named]);
        assert_eq!(res.resolved_ips, vec!["fd00::77"]);
        assert!(!res.dnssec_authenticated);
    }

    fn peer(ip: &str, f: impl FnOnce(&mut PeerInfo)) -> PeerInfo {
        let mut p = PeerInfo {
            ip: ip.to_string(),
            ..PeerInfo::default()
        };
        f(&mut p);
        p.relabel();
        p
    }

    #[test]
    fn magic_dns_name_conflict_follows_yipds_resolved_names_not_list_order() {
        // The controller calls A `db`; member X names itself `db`. yipd
        // gives `db` to X and `db-2` to A. A comes first in the list.
        let cfg = MagicDnsConfig::default();
        let a = peer("fd00::a", |p| {
            p.controller_name = Some("db".into());
            p.resolved_name = Some("db-2".into());
            p.name_source = Some("controller_name".into());
        });
        let x = peer("fd00::b", |p| {
            p.resolved_name = Some("db".into());
            p.name_source = Some("gossip_hint".into());
        });
        let peers = vec![a, x];
        assert_eq!(
            cfg.resolve_query("db", &peers).resolved_ips,
            vec!["fd00::b"]
        );
        assert_eq!(
            cfg.resolve_query("db.home-mesh.yip", &peers).resolved_ips,
            vec!["fd00::b"]
        );
        assert_eq!(
            cfg.resolve_query("db-2", &peers).resolved_ips,
            vec!["fd00::a"]
        );

        // An alias beats a controller's name.
        let peers = vec![
            peer("fd00::c", |p| p.controller_name = Some("nas".into())),
            peer("fd00::d", |p| p.alias = Some("NAS".into())),
        ];
        assert_eq!(
            cfg.resolve_query("nas", &peers).resolved_ips,
            vec!["fd00::d"]
        );

        // A controller's name two peers share names neither.
        let peers = vec![
            peer("fd00::e", |p| p.controller_name = Some("web".into())),
            peer("fd00::f", |p| p.controller_name = Some("web".into())),
        ];
        let res = cfg.resolve_query("web", &peers);
        assert_ne!(res.resolver_type, "MagicDNS Peer Direct");
        // One peer with it: it resolves.
        let peers = vec![peer("fd00::e", |p| p.controller_name = Some("web".into()))];
        assert_eq!(
            cfg.resolve_query("web", &peers).resolved_ips,
            vec!["fd00::e"]
        );

        // External FQDNs and over-deep `.yip` names must NOT hijack to mesh peers!
        let ext = cfg.resolve_query("zoa-laptop.example.com", &peers);
        assert_ne!(ext.resolved_ips, vec!["fd00::42"]);
        assert_ne!(ext.resolver_type, "MagicDNS Peer Direct");

        let deep = cfg.resolve_query("zoa-laptop.a.b.yip", &peers);
        assert_ne!(deep.resolved_ips, vec!["fd00::42"]);
        assert_ne!(deep.resolver_type, "MagicDNS Peer Direct");

        // Empty-named peer must not hijack `device.yip`
        let dev = cfg.resolve_query("device.yip", &peers);
        assert_ne!(dev.resolved_ips, vec!["fd00::99"]);

        // Hyphen-boundary truncation at 63 chars strips trailing hyphen cleanly
        let boundary = format!("{} b", "a".repeat(62));
        assert_eq!(sanitize_dns_label(&boundary), "a".repeat(62));
    }

    #[test]
    fn a_self_chosen_name_answers_with_the_unverified_marker_and_the_conflict() {
        let cfg = MagicDnsConfig::default();
        // X claims `laptop` itself (yipd gives it that name); Y's alias is
        // `Laptop`, but an older yipd reports no resolved name for Y.
        let x = peer("fd00::b", |p| {
            p.resolved_name = Some("laptop".into());
            p.name_source = Some("gossip_hint".into());
        });
        let y = peer("fd00::c", |p| p.alias = Some("Laptop".into()));
        let res = cfg.resolve_query("laptop", &[y.clone(), x.clone()]);
        assert_eq!(res.resolved_ips, vec!["fd00::b"], "the name yipd uses");
        assert!(res.name_unverified, "a name the peer chose itself");
        assert_eq!(res.name_source.as_deref(), Some("gossip_hint"));
        assert!(res.name_conflict, "Y answers to it too");

        // Without yipd's names: the alias, then the controller's name.
        let ctrl = peer("fd00::d", |p| p.controller_name = Some("laptop".into()));
        let res = cfg.resolve_query("laptop", &[ctrl.clone(), y.clone()]);
        assert_eq!(res.resolved_ips, vec!["fd00::c"]);
        assert!(!res.name_unverified);
        assert_eq!(res.name_source.as_deref(), Some("local_alias"));
        assert_eq!(res.authority, "mesh-node:Laptop");
        assert!(res.name_conflict);
        let res = cfg.resolve_query("laptop", &[ctrl]);
        assert_eq!(res.resolved_ips, vec!["fd00::d"]);
        assert!(res.name_unverified, "the controller only suggested it");
        assert!(!res.name_conflict);

        // An alias with no other claimant: no marker, no conflict.
        let res = cfg.resolve_query("laptop", &[y]);
        assert!(!res.name_unverified);
        assert!(!res.name_conflict);
        assert_eq!(res.name_source.as_deref(), Some("local_alias"));
    }

    #[test]
    fn the_marker_belongs_to_the_name_that_matched() {
        let cfg = MagicDnsConfig::default();
        // An aliased peer queried by the name it chose itself: yipd's
        // resolved name is the claim (unverified), though the peer list
        // shows the alias (verified).
        let aliased = peer("fd00::a", |p| {
            p.alias = Some("Mum's laptop".into());
            p.resolved_name = Some("zoas-laptop".into());
            p.name_source = Some("gossip_hint".into());
        });
        assert!(!aliased.name_unverified, "the peer list shows the alias");
        let res = cfg.resolve_query("zoas-laptop", std::slice::from_ref(&aliased));
        assert_eq!(res.resolved_ips, vec!["fd00::a"]);
        assert_eq!(res.authority, "mesh-node:zoas-laptop");
        assert_eq!(res.name_source.as_deref(), Some("gossip_hint"));
        assert!(res.name_unverified);
        // By its alias: verified, and the alias is shown.
        let res = cfg.resolve_query("mum-s-laptop", std::slice::from_ref(&aliased));
        assert_eq!(res.authority, "mesh-node:Mum's laptop");
        assert_eq!(res.name_source.as_deref(), Some("local_alias"));
        assert!(!res.name_unverified);

        // A CA-pinned peer queried by the controller's name: the controller
        // only suggested that one.
        let pinned = peer("fd00::b", |p| {
            p.resolved_name = Some("nas".into());
            p.name_source = Some("ca_pinned".into());
            p.controller_name = Some("storage-1".into());
        });
        assert!(
            !pinned.name_unverified,
            "the peer list shows the pinned name"
        );
        let res = cfg.resolve_query("storage-1", std::slice::from_ref(&pinned));
        assert_eq!(res.authority, "mesh-node:storage-1");
        assert_eq!(res.name_source.as_deref(), Some("controller_name"));
        assert!(res.name_unverified);
        let res = cfg.resolve_query("nas", std::slice::from_ref(&pinned));
        assert_eq!(res.authority, "mesh-node:nas");
        assert_eq!(res.name_source.as_deref(), Some("ca_pinned"));
        assert!(!res.name_unverified);

        // A key-based name (nothing reported): verified, no source.
        let keyed = peer("fd00::c", |p| p.name = "peer-01020304".into());
        let res = cfg.resolve_query("peer-01020304", std::slice::from_ref(&keyed));
        assert_eq!(res.name_source, None);
        assert!(!res.name_unverified);
    }
}
