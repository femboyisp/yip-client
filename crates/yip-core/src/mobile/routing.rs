#![forbid(unsafe_code)]

//! Netmap IPv4/IPv6 longest-prefix-match (LPM) routing table and real CIDR
//! split-tunnel policy for the mobile tunnel engine (#88).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use yip_proto::ctrl::CtrlPeer;
use yip_proto::{extract_ip_dst, ip_matches_cidr, parse_cidr};

/// The source address of a raw IPv4 or IPv6 packet.
pub fn extract_ip_src(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first()? >> 4 {
        4 => {
            let src: [u8; 4] = pkt.get(12..16)?.try_into().ok()?;
            Some(IpAddr::from(src))
        }
        6 => {
            let src: [u8; 16] = pkt.get(8..24)?.try_into().ok()?;
            Some(IpAddr::from(src))
        }
        _ => None,
    }
}

fn canonical_net(net: IpAddr, prefix: u8) -> IpAddr {
    match net {
        IpAddr::V4(v4) => {
            if prefix == 0 {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else if prefix >= 32 {
                IpAddr::V4(v4)
            } else {
                let mask = !0u32 << (32 - prefix);
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
        }
        IpAddr::V6(v6) => {
            if prefix == 0 {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else if prefix >= 128 {
                IpAddr::V6(v6)
            } else {
                let mask = !0u128 << (128 - prefix);
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteEntry {
    net: IpAddr,
    prefix: u8,
    raw: String,
    peer_id: [u8; 8],
    /// True for a peer's own assigned overlay host IP (`peer.ipv4` / `peer.ipv6`),
    /// which always takes precedence over another peer's advertised subnet route
    /// of equal prefix length.
    is_overlay_host: bool,
}

/// Netmap-driven IPv4 & IPv6 longest-prefix-match routing table populated from
/// `yip-ctrl` `NetmapDelta` updates (`CtrlPeer.{ipv4, ipv6, routes_v4, routes_v6}`).
#[derive(Debug, Default, Clone)]
pub struct NetmapRoutingTable {
    pub self_ipv4: Option<String>,
    pub self_ipv6: Option<String>,
    self_v4_addr: Option<IpAddr>,
    self_v6_addr: Option<IpAddr>,
    allow_exit_routes: bool,
    explicit_exit_gateway: Option<[u8; 8]>,
    routes_by_peer: HashMap<[u8; 8], Vec<RouteEntry>>,
}

impl NetmapRoutingTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a routing table that optionally permits default exit routes (`0.0.0.0/0`, `::/0`)
    /// when `ExitNode` mode is active (#63).
    pub fn with_exit_routes(allow_exit_routes: bool) -> Self {
        Self {
            allow_exit_routes,
            ..Self::default()
        }
    }

    /// Registers an authenticated exit gateway as the default (`0.0.0.0/0`, `::/0`) route owner.
    /// Specific overlay host (`/32`, `/128`) and subnet routes always take precedence via LPM.
    pub fn set_exit_gateway(&mut self, peer_id: [u8; 8]) {
        if !self.allow_exit_routes {
            return;
        }
        self.explicit_exit_gateway = Some(peer_id);
        let entries = self.routes_by_peer.entry(peer_id).or_default();
        let default_v4 = RouteEntry {
            net: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix: 0,
            raw: "0.0.0.0/0".to_string(),
            peer_id,
            is_overlay_host: false,
        };
        let default_v6 = RouteEntry {
            net: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix: 0,
            raw: "::/0".to_string(),
            peer_id,
            is_overlay_host: false,
        };
        if !entries.contains(&default_v4) {
            entries.push(default_v4);
        }
        if !entries.contains(&default_v6) {
            entries.push(default_v6);
        }
    }

    /// Updates local self IPv4/IPv6 overlay assignments from a `NetmapDelta`.
    /// When `full_snapshot` is true, omitted fields clear any stale self IP.
    pub fn update_self_ips(
        &mut self,
        self_ipv4: Option<&str>,
        self_ipv6: Option<&str>,
        full_snapshot: bool,
    ) {
        if let Some(v4) = self_ipv4.map(str::trim).filter(|s| !s.is_empty()) {
            self.self_ipv4 = Some(v4.to_string());
            self.self_v4_addr = parse_cidr(v4)
                .ok()
                .map(|(ip, _)| ip)
                .filter(|ip| ip.is_ipv4());
        } else if full_snapshot {
            self.self_ipv4 = None;
            self.self_v4_addr = None;
        }
        if let Some(v6) = self_ipv6.map(str::trim).filter(|s| !s.is_empty()) {
            self.self_ipv6 = Some(v6.to_string());
            self.self_v6_addr = parse_cidr(v6)
                .ok()
                .map(|(ip, _)| ip)
                .filter(|ip| ip.is_ipv6());
        } else if full_snapshot {
            self.self_ipv6 = None;
            self.self_v6_addr = None;
        }
    }

    /// Replaces all routes owned by `peer_id` from a `CtrlPeer` entry.
    ///
    /// Enforces:
    /// - Address-family match (`ipv4`/`routes_v4` must be IPv4; `ipv6`/`routes_v6` must be IPv6).
    /// - Rejects default routes (`0.0.0.0/0`, `::/0`) unless `allow_exit_routes` is enabled.
    /// - Rejects host routes targeting our own `self_ipv4`/`self_ipv6`.
    /// - Preserves default routes for an explicit ticket-configured exit gateway.
    pub fn upsert_peer(&mut self, peer_id: [u8; 8], peer: &CtrlPeer) {
        let mut entries = Vec::new();
        let self_v4 = self.self_v4_addr;
        let self_v6 = self.self_v6_addr;
        let allow_exit_routes = self.allow_exit_routes;

        let mut push_cidr = |raw: &str, expect_v4: bool, is_overlay_host: bool| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return;
            }
            let Ok((net, prefix)) = parse_cidr(trimmed) else {
                return;
            };
            if net.is_ipv4() != expect_v4 {
                return;
            }
            // Reject default routes (0.0.0.0/0, ::/0) unless ExitNode mode is active (#63).
            if prefix == 0 && (!allow_exit_routes || is_overlay_host) {
                return;
            }
            let canon = canonical_net(net, prefix);
            // Reject routes that hijack our own overlay host IP.
            if !is_overlay_host {
                if let Some(sv4) = self_v4 {
                    if expect_v4 && prefix == 32 && canon == sv4 {
                        return;
                    }
                }
                if let Some(sv6) = self_v6 {
                    if !expect_v4 && prefix == 128 && canon == sv6 {
                        return;
                    }
                }
            }
            entries.push(RouteEntry {
                net: canon,
                prefix,
                raw: format!("{canon}/{prefix}"),
                peer_id,
                is_overlay_host,
            });
        };

        if let Some(ref v4) = peer.ipv4 {
            push_cidr(v4, true, true);
        }
        push_cidr(&peer.ipv6, false, true);
        for r in &peer.routes_v4 {
            push_cidr(r, true, false);
        }
        for r in &peer.routes_v6 {
            push_cidr(r, false, false);
        }

        if entries.is_empty() {
            self.routes_by_peer.remove(&peer_id);
        } else {
            self.routes_by_peer.insert(peer_id, entries);
        }

        // Preserve default exit routes for an explicit ticket-configured exit gateway
        // even when a netmap update upserts that peer without repeating /0 routes (#63).
        if self.allow_exit_routes && self.explicit_exit_gateway == Some(peer_id) {
            self.set_exit_gateway(peer_id);
        }
    }

    pub fn remove_peer(&mut self, peer_id: [u8; 8]) {
        self.routes_by_peer.remove(&peer_id);
    }

    pub fn retain_peers(&mut self, keep: &HashSet<[u8; 8]>) {
        self.routes_by_peer.retain(|pid, _| keep.contains(pid));
    }

    pub fn is_empty(&self) -> bool {
        self.routes_by_peer.is_empty()
    }

    /// Whether any peer has a route of this family.
    pub fn has_routes(&self, ipv4: bool) -> bool {
        self.routes_by_peer
            .values()
            .flatten()
            .any(|e| e.net.is_ipv4() == ipv4)
    }

    /// Whether `ip` is an address the controller gave this device.
    pub fn is_self(&self, ip: IpAddr) -> bool {
        [self.self_v4_addr, self.self_v6_addr].contains(&Some(ip))
    }

    /// Looks up the peer owning the longest matching CIDR prefix for `dst`.
    /// On equal prefix length, a peer's assigned overlay host IP (`is_overlay_host`)
    /// always beats an advertised subnet route.
    pub fn lookup_ip(&self, dst: IpAddr) -> Option<[u8; 8]> {
        let mut best: Option<(u8, bool, [u8; 8])> = None;
        for entries in self.routes_by_peer.values() {
            for e in entries {
                if ip_matches_cidr(dst, e.net, e.prefix) {
                    let is_better = match best {
                        None => true,
                        Some((best_prefix, best_host, best_pid)) => {
                            (e.prefix, e.is_overlay_host) > (best_prefix, best_host)
                                || (e.prefix == best_prefix
                                    && e.is_overlay_host == best_host
                                    && e.peer_id < best_pid)
                        }
                    };
                    if is_better {
                        best = Some((e.prefix, e.is_overlay_host, e.peer_id));
                    }
                }
            }
        }
        best.map(|(_, _, pid)| pid)
    }

    /// Extracts the IPv4/IPv6 destination from a raw IP packet and resolves its owning peer.
    pub fn lookup_packet(&self, pkt: &[u8]) -> Option<[u8; 8]> {
        let dst = extract_ip_dst(pkt)?;
        self.lookup_ip(dst)
    }

    /// Returns all unique canonical IPv4 CIDRs currently advertised by peers in the netmap.
    pub fn all_routes_v4(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for entries in self.routes_by_peer.values() {
            for e in entries {
                if e.net.is_ipv4() {
                    set.insert(e.raw.clone());
                }
            }
        }
        set.into_iter().collect()
    }

    /// Returns all unique canonical IPv6 CIDRs currently advertised by peers in the netmap.
    pub fn all_routes_v6(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for entries in self.routes_by_peer.values() {
            for e in entries {
                if e.net.is_ipv6() {
                    set.insert(e.raw.clone());
                }
            }
        }
        set.into_iter().collect()
    }
}

/// Real CIDR-based split-tunnel filter for outbound TUN packets (#88).
#[derive(Debug, Default, Clone)]
pub struct SplitTunnelPolicy {
    split_mode_active: bool,
    include_configured: bool,
    include: Vec<(IpAddr, u8)>,
    exclude: Vec<(IpAddr, u8)>,
}

impl SplitTunnelPolicy {
    pub fn from_config(
        route_mode: &str,
        include_cidrs: &[String],
        exclude_cidrs: &[String],
    ) -> Self {
        let m = route_mode.trim().to_ascii_lowercase();
        let split_mode_active = matches!(
            m.as_str(),
            "splittunnel" | "split_tunnel" | "split-tunnel" | "split"
        );
        let include_configured = include_cidrs.iter().any(|s| !s.trim().is_empty());
        let include = include_cidrs
            .iter()
            .filter_map(|s| parse_cidr(s).ok())
            .collect();
        let exclude = exclude_cidrs
            .iter()
            .filter_map(|s| parse_cidr(s).ok())
            .collect();
        Self {
            split_mode_active,
            include_configured,
            include,
            exclude,
        }
    }

    /// Returns `true` if the packet should be tunneled, or `false` if split-tunnel
    /// rules exclude it. Fails closed on non-IP/truncated packets when split rules
    /// are active, and fails closed if `include_cidrs` were configured but all failed to parse.
    pub fn should_tunnel_packet(&self, pkt: &[u8]) -> bool {
        if self.exclude.is_empty() && (!self.split_mode_active || !self.include_configured) {
            return true;
        }
        // Fail closed if include_cidrs were configured but none parsed validly.
        if self.split_mode_active && self.include_configured && self.include.is_empty() {
            return false;
        }
        let Some(dst) = extract_ip_dst(pkt) else {
            return false;
        };
        if self
            .exclude
            .iter()
            .any(|&(net, prefix)| ip_matches_cidr(dst, net, prefix))
        {
            return false;
        }
        if self.split_mode_active && self.include_configured {
            return self
                .include
                .iter()
                .any(|&(net, prefix)| ip_matches_cidr(dst, net, prefix));
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer_with_routes(
        ipv4: Option<&str>,
        ipv6: &str,
        routes_v4: &[&str],
        routes_v6: &[&str],
    ) -> CtrlPeer {
        CtrlPeer {
            node_id: "n".into(),
            public_key: "11".repeat(32),
            sign_pubkey: "22".repeat(32),
            pq_public_key: None,
            name: None,
            ipv4: ipv4.map(String::from),
            ipv6: ipv6.into(),
            routes_v4: routes_v4.iter().map(|s| s.to_string()).collect(),
            routes_v6: routes_v6.iter().map(|s| s.to_string()).collect(),
            endpoint: None,
            cert_hex: None,
            online: true,
        }
    }

    fn make_ipv4_pkt(dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 24];
        p[0] = 0x45;
        p[16..20].copy_from_slice(&dst);
        p
    }

    fn make_ipv6_pkt(dst: [u8; 16]) -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[24..40].copy_from_slice(&dst);
        p
    }

    #[test]
    fn netmap_lpm_routing_prefers_longest_prefix_and_handles_v4_and_v6() {
        let mut tbl = NetmapRoutingTable::new();
        assert!(tbl.is_empty());
        tbl.update_self_ips(Some("100.64.0.1/32"), Some("fd00::1/128"), false);
        assert_eq!(tbl.self_ipv4.as_deref(), Some("100.64.0.1/32"));
        assert_eq!(tbl.self_ipv6.as_deref(), Some("fd00::1/128"));

        let pid_a = [0x01u8; 8];
        let pid_b = [0x02u8; 8];
        tbl.upsert_peer(
            pid_a,
            &peer_with_routes(
                Some("100.64.0.10/32"),
                "fd00::10/128",
                &[
                    "10.0.0.5/8",     // host bits masked to 10.0.0.0/8
                    "0.0.0.0/0",      // default route rejected
                    "100.64.0.1/32",  // self IP hijack rejected
                    "100.64.0.20/32", // advertised route must NOT beat pid_b's assigned overlay IP
                ],
                &["fdcd:1111:2222::/48", "::/0"],
            ),
        );
        tbl.upsert_peer(
            pid_b,
            &peer_with_routes(
                Some("100.64.0.20/32"),
                "fd00::20/128",
                &["10.1.2.9/24"],
                &["fdcd:1111:2222:3333::/64"],
            ),
        );

        // IPv4 LPM: 10.1.2.55 matches /24 on pid_b over /8 on pid_a
        assert_eq!(
            tbl.lookup_packet(&make_ipv4_pkt([10, 1, 2, 55])),
            Some(pid_b)
        );
        assert_eq!(
            tbl.lookup_packet(&make_ipv4_pkt([10, 9, 9, 9])),
            Some(pid_a)
        );
        // pid_b's assigned overlay host IP beats pid_a's advertised /32 even though pid_a < pid_b
        assert_eq!(
            tbl.lookup_packet(&make_ipv4_pkt([100, 64, 0, 20])),
            Some(pid_b)
        );
        // Self IP and unrouted public IP (default route rejected) return None
        assert_eq!(tbl.lookup_packet(&make_ipv4_pkt([100, 64, 0, 1])), None);
        assert_eq!(tbl.lookup_packet(&make_ipv4_pkt([192, 168, 1, 1])), None);

        // IPv6 LPM: fdcd:1111:2222:3333::5 matches /64 on pid_b over /48 on pid_a
        let v6_b: std::net::Ipv6Addr = "fdcd:1111:2222:3333::5".parse().unwrap();
        let v6_a: std::net::Ipv6Addr = "fdcd:1111:2222:9999::5".parse().unwrap();
        assert_eq!(
            tbl.lookup_packet(&make_ipv6_pkt(v6_b.octets())),
            Some(pid_b)
        );
        assert_eq!(
            tbl.lookup_packet(&make_ipv6_pkt(v6_a.octets())),
            Some(pid_a)
        );

        // Canonical CIDR formatting (host bits masked)
        assert!(tbl.all_routes_v4().contains(&"10.1.2.0/24".to_string()));
        assert!(tbl.all_routes_v4().contains(&"10.0.0.0/8".to_string()));
        assert!(!tbl.all_routes_v4().contains(&"0.0.0.0/0".to_string()));
        assert!(tbl
            .all_routes_v6()
            .contains(&"fdcd:1111:2222::/48".to_string()));

        // full_snapshot omitting self_ipv4 clears stale self_ipv4
        tbl.update_self_ips(None, Some("fd00::1/128"), true);
        assert_eq!(tbl.self_ipv4, None);
        assert_eq!(tbl.self_ipv6.as_deref(), Some("fd00::1/128"));

        // Retain only pid_b -> pid_a routes removed
        let keep: HashSet<[u8; 8]> = [pid_b].into_iter().collect();
        tbl.retain_peers(&keep);
        assert_eq!(tbl.lookup_packet(&make_ipv4_pkt([10, 9, 9, 9])), None);
        assert_eq!(
            tbl.lookup_packet(&make_ipv4_pkt([10, 1, 2, 55])),
            Some(pid_b)
        );

        tbl.remove_peer(pid_b);
        assert!(tbl.is_empty());
    }

    #[test]
    fn split_tunnel_policy_enforces_include_and_exclude_cidrs_and_fails_closed() {
        let policy = SplitTunnelPolicy::from_config(
            "split_tunnel",
            &["10.0.0.0/8".into(), "fd00::/8".into()],
            &["10.0.0.1/32".into()],
        );
        // Excluded host is bypassed even though it's inside included 10.0.0.0/8
        assert!(!policy.should_tunnel_packet(&make_ipv4_pkt([10, 0, 0, 1])));
        // Other 10/8 host is tunneled
        assert!(policy.should_tunnel_packet(&make_ipv4_pkt([10, 0, 0, 2])));
        // Public IPv4 outside include list is bypassed
        assert!(!policy.should_tunnel_packet(&make_ipv4_pkt([1, 1, 1, 1])));
        // Truncated/non-IP packet fails closed when split policy is active
        assert!(!policy.should_tunnel_packet(&[0x00, 0x01]));
        // Mesh IPv6 inside include list is tunneled
        let mesh_v6: std::net::Ipv6Addr = "fd00::42".parse().unwrap();
        assert!(policy.should_tunnel_packet(&make_ipv6_pkt(mesh_v6.octets())));

        // Malformed include_cidrs fail CLOSED rather than tunneling everything
        let bad_include =
            SplitTunnelPolicy::from_config("split_tunnel", &["10.0.0.0/99".into()], &[]);
        assert!(!bad_include.should_tunnel_packet(&make_ipv4_pkt([10, 0, 0, 2])));

        // Default MeshOnly with no excludes allows all
        let mesh_only = SplitTunnelPolicy::from_config("mesh_only", &[], &[]);
        assert!(mesh_only.should_tunnel_packet(&make_ipv4_pkt([1, 1, 1, 1])));
    }

    #[test]
    fn exit_node_routing_allows_default_routes_with_lpm_precedence() {
        let mut tbl = NetmapRoutingTable::with_exit_routes(true);
        let pid_gw = [0xeeu8; 8];
        let pid_mesh = [0x22u8; 8];

        // Explicit exit gateway registers 0.0.0.0/0 and ::/0.
        tbl.set_exit_gateway(pid_gw);
        // Mesh peer owns fd00::2/128 and 10.0.0.2/32.
        tbl.upsert_peer(
            pid_mesh,
            &CtrlPeer {
                node_id: "mesh".into(),
                public_key: "22".repeat(32),
                sign_pubkey: "00".repeat(32),
                pq_public_key: None,
                name: Some("mesh".into()),
                ipv4: Some("10.0.0.2/32".into()),
                ipv6: "fd00::2/128".into(),
                routes_v4: Vec::new(),
                routes_v6: Vec::new(),
                endpoint: None,
                cert_hex: None,
                online: true,
            },
        );

        // Specific overlay host beats exit gateway /0
        assert_eq!(
            tbl.lookup_packet(&make_ipv4_pkt([10, 0, 0, 2])),
            Some(pid_mesh)
        );
        let mesh_v6: std::net::Ipv6Addr = "fd00::2".parse().unwrap();
        assert_eq!(
            tbl.lookup_packet(&make_ipv6_pkt(mesh_v6.octets())),
            Some(pid_mesh)
        );
        // Public IPv4 & IPv6 fall through to exit gateway /0
        assert_eq!(
            tbl.lookup_packet(&make_ipv4_pkt([1, 1, 1, 1])),
            Some(pid_gw)
        );
        let pub_v6: std::net::Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(
            tbl.lookup_packet(&make_ipv6_pkt(pub_v6.octets())),
            Some(pid_gw)
        );
        assert!(tbl.all_routes_v4().contains(&"0.0.0.0/0".to_string()));
        assert!(tbl.all_routes_v6().contains(&"::/0".to_string()));

        // Upserting the explicit exit gateway via netmap without /0 routes MUST preserve its /0 routes.
        tbl.upsert_peer(
            pid_gw,
            &CtrlPeer {
                node_id: "gw".into(),
                public_key: "ee".repeat(32),
                sign_pubkey: "00".repeat(32),
                pq_public_key: None,
                name: Some("gw".into()),
                ipv4: Some("10.0.0.1/32".into()),
                ipv6: "fd00::1/128".into(),
                routes_v4: Vec::new(),
                routes_v6: Vec::new(),
                endpoint: None,
                cert_hex: None,
                online: true,
            },
        );
        assert_eq!(
            tbl.lookup_packet(&make_ipv4_pkt([1, 1, 1, 1])),
            Some(pid_gw),
            "netmap upsert of explicit exit gateway without /0 must preserve default route"
        );
        assert_eq!(
            tbl.lookup_packet(&make_ipv6_pkt(pub_v6.octets())),
            Some(pid_gw),
            "netmap upsert of explicit exit gateway without ::/0 must preserve default route"
        );

        // Netmap peer advertising 0.0.0.0/0 & ::/0 is accepted in ExitNode mode.
        let mut netmap_exit = NetmapRoutingTable::with_exit_routes(true);
        netmap_exit.upsert_peer(
            pid_gw,
            &CtrlPeer {
                node_id: "gw".into(),
                public_key: "ee".repeat(32),
                sign_pubkey: "00".repeat(32),
                pq_public_key: None,
                name: Some("gw".into()),
                ipv4: Some("10.0.0.1/32".into()),
                ipv6: "fd00::1/128".into(),
                routes_v4: vec!["0.0.0.0/0".into()],
                routes_v6: vec!["::/0".into()],
                endpoint: None,
                cert_hex: None,
                online: true,
            },
        );
        assert_eq!(
            netmap_exit.lookup_packet(&make_ipv4_pkt([8, 8, 8, 8])),
            Some(pid_gw)
        );
        assert_eq!(
            netmap_exit.lookup_packet(&make_ipv6_pkt(pub_v6.octets())),
            Some(pid_gw)
        );
    }
}
