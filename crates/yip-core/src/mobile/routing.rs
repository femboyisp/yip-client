#![forbid(unsafe_code)]

//! Netmap IPv4/IPv6 longest-prefix-match (LPM) routing table and real CIDR
//! split-tunnel policy for the mobile tunnel engine (#88).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use yip_proto::ctrl::CtrlPeer;
use yip_proto::{extract_ip_dst, ip_matches_cidr, parse_cidr};

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteEntry {
    net: IpAddr,
    prefix: u8,
    raw: String,
    peer_id: [u8; 8],
}

/// Netmap-driven IPv4 & IPv6 longest-prefix-match routing table populated from
/// `yip-ctrl` `NetmapDelta` updates (`CtrlPeer.{ipv4, ipv6, routes_v4, routes_v6}`).
#[derive(Debug, Default, Clone)]
pub struct NetmapRoutingTable {
    pub self_ipv4: Option<String>,
    pub self_ipv6: Option<String>,
    routes_by_peer: HashMap<[u8; 8], Vec<RouteEntry>>,
}

impl NetmapRoutingTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates local self IPv4/IPv6 overlay assignments from a `NetmapDelta`.
    pub fn update_self_ips(&mut self, self_ipv4: Option<&str>, self_ipv6: Option<&str>) {
        if let Some(v4) = self_ipv4.map(str::trim).filter(|s| !s.is_empty()) {
            self.self_ipv4 = Some(v4.to_string());
        }
        if let Some(v6) = self_ipv6.map(str::trim).filter(|s| !s.is_empty()) {
            self.self_ipv6 = Some(v6.to_string());
        }
    }

    /// Replaces all routes owned by `peer_id` from a `CtrlPeer` entry.
    pub fn upsert_peer(&mut self, peer_id: [u8; 8], peer: &CtrlPeer) {
        let mut entries = Vec::new();
        let mut push_cidr = |raw: &str| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return;
            }
            if let Ok((net, prefix)) = parse_cidr(trimmed) {
                entries.push(RouteEntry {
                    net,
                    prefix,
                    raw: format!("{net}/{prefix}"),
                    peer_id,
                });
            }
        };

        if let Some(ref v4) = peer.ipv4 {
            push_cidr(v4);
        }
        push_cidr(&peer.ipv6);
        for r in &peer.routes_v4 {
            push_cidr(r);
        }
        for r in &peer.routes_v6 {
            push_cidr(r);
        }

        if entries.is_empty() {
            self.routes_by_peer.remove(&peer_id);
        } else {
            self.routes_by_peer.insert(peer_id, entries);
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

    /// Looks up the peer owning the longest matching CIDR prefix for `dst`.
    pub fn lookup_ip(&self, dst: IpAddr) -> Option<[u8; 8]> {
        let mut best: Option<(u8, [u8; 8])> = None;
        for entries in self.routes_by_peer.values() {
            for e in entries {
                if ip_matches_cidr(dst, e.net, e.prefix) {
                    let is_better = match best {
                        None => true,
                        Some((best_prefix, best_pid)) => {
                            e.prefix > best_prefix
                                || (e.prefix == best_prefix && e.peer_id < best_pid)
                        }
                    };
                    if is_better {
                        best = Some((e.prefix, e.peer_id));
                    }
                }
            }
        }
        best.map(|(_, pid)| pid)
    }

    /// Extracts the IPv4/IPv6 destination from a raw IP packet and resolves its owning peer.
    pub fn lookup_packet(&self, pkt: &[u8]) -> Option<[u8; 8]> {
        let dst = extract_ip_dst(pkt)?;
        self.lookup_ip(dst)
    }

    /// Returns all unique IPv4 CIDRs currently advertised by peers in the netmap.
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

    /// Returns all unique IPv6 CIDRs currently advertised by peers in the netmap.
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
            include,
            exclude,
        }
    }

    /// Returns `true` if the packet should be tunneled, or `false` if split-tunnel
    /// rules exclude it.
    pub fn should_tunnel_packet(&self, pkt: &[u8]) -> bool {
        if self.exclude.is_empty() && (!self.split_mode_active || self.include.is_empty()) {
            return true;
        }
        let Some(dst) = extract_ip_dst(pkt) else {
            return true;
        };
        if self
            .exclude
            .iter()
            .any(|&(net, prefix)| ip_matches_cidr(dst, net, prefix))
        {
            return false;
        }
        if self.split_mode_active && !self.include.is_empty() {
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
        tbl.update_self_ips(Some("100.64.0.1/32"), Some("fd00::1/128"));
        assert_eq!(tbl.self_ipv4.as_deref(), Some("100.64.0.1/32"));
        assert_eq!(tbl.self_ipv6.as_deref(), Some("fd00::1/128"));

        let pid_a = [0x01u8; 8];
        let pid_b = [0x02u8; 8];
        tbl.upsert_peer(
            pid_a,
            &peer_with_routes(
                Some("100.64.0.10/32"),
                "fd00::10/128",
                &["10.0.0.0/8"],
                &["fdcd:1111:2222::/48"],
            ),
        );
        tbl.upsert_peer(
            pid_b,
            &peer_with_routes(
                Some("100.64.0.20/32"),
                "fd00::20/128",
                &["10.1.2.0/24"],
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
        assert_eq!(
            tbl.lookup_packet(&make_ipv4_pkt([100, 64, 0, 10])),
            Some(pid_a)
        );
        assert_eq!(tbl.lookup_packet(&make_ipv4_pkt([192, 168, 1, 1])), None);

        // IPv6 LPM: fdcd:1111:2222::5 matches /64 on pid_b over /48 on pid_a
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

        assert!(tbl.all_routes_v4().contains(&"10.1.2.0/24".to_string()));
        assert!(tbl
            .all_routes_v6()
            .contains(&"fdcd:1111:2222::/48".to_string()));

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
    fn split_tunnel_policy_enforces_include_and_exclude_cidrs() {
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
        // Mesh IPv6 inside include list is tunneled
        let mesh_v6: std::net::Ipv6Addr = "fd00::42".parse().unwrap();
        assert!(policy.should_tunnel_packet(&make_ipv6_pkt(mesh_v6.octets())));

        // Default MeshOnly with no excludes allows all
        let mesh_only = SplitTunnelPolicy::from_config("mesh_only", &[], &[]);
        assert!(mesh_only.should_tunnel_packet(&make_ipv4_pkt([1, 1, 1, 1])));
    }
}
