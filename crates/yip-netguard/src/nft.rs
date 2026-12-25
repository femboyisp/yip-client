//! Kill-switch configuration and the nftables ruleset generated from it.
//!
//! The ruleset lives in its own `inet yip_killswitch` table so it never
//! touches the distribution firewall. It is applied as one `nft -f`
//! transaction that creates, deletes and recreates the table, so arming is
//! atomic and idempotent. The table belongs to the kernel, not to a process
//! (no `flags owner`), so it stays in force after `yipd` or the GUI exits.
//! A firewall reload that flushes the whole ruleset (`flush ruleset`) does
//! remove it; the `killswitch watch` daemon re-arms within seconds.
//!
//! yipd's own traffic (handshakes, keepalives, NAT-reflexive and roaming
//! peers, relays, rendezvous) is recognised two ways:
//! * by socket: packets from sockets in yipd's cgroup
//!   (`socket cgroupv2 level N "system.slice/yipd.service"`) **and** sent
//!   from yipd's tunnel port(s) (`th sport`, the `listen=` port that every
//!   shard and transport binds). This follows every endpoint yipd learns
//!   at runtime (NAT reflexive, roaming, relays, new peers) without
//!   letting yipd's other traffic, such as its DNS forwarder, bypass the
//!   kill switch. nft binds the cgroup when the ruleset is loaded, so the
//!   rule is only emitted while the cgroup exists, and the watcher re-arms
//!   when yipd restarts into a new cgroup. (A yipd that marks its own
//!   underlay sockets with `SO_MARK` would make this exact: femboyisp/yip#573,
//!   not in a yip release yet.);
//! * by destination: the `ip . port` sets of literal endpoints from yipd's
//!   config (peer endpoints, rendezvous) plus any root passes explicitly.
//!   This covers outbound TCP (TLS transport) from ephemeral ports and
//!   systems without yipd's cgroup (runit, manual runs). Host names in the
//!   config are never resolved into this set.
//!
//! Chains (the normal routing table is left alone: no policy routing rule
//! can make a send fail before nft has seen it):
//! * `output` (`type filter`, policy drop): accepts loopback, the tunnel
//!   interface, yipd's traffic, DHCP to broadcast/multicast server addresses
//!   and the link-local ICMPv6 that IPv6 neighbours need. Everything else is
//!   counted and dropped.
//! * `forward` (`type filter`, policy drop): only forwards traffic to or from
//!   the tunnel, so containers and VMs routed through this host cannot leak
//!   either. Traffic that arrives from the tunnel is forwarded wherever the
//!   routing table sends it, outside interfaces included (a host that
//!   routes for the mesh keeps doing so). Bridged VMs and macvlan/ipvlan interfaces bypass this host's IP
//!   forwarding, so this chain does not see them.
//! * `mark_underlay` (`type route hook output`), only for exit-node mode:
//!   marks yipd's packets for policy routing. Exit-node mode is refused
//!   until yipd marks its own sockets (see [`crate::routing`]).
//!
//! Mesh destinations (yip's `fd00::/8` and the prefixes routed into the
//! tunnel) are dropped right after the tunnel's and yipd's own accepts, in
//! both chains, so nothing else sends them through another interface.
//!
//! The yipd allowances are by address, not by program: any process on this
//! host may reach a listed peer or relay `ip . port`, and yipd's cgroup
//! match covers whatever yipd sends from its tunnel port.
//!
//! Two settings open it up, both off by default:
//! * `allow_lan`: this host may reach private and link-local unicast
//!   addresses ([`LAN_V4`], [`LAN_V6`]) outside the tunnel: printers, file
//!   shares, and the replies to connections from the LAN (SSH into this
//!   host, for example; there is no input chain, so those arrive, but their
//!   replies are output). The match is by address, not by interface: a
//!   private address reached through the default gateway (a provider's
//!   carrier-grade or corporate range) is let out too. DNS, DNS
//!   over TLS and name discovery ([`LAN_BLOCKED_PORTS`]) stay blocked, and
//!   multicast is not opened.
//! * `allow_forward`: traffic this host forwards (containers, VMs) may go
//!   to the same addresses, with the same exceptions. Their other traffic
//!   still only goes through the tunnel.

use crate::{validate, NetguardError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};

/// nftables table family.
pub const TABLE_FAMILY: &str = "inet";
/// nftables table name.
pub const TABLE_NAME: &str = "yip_killswitch";
/// Why exit-node mode is refused for now.
pub const EXIT_NODE_REFUSED: &str = "the kill switch can't be armed for an exit node yet: \
    with all traffic routed into the tunnel, yipd's own packets must be told apart by a \
    mark yipd sets on its sockets, and no yip release does that yet. Use the exit node \
    without the kill switch, or arm the kill switch with a profile that is not an exit node.";

/// Default fwmark for underlay packets (`0x7969`, "yi").
pub const DEFAULT_FWMARK: u32 = 0x7969;
/// Default policy routing table for non-underlay traffic.
pub const DEFAULT_ROUTE_TABLE: u32 = 0x7969;
/// Default priority of the first of the two `ip rule`s; the second uses `+ 1`.
pub const DEFAULT_RULE_PRIORITY: u32 = 31080;
/// yipd's systemd service cgroup, relative to the cgroup2 root.
pub const DEFAULT_YIPD_CGROUP: &str = "system.slice/yipd.service";
/// Where cgroup2 is mounted.
pub const CGROUP2_ROOT: &str = "/sys/fs/cgroup";
/// IPv4 destinations `allow_lan` / `allow_forward` open: private and
/// link-local unicast. No multicast or broadcast: DHCP has its own rule.
pub const LAN_V4: &str = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16";
/// IPv6 destinations they open: unique local and link-local unicast
/// (neighbour discovery has its own rule). The mesh's `fd00::/8` is dropped
/// before this, so in practice only `fc00::/8` and link-local.
pub const LAN_V6: &str = "fc00::/7, fe80::/10";
/// Ports that stay blocked to the LAN: DNS (53), DNS over TLS (853), and
/// name discovery that would tell the LAN this host's name and lookups:
/// mDNS (5353), LLMNR (5355), NetBIOS name and datagram (137, 138).
pub const LAN_BLOCKED_PORTS: &str = "53, 137, 138, 853, 5353, 5355";
/// Source ports that stay blocked to the LAN: the name services' own ports,
/// so their replies (to a querier's ephemeral port) and announcements do
/// not leave either. Not 53: a DNS server on this host (dnsmasq for
/// containers or VMs, for one) answers from it, and no lookup of ours
/// leaves from it.
pub const LAN_BLOCKED_SOURCE_PORTS: &str = "137, 138, 5353, 5355";
/// The mesh's own address space (yipd's self-certifying addresses): never
/// sent anywhere but the tunnel.
pub const MESH_V6: &str = "fd00::/8";

fn default_true() -> bool {
    true
}
fn default_fwmark() -> u32 {
    DEFAULT_FWMARK
}
fn default_route_table() -> u32 {
    DEFAULT_ROUTE_TABLE
}
fn default_rule_priority() -> u32 {
    DEFAULT_RULE_PRIORITY
}

/// What the kill switch allows. Everything not listed is blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchConfig {
    /// The tunnel interface yipd creates (normally `yip0`).
    pub tunnel_ifname: String,
    /// Underlay endpoints (peers and rendezvous) that may be reached outside
    /// the tunnel, on both UDP and TCP. Fallback for when yipd's cgroup is
    /// not available.
    #[serde(default)]
    pub underlay: Vec<SocketAddr>,
    /// yipd's cgroup2 path (relative to the cgroup2 root) whose tunnel
    /// sockets may reach any underlay address.
    #[serde(default)]
    pub yipd_cgroup: Option<String>,
    /// yipd's tunnel source port(s); only packets from these ports match the
    /// cgroup rule. Without ports, no cgroup rule is emitted.
    #[serde(default)]
    pub yipd_ports: Vec<u16>,
    /// Route the default route through the tunnel (exit-node mode). Without
    /// it the policy table only holds an `unreachable` default.
    #[serde(default)]
    pub exit_node: bool,
    /// Allow DHCPv4 to 255.255.255.255:67 and DHCPv6 to ff02::1:2:547 so
    /// leases keep renewing (by rebinding).
    #[serde(default = "default_true")]
    pub allow_dhcp: bool,
    /// Let this host reach private and link-local addresses outside the
    /// tunnel (see the module docs). Off: the LAN is blocked too.
    #[serde(default)]
    pub allow_lan: bool,
    /// Let forwarded traffic (containers, VMs) reach private and link-local
    /// addresses. Off: only traffic to or from the tunnel is forwarded.
    #[serde(default)]
    pub allow_forward: bool,
    /// fwmark given to underlay packets.
    #[serde(default = "default_fwmark")]
    pub fwmark: u32,
    /// Policy routing table used for unmarked traffic.
    #[serde(default = "default_route_table")]
    pub route_table: u32,
    /// Priority of the `suppress_prefixlength 0` rule; the fwmark rule uses `+ 1`.
    #[serde(default = "default_rule_priority")]
    pub rule_priority: u32,
}

impl KillSwitchConfig {
    /// A configuration for `tunnel_ifname` with default marks and no underlay.
    pub fn new(tunnel_ifname: impl Into<String>) -> Self {
        Self {
            tunnel_ifname: tunnel_ifname.into(),
            underlay: Vec::new(),
            yipd_cgroup: None,
            yipd_ports: Vec::new(),
            exit_node: false,
            allow_dhcp: true,
            allow_lan: false,
            allow_forward: false,
            fwmark: DEFAULT_FWMARK,
            route_table: DEFAULT_ROUTE_TABLE,
            rule_priority: DEFAULT_RULE_PRIORITY,
        }
    }

    /// Checks every field and returns a normalised copy: IPv4-mapped IPv6
    /// endpoints become IPv4, and endpoints are sorted and deduplicated.
    pub fn validated(&self) -> Result<Self> {
        validate::ifname(&self.tunnel_ifname)?;
        if self.exit_node {
            return Err(NetguardError::Unsupported(EXIT_NODE_REFUSED.into()));
        }
        if self.fwmark == 0 {
            return Err(NetguardError::invalid("fwmark", "0"));
        }
        if matches!(self.route_table, 0 | 253..=255) {
            return Err(NetguardError::invalid(
                "route table",
                self.route_table.to_string(),
            ));
        }
        // 0 is the local table rule and 32766/32767 are main/default.
        if self.rule_priority == 0 || self.rule_priority >= 32765 {
            return Err(NetguardError::invalid(
                "rule priority",
                self.rule_priority.to_string(),
            ));
        }
        if let Some(cg) = &self.yipd_cgroup {
            cgroup_path(cg)?;
        }
        let mut set = BTreeSet::new();
        for ep in &self.underlay {
            set.insert(normalise_endpoint(*ep)?);
        }
        let ports: BTreeSet<u16> = self.yipd_ports.iter().copied().collect();
        if ports.contains(&0) || ports.len() > 16 {
            return Err(NetguardError::invalid(
                "yipd ports",
                format!("{:?}", self.yipd_ports),
            ));
        }
        Ok(Self {
            underlay: set.into_iter().collect(),
            yipd_ports: ports.into_iter().collect(),
            ..self.clone()
        })
    }
}

/// Checks a cgroup2 path relative to the root (`system.slice/yipd.service`)
/// and returns its depth (the nft `level`).
pub fn cgroup_path(path: &str) -> Result<usize> {
    let parts: Vec<&str> = path.split('/').collect();
    let ok = !path.is_empty()
        && path.len() <= 255
        && parts.len() <= 16
        && parts.iter().all(|p| {
            !p.is_empty()
                && *p != "."
                && *p != ".."
                && p.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@' | b':')
                })
        });
    if ok {
        Ok(parts.len())
    } else {
        Err(NetguardError::invalid("cgroup path", path))
    }
}

/// Converts an endpoint to canonical form and rejects ones that can never
/// be a peer.
pub fn normalise_endpoint(ep: SocketAddr) -> Result<SocketAddr> {
    let ip = match ep.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    if ep.port() == 0 || ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
        return Err(NetguardError::invalid("underlay endpoint", ep.to_string()));
    }
    Ok(SocketAddr::new(ip, ep.port()))
}

fn elements<'a>(eps: impl Iterator<Item = &'a SocketAddr>) -> Option<String> {
    let items: Vec<String> = eps.map(|e| format!("{} . {}", e.ip(), e.port())).collect();
    if items.is_empty() {
        None
    } else {
        Some(items.join(", "))
    }
}

/// The `nft -f` script that (re)creates the kill-switch table atomically.
/// `cfg` must come from [`KillSwitchConfig::validated`]. `cgroup_live`
/// says whether `cfg.yipd_cgroup` exists right now; nft refuses to load a
/// cgroup match for a path that does not.
pub fn arm_script(cfg: &KillSwitchConfig, cgroup_live: bool) -> String {
    arm_script_with(cfg, cgroup_live, &[], LanHold::default())
}

/// Families whose LAN exception is held back because the mesh prefixes of
/// that family are not known (an exception without them could let mesh
/// traffic out on the LAN).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LanHold {
    /// Leave out the IPv4 LAN accepts.
    pub v4: bool,
    /// Leave out the IPv6 LAN accepts.
    pub v6: bool,
}

/// [`arm_script`], also keeping `mesh` (the prefixes routed into the
/// tunnel, from [`crate::routing::parse_tunnel_prefixes`]) in the tunnel
/// besides [`MESH_V6`], and leaving out the LAN accepts `hold` names.
pub fn arm_script_with(
    cfg: &KillSwitchConfig,
    cgroup_live: bool,
    mesh: &[MeshPrefix],
    hold: LanHold,
) -> String {
    let tun = &cfg.tunnel_ifname;
    let mark = cfg.fwmark;
    let v4 = elements(cfg.underlay.iter().filter(|e| e.is_ipv4()));
    let v6 = elements(cfg.underlay.iter().filter(|e| e.is_ipv6()));
    let ports = cfg
        .yipd_ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    // yipd's sockets: its cgroup, and only from its tunnel port(s).
    let cgroup = cfg
        .yipd_cgroup
        .as_deref()
        .filter(|_| cgroup_live && !cfg.yipd_ports.is_empty())
        .and_then(|p| cgroup_path(p).ok())
        .map(|level| {
            format!(
                "socket cgroupv2 level {level} \"{}\" meta l4proto {{ tcp, udp }} th sport {{ {ports} }}",
                cfg.yipd_cgroup.as_deref().unwrap_or_default()
            )
        });

    let mut s = String::new();
    // `add` + `delete` + full definition in one transaction: atomic and
    // idempotent on every nft version, unlike `destroy table`.
    let _ = writeln!(s, "add table {TABLE_FAMILY} {TABLE_NAME}");
    let _ = writeln!(s, "delete table {TABLE_FAMILY} {TABLE_NAME}");
    let _ = writeln!(s, "table {TABLE_FAMILY} {TABLE_NAME} {{");
    for (name, ty, elems) in [
        ("underlay4", "ipv4_addr", &v4),
        ("underlay6", "ipv6_addr", &v6),
    ] {
        let _ = writeln!(s, "\tset {name} {{");
        let _ = writeln!(s, "\t\ttype {ty} . inet_service");
        if let Some(e) = elems {
            let _ = writeln!(s, "\t\telements = {{ {e} }}");
        }
        let _ = writeln!(s, "\t}}");
    }

    // Mesh destinations: only ever through the tunnel. yip's own space is
    // always in; nothing it (or another element) covers is listed twice.
    let mut all: Vec<MeshPrefix> = mesh.to_vec();
    all.push(MESH_V6.parse().expect("MESH_V6 is a valid prefix"));
    all.sort();
    all.dedup();
    let mesh = without_covered(&all);
    let mesh4: Vec<String> = mesh
        .iter()
        .filter(|p| p.addr.is_ipv4())
        .map(MeshPrefix::to_string)
        .collect();
    let mesh6: Vec<String> = mesh
        .iter()
        .filter(|p| p.addr.is_ipv6())
        .map(MeshPrefix::to_string)
        .collect();
    for (name, ty, elems) in [
        ("mesh4", "ipv4_addr", &mesh4),
        ("mesh6", "ipv6_addr", &mesh6),
    ] {
        let _ = writeln!(s, "\tset {name} {{");
        let _ = writeln!(s, "\t\ttype {ty}");
        let _ = writeln!(s, "\t\tflags interval");
        let _ = writeln!(s, "\t\tauto-merge");
        if !elems.is_empty() {
            let _ = writeln!(s, "\t\telements = {{ {} }}", elems.join(", "));
        }
        let _ = writeln!(s, "\t}}");
    }

    // Named counters, defined before the rules that reference them.
    let _ = writeln!(s, "\tcounter blocked_output {{ }}");
    let _ = writeln!(s, "\tcounter blocked_forward {{ }}");

    // The mark only steers policy routing, which only exit-node mode
    // uses (and which is refused until yipd marks its own sockets). Without
    // it the output chain alone decides: no routing rule can make a send
    // fail before nft has seen it.
    if cfg.exit_node {
        let _ = writeln!(s, "\tchain mark_underlay {{");
        let _ = writeln!(
            s,
            "\t\ttype route hook output priority mangle; policy accept;"
        );
        if let Some(m) = &cgroup {
            let _ = writeln!(s, "\t\t{m} meta mark set {mark:#x}");
        }
        let _ = writeln!(
            s,
            "\t\tmeta l4proto {{ tcp, udp }} ip daddr . th dport @underlay4 meta mark set {mark:#x}"
        );
        let _ = writeln!(
            s,
            "\t\tmeta l4proto {{ tcp, udp }} ip6 daddr . th dport @underlay6 meta mark set {mark:#x}"
        );
        let _ = writeln!(s, "\t}}");
    }

    let _ = writeln!(s, "\tchain output {{");
    let _ = writeln!(
        s,
        "\t\ttype filter hook output priority filter - 10; policy drop;"
    );
    let _ = writeln!(s, "\t\toifname \"lo\" accept");
    let _ = writeln!(s, "\t\toifname \"{tun}\" accept");
    // yipd's own traffic first: a peer or relay may sit at an address in
    // the mesh's space (a LAN numbered in fd00::/8). The mesh drops come
    // next, before every LAN exception.
    if let Some(m) = &cgroup {
        let _ = writeln!(s, "\t\t{m} accept");
    }
    let _ = writeln!(
        s,
        "\t\tmeta l4proto {{ tcp, udp }} ip daddr . th dport @underlay4 accept"
    );
    let _ = writeln!(
        s,
        "\t\tmeta l4proto {{ tcp, udp }} ip6 daddr . th dport @underlay6 accept"
    );
    mesh_drops(&mut s, "blocked_output");
    if cfg.allow_lan {
        lan_rules(&mut s, "blocked_output", hold);
    }
    if cfg.allow_dhcp {
        // Broadcast/multicast server addresses only. A unicast renewal to
        // the lease server is dropped; the client then rebinds by broadcast.
        let _ = writeln!(
            s,
            "\t\tip daddr 255.255.255.255 udp sport 68 udp dport 67 accept"
        );
        let _ = writeln!(
            s,
            "\t\tip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept"
        );
    }
    // Neighbour discovery is only valid with hop limit 255; MLDv2 reports
    // go to ff02::16.
    let _ = writeln!(
        s,
        "\t\ticmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} ip6 hoplimit 255 accept"
    );
    let _ = writeln!(
        s,
        "\t\tip6 daddr ff02::16 icmpv6 type mld2-listener-report accept"
    );
    let _ = writeln!(s, "\t\tcounter name blocked_output drop");
    let _ = writeln!(s, "\t}}");

    let _ = writeln!(s, "\tchain forward {{");
    let _ = writeln!(
        s,
        "\t\ttype filter hook forward priority filter - 10; policy drop;"
    );
    let _ = writeln!(s, "\t\toifname \"{tun}\" accept");
    let _ = writeln!(s, "\t\tiifname \"{tun}\" accept");
    mesh_drops(&mut s, "blocked_forward");
    if cfg.allow_forward {
        lan_rules(&mut s, "blocked_forward", hold);
    }
    let _ = writeln!(s, "\t\tcounter name blocked_forward drop");
    let _ = writeln!(s, "\t}}");
    let _ = writeln!(s, "}}");
    s
}

/// Drops mesh destinations that are not going into the tunnel (this comes
/// right after the tunnel's accept).
fn mesh_drops(s: &mut String, counter: &str) {
    let _ = writeln!(s, "\t\tip daddr @mesh4 counter name {counter} drop");
    let _ = writeln!(s, "\t\tip6 daddr @mesh6 counter name {counter} drop");
}

/// A prefix routed into the tunnel (`10.42.0.0/16`, `fd7a::/48`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MeshPrefix {
    /// The network address.
    pub addr: IpAddr,
    /// The prefix length.
    pub len: u8,
}

impl MeshPrefix {
    /// `other` lies inside this prefix (and is not the same one).
    pub fn covers(&self, other: &Self) -> bool {
        if self == other || other.len < self.len {
            return false;
        }
        let (a, b, bits) = match (self.addr, other.addr) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u128::from(u32::from(a)), u128::from(u32::from(b)), 32)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128),
            _ => return false,
        };
        let shift = bits - u32::from(self.len);
        (a >> shift) == (b >> shift)
    }
}

/// `mesh` without the prefixes another one in it covers, so an nft
/// interval set gets no overlapping elements.
pub fn without_covered(mesh: &[MeshPrefix]) -> Vec<MeshPrefix> {
    mesh.iter()
        .filter(|p| !mesh.iter().any(|q| q.covers(p)))
        .copied()
        .collect()
}

impl std::fmt::Display for MeshPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl std::str::FromStr for MeshPrefix {
    type Err = NetguardError;
    /// `ADDR/LEN` or a bare address (a host route); only real prefixes:
    /// no default route, nothing unspecified, multicast or link-local.
    fn from_str(raw: &str) -> Result<Self> {
        let bad = || NetguardError::invalid("mesh prefix", raw);
        let (a, l) = raw.split_once('/').unwrap_or((raw, ""));
        let addr: IpAddr = a.parse().map_err(|_| bad())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len: u8 = if l.is_empty() {
            max
        } else {
            l.parse().map_err(|_| bad())?
        };
        let link_local = match addr {
            IpAddr::V4(v) => v.is_link_local(),
            IpAddr::V6(v) => (v.segments()[0] & 0xffc0) == 0xfe80,
        };
        if len == 0 || len > max || addr.is_unspecified() || addr.is_multicast() || link_local {
            return Err(bad());
        }
        // The network address: host bits cleared, as nft wants it.
        let addr = match addr {
            IpAddr::V4(v) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
                IpAddr::V4((u32::from(v) & mask).into())
            }
            IpAddr::V6(v) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
                IpAddr::V6((u128::from(v) & mask).into())
            }
        };
        Ok(Self { addr, len })
    }
}

/// Accepts the LAN destinations, except DNS and name discovery to them
/// (counted in `counter`), and except the families `hold` names.
fn lan_rules(s: &mut String, counter: &str, hold: LanHold) {
    let _ = writeln!(
        s,
        "\t\tmeta l4proto {{ tcp, udp }} th dport {{ {LAN_BLOCKED_PORTS} }} ip daddr {{ {LAN_V4} }} counter name {counter} drop"
    );
    let _ = writeln!(
        s,
        "\t\tmeta l4proto {{ tcp, udp }} th dport {{ {LAN_BLOCKED_PORTS} }} ip6 daddr {{ {LAN_V6} }} counter name {counter} drop"
    );
    let _ = writeln!(
        s,
        "\t\tmeta l4proto {{ tcp, udp }} th sport {{ {LAN_BLOCKED_SOURCE_PORTS} }} ip daddr {{ {LAN_V4} }} counter name {counter} drop"
    );
    let _ = writeln!(
        s,
        "\t\tmeta l4proto {{ tcp, udp }} th sport {{ {LAN_BLOCKED_SOURCE_PORTS} }} ip6 daddr {{ {LAN_V6} }} counter name {counter} drop"
    );
    if !hold.v4 {
        let _ = writeln!(s, "\t\tip daddr {{ {LAN_V4} }} accept");
    }
    if !hold.v6 {
        let _ = writeln!(s, "\t\tip6 daddr {{ {LAN_V6} }} accept");
    }
}

/// The `nft -f` script that removes the table, whether or not it exists.
pub fn disarm_script() -> String {
    format!("add table {TABLE_FAMILY} {TABLE_NAME}\ndelete table {TABLE_FAMILY} {TABLE_NAME}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> KillSwitchConfig {
        KillSwitchConfig {
            underlay: vec![
                "203.0.113.7:4500".parse().unwrap(),
                "[2001:db8::5]:443".parse().unwrap(),
                "203.0.113.7:4500".parse().unwrap(),
                "[::ffff:198.51.100.2]:3478".parse().unwrap(),
            ],
            yipd_cgroup: Some(DEFAULT_YIPD_CGROUP.into()),
            yipd_ports: vec![8443, 443, 443],
            ..KillSwitchConfig::new("yip0")
        }
        .validated()
        .unwrap()
    }

    #[test]
    fn mesh_destinations_never_leave_but_through_the_tunnel() {
        let mesh: Vec<MeshPrefix> = vec![
            "10.42.0.0/16".parse().unwrap(),
            "fd7a::/48".parse().unwrap(),
        ];
        let cfg = KillSwitchConfig {
            allow_lan: true,
            allow_forward: true,
            ..cfg()
        };
        let s = arm_script_with(&cfg.validated().unwrap(), true, &mesh, LanHold::default());
        let held = arm_script_with(
            &cfg.clone().validated().unwrap(),
            true,
            &mesh,
            LanHold {
                v4: true,
                v6: false,
            },
        );
        assert!(
            !held.contains(&format!("ip daddr {{ {LAN_V4} }} accept")),
            "{held}"
        );
        assert!(
            held.contains(&format!("ip6 daddr {{ {LAN_V6} }} accept")),
            "{held}"
        );
        assert!(s.contains("elements = { 10.42.0.0/16 }"), "{s}");
        // fd7a::/48 lies inside yip's fd00::/8: listed once.
        assert!(s.contains("elements = { fd00::/8 }"), "{s}");
        for (chain, end) in [
            ("chain output", "chain forward"),
            ("chain forward", "\n}\n"),
        ] {
            let c = &s[s.find(chain).unwrap()..];
            let c = &c[..c.find(end).unwrap_or(c.len())];
            let tun = c.find("accept").unwrap();
            let drop4 = c.find("ip daddr @mesh4").unwrap();
            let lan = c
                .find(&format!("\t\tip daddr {{ {LAN_V4} }} accept"))
                .unwrap();
            assert!(tun < drop4 && drop4 < lan, "{chain}: {c}");
        }
        // Name discovery and DNS stay blocked to the LAN, and so do the
        // name services' replies (from their port to an ephemeral one), on
        // both families and in both chains, before the LAN accepts; no
        // multicast.
        assert!(s.contains("th dport { 53, 137, 138, 853, 5353, 5355 }"));
        for (chain, end) in [
            ("chain output", "chain forward"),
            ("chain forward", "\n}\n"),
        ] {
            let c = &s[s.find(chain).unwrap()..];
            let c = &c[..c.find(end).unwrap_or(c.len())];
            let accept4 = c
                .find(&format!("\t\tip daddr {{ {LAN_V4} }} accept"))
                .unwrap();
            let accept6 = c
                .find(&format!("\t\tip6 daddr {{ {LAN_V6} }} accept"))
                .unwrap();
            for fam in ["ip daddr { 10.0.0.0/8", "ip6 daddr { fc00::/7"] {
                let rule = format!("th sport {{ 137, 138, 5353, 5355 }} {fam}");
                let at = c
                    .find(&rule)
                    .unwrap_or_else(|| panic!("{chain}: {rule}: {c}"));
                assert!(at < accept4 && at < accept6, "{chain}: {c}");
            }
            assert!(!c.contains("th sport { 53"), "{chain}");
        }
        assert!(!s.contains("224.0.0.0/4") && !s.contains("ff02::/16 }"));
        // DHCP and neighbour discovery keep their own rules.
        assert!(s.contains("udp sport 68 udp dport 67 accept"));
        assert!(s.contains("nd-neighbor-solicit"));
    }

    #[test]
    fn covered_prefixes_are_left_out_of_the_sets() {
        let p = |s: &str| s.parse::<MeshPrefix>().unwrap();
        assert!(p("10.42.0.0/16").covers(&p("10.42.0.7")));
        assert!(!p("10.42.0.0/16").covers(&p("10.43.0.1")));
        assert!(!p("10.42.0.0/16").covers(&p("10.42.0.0/16")));
        assert!(p("2001:db8::/32").covers(&p("2001:db8:1::/48")));
        assert!(!p("2001:db8::/32").covers(&p("10.42.0.1")));
        let kept = without_covered(&[p("10.42.0.0/16"), p("10.42.0.7"), p("10.43.0.0/16")]);
        assert_eq!(kept, vec![p("10.42.0.0/16"), p("10.43.0.0/16")]);
    }

    #[test]
    fn mesh_prefixes_parse_strictly() {
        assert_eq!(
            "10.42.0.0/16".parse::<MeshPrefix>().unwrap().to_string(),
            "10.42.0.0/16"
        );
        assert_eq!("fd7a::1".parse::<MeshPrefix>().unwrap().len, 128);
        assert_eq!(
            "10.42.0.7/16".parse::<MeshPrefix>().unwrap().to_string(),
            "10.42.0.0/16"
        );
        assert_eq!(
            "fd7a::1/64".parse::<MeshPrefix>().unwrap().to_string(),
            "fd7a::/64"
        );
        for bad in [
            "default",
            "0.0.0.0/0",
            "fe80::/64",
            "ff02::1",
            "10.0.0.0/33",
            "10.0.0.0/0",
            "1.2.3.4/x",
            "a; drop",
        ] {
            assert!(bad.parse::<MeshPrefix>().is_err(), "{bad}");
        }
    }

    #[test]
    fn lan_and_forward_are_blocked_unless_allowed() {
        let off = arm_script(&cfg().validated().unwrap(), true);
        assert!(!off.contains("192.168.0.0/16"), "{off}");
        // Old state files without the fields read as off.
        let old: KillSwitchConfig = serde_json::from_str(r#"{"tunnel_ifname":"yip0"}"#).unwrap();
        assert!(!old.allow_lan && !old.allow_forward);

        let lan = KillSwitchConfig {
            allow_lan: true,
            ..cfg()
        };
        let s = arm_script(&lan.validated().unwrap(), true);
        let output = &s[s.find("chain output").unwrap()..s.find("chain forward").unwrap()];
        let forward = &s[s.find("chain forward").unwrap()..];
        assert!(
            output.contains(&format!("ip daddr {{ {LAN_V4} }} accept")),
            "{output}"
        );
        assert!(output.contains(&format!("ip6 daddr {{ {LAN_V6} }} accept")));
        // DNS to the LAN is dropped first.
        let dns = output
            .find("th dport { 53, 137, 138, 853, 5353, 5355 } ip daddr")
            .unwrap();
        assert!(
            dns < output
                .find(&format!("ip daddr {{ {LAN_V4} }} accept"))
                .unwrap()
        );
        assert!(!forward.contains("192.168.0.0/16"), "{forward}");

        let fwd = KillSwitchConfig {
            allow_forward: true,
            ..cfg()
        };
        let s = arm_script(&fwd.validated().unwrap(), true);
        let output = &s[s.find("chain output").unwrap()..s.find("chain forward").unwrap()];
        let forward = &s[s.find("chain forward").unwrap()..];
        assert!(!output.contains("192.168.0.0/16"));
        assert!(
            forward.contains("counter name blocked_forward drop\n\t\tip daddr"),
            "{forward}"
        );
        assert!(forward.contains(&format!("ip daddr {{ {LAN_V4} }} accept")));
    }

    #[test]
    fn validation_dedups_sorts_and_unmaps() {
        let c = cfg();
        let eps: Vec<String> = c.underlay.iter().map(ToString::to_string).collect();
        assert_eq!(
            eps,
            vec!["198.51.100.2:3478", "203.0.113.7:4500", "[2001:db8::5]:443"]
        );
    }

    #[test]
    fn validation_rejects_bad_fields() {
        let base = KillSwitchConfig::new("yip0");
        let bad = [
            KillSwitchConfig {
                tunnel_ifname: "yip0\" accept".into(),
                ..base.clone()
            },
            KillSwitchConfig {
                fwmark: 0,
                ..base.clone()
            },
            KillSwitchConfig {
                route_table: 254,
                ..base.clone()
            },
            KillSwitchConfig {
                route_table: 0,
                ..base.clone()
            },
            KillSwitchConfig {
                rule_priority: 0,
                ..base.clone()
            },
            KillSwitchConfig {
                rule_priority: 32765,
                ..base.clone()
            },
            KillSwitchConfig {
                yipd_cgroup: Some("system.slice/../x".into()),
                ..base.clone()
            },
            KillSwitchConfig {
                yipd_cgroup: Some("a\" accept".into()),
                ..base.clone()
            },
            KillSwitchConfig {
                yipd_ports: vec![0],
                ..base.clone()
            },
        ];
        for c in bad {
            assert!(c.validated().is_err(), "{c:?}");
        }
        for ep in [
            "0.0.0.0:1",
            "1.2.3.4:0",
            "224.0.0.1:5",
            "127.0.0.1:53",
            "[::]:1",
            "[ff02::1]:5",
        ] {
            let c = KillSwitchConfig {
                underlay: vec![ep.parse().unwrap()],
                ..base.clone()
            };
            assert!(c.validated().is_err(), "{ep}");
        }
    }

    #[test]
    fn cgroup_paths() {
        assert_eq!(cgroup_path(DEFAULT_YIPD_CGROUP).unwrap(), 2);
        assert_eq!(cgroup_path("ygk-123").unwrap(), 1);
        assert_eq!(
            cgroup_path("system.slice/system-yipd.slice/yipd@home.service").unwrap(),
            3
        );
        for bad in ["", "/abs", "a//b", "a/./b", "..", "a b", "a\"b"] {
            assert!(cgroup_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn arm_script_is_atomic_and_complete() {
        let s = arm_script(&cfg(), true);
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines[0], "add table inet yip_killswitch");
        assert_eq!(lines[1], "delete table inet yip_killswitch");
        assert_eq!(lines[2], "table inet yip_killswitch {");
        assert!(s.contains("elements = { 198.51.100.2 . 3478, 203.0.113.7 . 4500 }"));
        assert!(s.contains("elements = { 2001:db8::5 . 443 }"));
        // No exit node: no route chain and no mark. Policy routing could
        // fail a send before nft sees it; the output chain alone decides.
        assert!(!s.contains("type route hook"), "{s}");
        assert!(!s.contains("meta mark set"), "{s}");
        assert!(s.contains(
            "socket cgroupv2 level 2 \"system.slice/yipd.service\" meta l4proto { tcp, udp } th sport { 443, 8443 } accept"
        ));
        // Never a bare cgroup match: yipd's other sockets (its DNS
        // forwarder, anything it proxies) go through the normal rules.
        for line in s.lines().filter(|l| l.contains("cgroupv2")) {
            assert!(line.contains("th sport {"), "bare cgroup rule: {line}");
        }
        // yipd's own traffic is accepted before the mesh drops (a peer may
        // sit in fd00::/8 on the LAN), and the mesh drops come before the
        // LAN exceptions.
        let at = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("{needle}: {s}"));
        assert!(
            at("th sport { 443, 8443 } accept")
                < at("ip6 daddr @mesh6 counter name blocked_output drop")
        );
        assert!(
            at("ip6 daddr . th dport @underlay6 accept")
                < at("ip6 daddr @mesh6 counter name blocked_output drop")
        );
        assert!(s.contains("type filter hook output priority filter - 10; policy drop;"));
        assert!(s.contains("oifname \"lo\" accept"));
        assert!(s.contains("oifname \"yip0\" accept"));
        assert!(s.contains("ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept"));
        assert!(s.contains("ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept"));
        assert!(s.contains("nd-neighbor-advert } ip6 hoplimit 255 accept"));
        assert!(s.contains("ip6 daddr ff02::16 icmpv6 type mld2-listener-report accept"));
        assert!(s.contains("type filter hook forward priority filter - 10; policy drop;"));
        assert!(s.contains("iifname \"yip0\" accept"));
        assert!(
            s.find("counter blocked_output {").unwrap()
                < s.find("counter name blocked_output").unwrap()
        );
        // Never tie the table to a process: it must survive yipd and the GUI.
        assert!(!s.contains("owner"));
        // Never let established connections that predate arming keep leaking.
        assert!(!s.contains("established"));
        assert!(s.trim_end().ends_with('}'));
        assert_eq!(s.matches('{').count(), s.matches('}').count());
    }

    #[test]
    fn cgroup_rules_only_while_the_cgroup_exists() {
        let s = arm_script(&cfg(), false);
        assert!(!s.contains("cgroupv2"));
        assert!(s.contains("@underlay4 accept"), "static fallback stays");
        let no_cg = KillSwitchConfig {
            yipd_cgroup: None,
            ..cfg()
        };
        assert!(!arm_script(&no_cg, true).contains("cgroupv2"));
        // No known tunnel port: no cgroup rule at all, rather than a bare one.
        let no_ports = KillSwitchConfig {
            yipd_ports: vec![],
            ..cfg()
        };
        assert!(!arm_script(&no_ports, true).contains("cgroupv2"));
    }

    #[test]
    fn arm_script_without_underlay_or_dhcp() {
        let c = KillSwitchConfig {
            allow_dhcp: false,
            fwmark: 0xabc,
            ..KillSwitchConfig::new("tun9")
        }
        .validated()
        .unwrap();
        let s = arm_script(&c, true);
        // No underlay elements: the only set with any is the mesh's own
        // fd00::/8, always kept in the tunnel.
        let elements: Vec<&str> = s.lines().filter(|l| l.contains("elements")).collect();
        assert_eq!(elements, vec!["\t\telements = { fd00::/8 }"], "{s}");
        assert!(!s.contains("sport 68"));
        // No exit node: no marking, the output chain alone decides.
        assert!(!s.contains("meta mark set"), "{s}");
        assert!(!s.contains("mark_underlay"), "{s}");
        assert!(s.contains("oifname \"tun9\" accept"));
    }

    #[test]
    fn disarm_script_is_idempotent_form() {
        assert_eq!(
            disarm_script(),
            "add table inet yip_killswitch\ndelete table inet yip_killswitch\n"
        );
    }

    #[test]
    fn config_serde_defaults() {
        let c: KillSwitchConfig = serde_json::from_str(r#"{"tunnel_ifname":"yip0"}"#).unwrap();
        assert_eq!(c, KillSwitchConfig::new("yip0"));
    }
}
