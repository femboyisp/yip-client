//! NAT traversal diagnostics, STUN probing, and ICE candidate matrix.
//!
//! Provides classification of Network Address Translation types (RFC 3489 / RFC 4787 / RFC 8489),
//! port mapping protocol detection (UPnP IGD, NAT-PMP, PCP), and candidate ranking for zero-friction
//! peer-to-peer hole punching.

use crate::errors::YipError;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

/// Classification of the local NAT behavior.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
pub enum NatType {
    /// Not measured, or not distinguishable with the probes that ran.
    #[default]
    Unknown,
    /// Host has an unobstructed public IP address (no NAT).
    DirectPublic,
    /// 1:1 endpoint-independent mapping and filtering (easiest P2P).
    FullCone,
    /// Address-restricted filtering (requires outbound packet to peer IP).
    RestrictedCone,
    /// Address and port-restricted filtering (requires outbound packet to peer IP:port).
    PortRestricted,
    /// Endpoint-dependent mapping where external port changes per remote target.
    Symmetric,
}

impl NatType {
    /// Returns true if this NAT type can easily establish direct peer-to-peer UDP connections.
    pub fn is_direct_p2p_friendly(&self) -> bool {
        matches!(
            self,
            Self::DirectPublic | Self::FullCone | Self::RestrictedCone | Self::PortRestricted
        )
    }

    /// Returns true if two endpoints behind this NAT type require DERP relay assistance.
    pub fn requires_relay_with(&self, remote: NatType) -> bool {
        matches!(
            (self, remote),
            (Self::Symmetric, Self::Symmetric)
                | (Self::Symmetric, Self::PortRestricted)
                | (Self::PortRestricted, Self::Symmetric)
        )
    }

    /// Human-readable cybersecurity badge description.
    pub fn description(&self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN — NOT DETERMINED BY THIS PROBE",
            Self::DirectPublic => "DIRECT PUBLIC ROUTING — NO NAT BARRIER",
            Self::FullCone => "FULL CONE — 1:1 ENDPOINT INDEPENDENT MAPPING",
            Self::RestrictedCone => "RESTRICTED CONE — ADDRESS FILTERED HOLE PUNCHING",
            Self::PortRestricted => "PORT RESTRICTED CONE — STRICT PORT MATCHING",
            Self::Symmetric => "SYMMETRIC NAT — RANDOMIZED PORTS (DERP RELAY ASSISTED)",
        }
    }
}

/// Port mapping protocol used to negotiate gateway pinholes.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
pub enum PortMappingProtocol {
    #[default]
    None,
    Upnp,
    NatPmp,
    Pcp,
}

impl PortMappingProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Upnp => "UPnP-IGD",
            Self::NatPmp => "NAT-PMP",
            Self::Pcp => "PCP",
        }
    }
}

/// Status of the active router port mapping pinhole.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PortMappingStatus {
    pub protocol: PortMappingProtocol,
    pub external_port: Option<u16>,
    pub internal_port: u16,
    pub lease_duration_secs: u32,
    pub active: bool,
}

impl Default for PortMappingStatus {
    fn default() -> Self {
        Self {
            protocol: PortMappingProtocol::None,
            external_port: None,
            internal_port: 443,
            lease_duration_secs: 0,
            active: false,
        }
    }
}

/// Type of ICE network transport candidate.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
pub enum IceCandidateType {
    /// Local host network interface (LAN/WLAN or public IP).
    Host,
    /// Server reflexive candidate discovered via STUN.
    #[default]
    Srflx,
    /// Peer reflexive candidate discovered dynamically during direct exchange.
    Prflx,
    /// Relay candidate allocated on a DERP HTTPS relay server.
    Relay,
}

impl IceCandidateType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Host => "HOST",
            Self::Srflx => "SRFLX (STUN)",
            Self::Prflx => "PRFLX (PEER)",
            Self::Relay => "RELAY (DERP)",
        }
    }

    /// Default RFC 8445 priority score multiplier for candidate sorting.
    pub fn base_preference(&self) -> u32 {
        match self {
            Self::Host => 126,
            Self::Prflx => 110,
            Self::Srflx => 100,
            Self::Relay => 0,
        }
    }
}

/// An individual network candidate endpoint.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct IceCandidate {
    pub id: String,
    pub candidate_type: IceCandidateType,
    pub endpoint: String,
    pub protocol: String,
    pub priority: u32,
    /// Measured round trip of the STUN transaction; `None` when not measured.
    pub rtt_ms: Option<f64>,
    pub selected: bool,
}

/// Result of a real STUN binding probe (RFC 5389) from an ephemeral UDP
/// socket. This is the app's own socket, not yipd's, so yipd's mapping can
/// differ. Anything not measured is `None` / `Unknown`.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct NatTraversalReport {
    pub stun_server: String,
    pub nat_type: NatType,
    pub external_ip: Option<String>,
    pub local_endpoint: String,
    /// Not tested by a binding request: always `None`.
    pub hairpinning: Option<bool>,
    /// `Some(true)` if an IPv6 binding saw no translation, `Some(false)` if it
    /// did, `None` if no IPv6 binding answered.
    pub ipv6_direct: Option<bool>,
    pub candidates: Vec<IceCandidate>,
    pub probe_timestamp: String,
    /// What was and was not measured, in words.
    pub notes: Vec<String>,
}

impl NatTraversalReport {
    /// Sort candidates according to RFC 8445 priority order (descending).
    pub fn sort_candidates_by_priority(&mut self) {
        self.candidates
            .sort_by_key(|a| std::cmp::Reverse(a.priority));
    }
}

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_DEFAULT_PORT: u16 = 3478;

/// Build a 20-byte RFC 5389 Binding Request with transaction ID `txid`.
pub fn build_binding_request(txid: &[u8; 12]) -> [u8; 20] {
    let mut msg = [0u8; 20];
    msg[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    // Message length 0: no attributes.
    msg[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    msg[8..20].copy_from_slice(txid);
    msg
}

/// Parse a Binding Success Response for `txid` and return the reflexive
/// address (XOR-MAPPED-ADDRESS, else MAPPED-ADDRESS). `None` for anything
/// else: wrong type, cookie or transaction ID, truncation, no address.
pub fn parse_binding_response(buf: &[u8], txid: &[u8; 12]) -> Option<SocketAddr> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if msg_type != STUN_BINDING_SUCCESS || cookie != STUN_MAGIC_COOKIE || &buf[8..20] != txid {
        return None;
    }
    let body = buf.get(20..20 + msg_len)?;
    let mut mapped = None;
    let mut i = 0;
    while i + 4 <= body.len() {
        let attr = u16::from_be_bytes([body[i], body[i + 1]]);
        let len = usize::from(u16::from_be_bytes([body[i + 2], body[i + 3]]));
        let value = body.get(i + 4..i + 4 + len)?;
        match attr {
            ATTR_XOR_MAPPED_ADDRESS => {
                if let Some(a) = decode_address(value, Some(txid)) {
                    return Some(a);
                }
            }
            ATTR_MAPPED_ADDRESS => mapped = mapped.or_else(|| decode_address(value, None)),
            _ => {}
        }
        i += 4 + len.div_ceil(4) * 4;
    }
    mapped
}

fn decode_address(v: &[u8], xor_txid: Option<&[u8; 12]>) -> Option<SocketAddr> {
    if v.len() < 4 {
        return None;
    }
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    let mut port = u16::from_be_bytes([v[2], v[3]]);
    if xor_txid.is_some() {
        port ^= (STUN_MAGIC_COOKIE >> 16) as u16;
    }
    match v[1] {
        0x01 => {
            let mut ip: [u8; 4] = v.get(4..8)?.try_into().ok()?;
            if xor_txid.is_some() {
                for (b, k) in ip.iter_mut().zip(cookie) {
                    *b ^= k;
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        0x02 => {
            let mut ip: [u8; 16] = v.get(4..20)?.try_into().ok()?;
            if let Some(txid) = xor_txid {
                let key: Vec<u8> = cookie.iter().chain(txid.iter()).copied().collect();
                for (b, k) in ip.iter_mut().zip(key) {
                    *b ^= k;
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
        }
        _ => None,
    }
}

/// One answered binding: the socket's local address, the reflexive address
/// the server saw, and the round trip.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StunBinding {
    pub local: SocketAddr,
    pub mapped: SocketAddr,
    pub rtt_ms: f64,
}

/// Send Binding Requests from `sock` to `server` (3 tries within `timeout`).
pub fn stun_binding_on(
    sock: &UdpSocket,
    server: SocketAddr,
    timeout: Duration,
) -> Result<StunBinding, YipError> {
    let attempts = 3u32;
    let per_try = (timeout / attempts).max(Duration::from_millis(50));
    let mut buf = [0u8; 1024];
    for _ in 0..attempts {
        let mut txid = [0u8; 12];
        getrandom::fill(&mut txid)
            .map_err(|e| YipError::Io(format!("Failed to sample STUN transaction ID: {e}")))?;
        let started = Instant::now();
        sock.send_to(&build_binding_request(&txid), server)?;
        let deadline = started + per_try;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            sock.set_read_timeout(Some(left))?;
            match sock.recv_from(&mut buf) {
                Ok((n, from)) if from == server => {
                    if let Some(mapped) = parse_binding_response(&buf[..n], &txid) {
                        return Ok(StunBinding {
                            local: sock.local_addr()?,
                            mapped,
                            rtt_ms: (started.elapsed().as_secs_f64() * 10_000.0).round() / 10.0,
                        });
                    }
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    Err(YipError::Io(format!("No STUN answer from {server}")))
}

fn resolve_stun_server(server: &str) -> Result<Vec<SocketAddr>, YipError> {
    let server = server.trim();
    if server.is_empty() {
        return Err(YipError::Io("No STUN server given".into()));
    }
    let with_port = if server.parse::<SocketAddr>().is_ok() {
        server.to_string()
    } else if let Ok(ip) = server.parse::<IpAddr>() {
        SocketAddr::new(ip, STUN_DEFAULT_PORT).to_string()
    } else if server
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
    {
        server.to_string()
    } else {
        format!("{server}:{STUN_DEFAULT_PORT}")
    };
    let addrs: Vec<SocketAddr> = with_port
        .to_socket_addrs()
        .map_err(|e| YipError::Io(format!("Cannot resolve STUN server {server}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(YipError::Io(format!("STUN server {server} has no address")));
    }
    Ok(addrs)
}

fn unspecified_for(target: SocketAddr) -> SocketAddr {
    if target.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    }
}

fn bound_socket(target: SocketAddr) -> Result<UdpSocket, YipError> {
    Ok(UdpSocket::bind(unspecified_for(target))?)
}

/// The outbound interface address towards `target`, with `sock`'s port: the
/// host candidate. A connected scratch socket reveals the interface address.
fn interface_addr(sock: &UdpSocket, target: SocketAddr) -> SocketAddr {
    let bind = unspecified_for(target);
    let port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    UdpSocket::bind(bind)
        .and_then(|p| p.connect(target).and_then(|()| p.local_addr()))
        .map(|a| SocketAddr::new(a.ip(), port))
        .unwrap_or_else(|_| sock.local_addr().unwrap_or(bind))
}

/// Probe `server` with real STUN Binding Requests and report only what they
/// show. One IPv4 and one IPv6 address of the server are tried; if the server
/// has a second IPv4 address, a second binding from the same socket tells
/// endpoint-independent from endpoint-dependent (symmetric) mapping.
pub fn probe_stun(server: &str, timeout: Duration) -> Result<NatTraversalReport, YipError> {
    let addrs = resolve_stun_server(server)?;
    let v4: Vec<SocketAddr> = addrs.iter().copied().filter(SocketAddr::is_ipv4).collect();
    let v6 = addrs.iter().copied().find(SocketAddr::is_ipv6);

    let mut notes = vec![
        "Probed from the app's own UDP socket, not yipd's: yipd's mapping can differ.".to_string(),
        "Filtering, hairpinning and router port mapping were not tested.".to_string(),
    ];
    let mut candidates = Vec::new();
    let mut nat_type = NatType::Unknown;
    let mut external_ip = None;
    let mut local_endpoint = String::new();
    let mut errors = Vec::new();

    if let Some(&first) = v4.first() {
        let sock = bound_socket(first)?;
        match stun_binding_on(&sock, first, timeout) {
            Ok(b) => {
                let host = interface_addr(&sock, first);
                local_endpoint = host.to_string();
                external_ip = Some(b.mapped.ip().to_string());
                candidates.push(IceCandidate {
                    id: "host-v4".into(),
                    candidate_type: IceCandidateType::Host,
                    endpoint: host.to_string(),
                    protocol: "UDP".into(),
                    priority: candidate_priority(IceCandidateType::Host),
                    rtt_ms: None,
                    selected: false,
                });
                candidates.push(IceCandidate {
                    id: "srflx-v4".into(),
                    candidate_type: IceCandidateType::Srflx,
                    endpoint: b.mapped.to_string(),
                    protocol: "UDP".into(),
                    priority: candidate_priority(IceCandidateType::Srflx),
                    rtt_ms: Some(b.rtt_ms),
                    selected: false,
                });
                if b.mapped == host && is_public_ip(host.ip()) {
                    nat_type = NatType::DirectPublic;
                    notes.push(
                        "IPv4: the server saw this host's own public address: no NAT.".into(),
                    );
                } else if b.mapped == host {
                    notes.push(format!(
                        "IPv4: the server saw this host's own non-public address ({}); it is on the same private network, so this says nothing about NAT to the internet.",
                        host.ip()
                    ));
                } else if let Some(&second) = v4.get(1) {
                    match stun_binding_on(&sock, second, timeout) {
                        Ok(b2) if b2.mapped != b.mapped => {
                            nat_type = NatType::Symmetric;
                            notes.push(format!(
                                "IPv4: two server addresses saw different mappings ({} vs {}): endpoint-dependent (symmetric) NAT.",
                                b.mapped, b2.mapped
                            ));
                        }
                        Ok(_) => notes.push(
                            "IPv4: two server addresses saw the same mapping (endpoint-independent); NAT filtering is unknown.".into(),
                        ),
                        Err(e) => notes.push(format!("IPv4: second binding failed: {e}")),
                    }
                } else {
                    notes.push(
                        "IPv4: behind NAT; the server has one address, so the NAT type was not determined.".into(),
                    );
                }
            }
            Err(e) => errors.push(format!("IPv4: {e}")),
        }
    }

    let mut ipv6_direct = None;
    if let Some(addr6) = v6 {
        match bound_socket(addr6).and_then(|sock| {
            let b = stun_binding_on(&sock, addr6, timeout)?;
            Ok((b, interface_addr(&sock, addr6)))
        }) {
            Ok((b, host)) => {
                // Only meaningful when the server is on the internet and
                // the address is global.
                ipv6_direct = is_public_ip(host.ip()).then_some(b.mapped == host);
                if local_endpoint.is_empty() {
                    local_endpoint = host.to_string();
                }
                if external_ip.is_none() {
                    external_ip = Some(b.mapped.ip().to_string());
                }
                candidates.push(IceCandidate {
                    id: "srflx-v6".into(),
                    candidate_type: IceCandidateType::Srflx,
                    endpoint: b.mapped.to_string(),
                    protocol: "UDP".into(),
                    priority: candidate_priority(IceCandidateType::Srflx) - 1,
                    rtt_ms: Some(b.rtt_ms),
                    selected: false,
                });
            }
            Err(e) => errors.push(format!("IPv6: {e}")),
        }
    }

    if candidates.is_empty() {
        return Err(YipError::Io(format!(
            "STUN probe of {server} got no answer ({})",
            errors.join("; ")
        )));
    }
    notes.extend(errors);
    let mut report = NatTraversalReport {
        stun_server: server.trim().to_string(),
        nat_type,
        external_ip,
        local_endpoint,
        hairpinning: None,
        ipv6_direct,
        candidates,
        probe_timestamp: crate::clock::now_rfc3339(),
        notes,
    };
    report.sort_candidates_by_priority();
    Ok(report)
}

/// True for an address routable on the internet: not loopback, private,
/// shared (CGNAT), link-local, unique-local, documentation or unspecified.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
                || (seg[0] == 0x2001 && seg[1] == 0x0db8))
        }
    }
}

/// RFC 8445 §5.1.2.1 priority with local preference 65535, component 1.
fn candidate_priority(t: IceCandidateType) -> u32 {
    (t.base_preference() << 24) | (65_535 << 8) | (256 - 1)
}

/// Classify the NAT type from observed probing heuristics.
pub fn classify_nat_from_heuristics(
    has_public_ip: bool,
    port_randomized: bool,
    address_restricted: bool,
    port_restricted: bool,
) -> NatType {
    if has_public_ip {
        NatType::DirectPublic
    } else if port_randomized {
        NatType::Symmetric
    } else if port_restricted {
        NatType::PortRestricted
    } else if address_restricted {
        NatType::RestrictedCone
    } else {
        NatType::FullCone
    }
}
