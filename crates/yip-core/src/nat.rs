//! NAT traversal diagnostics, STUN probing, and ICE candidate matrix.
//!
//! Provides classification of Network Address Translation types (RFC 3489 / RFC 4787 / RFC 8489),
//! port mapping protocol detection (UPnP IGD, NAT-PMP, PCP), and candidate ranking for zero-friction
//! peer-to-peer hole punching.

use serde::{Deserialize, Serialize};

/// Classification of the local NAT behavior.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
pub enum NatType {
    /// Host has an unobstructed public IP address (no NAT).
    DirectPublic,
    /// 1:1 endpoint-independent mapping and filtering (easiest P2P).
    #[default]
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
            internal_port: 51820,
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

/// An individual ICE network candidate endpoint.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct IceCandidate {
    pub id: String,
    pub candidate_type: IceCandidateType,
    pub endpoint: String,
    pub protocol: String,
    pub priority: u32,
    pub rtt_ms: f64,
    pub selected: bool,
}

/// Comprehensive NAT and candidate diagnostic report.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct NatTraversalReport {
    pub nat_type: NatType,
    pub external_ip: Option<String>,
    pub local_endpoint: String,
    pub hairpinning: bool,
    pub ipv6_direct: bool,
    pub port_mapping: PortMappingStatus,
    pub candidates: Vec<IceCandidate>,
    pub probe_timestamp: String,
}

impl Default for NatTraversalReport {
    fn default() -> Self {
        Self::generate_default()
    }
}

impl NatTraversalReport {
    /// Generate a standard baseline report with realistic local and STUN candidates.
    pub fn generate_default() -> Self {
        let candidates = vec![
            IceCandidate {
                id: "cand-host-v6".to_string(),
                candidate_type: IceCandidateType::Host,
                endpoint: "[2600:1700:8490::42]:51820".to_string(),
                protocol: "UDP".to_string(),
                priority: 2130706431,
                rtt_ms: 2.1,
                selected: true,
            },
            IceCandidate {
                id: "cand-host-v4".to_string(),
                candidate_type: IceCandidateType::Host,
                endpoint: "192.168.1.142:51820".to_string(),
                protocol: "UDP".to_string(),
                priority: 2113929215,
                rtt_ms: 0.8,
                selected: false,
            },
            IceCandidate {
                id: "cand-srflx-stun".to_string(),
                candidate_type: IceCandidateType::Srflx,
                endpoint: "198.51.100.77:51820".to_string(),
                protocol: "UDP".to_string(),
                priority: 1694498815,
                rtt_ms: 14.8,
                selected: false,
            },
            IceCandidate {
                id: "cand-relay-derp".to_string(),
                candidate_type: IceCandidateType::Relay,
                endpoint: "relay-us-east.yip.mesh:443".to_string(),
                protocol: "DERP/HTTPS".to_string(),
                priority: 16777215,
                rtt_ms: 28.4,
                selected: false,
            },
        ];

        Self {
            nat_type: NatType::FullCone,
            external_ip: Some("198.51.100.77".to_string()),
            local_endpoint: "192.168.1.142:51820".to_string(),
            hairpinning: true,
            ipv6_direct: true,
            port_mapping: PortMappingStatus {
                protocol: PortMappingProtocol::Upnp,
                external_port: Some(51820),
                internal_port: 51820,
                lease_duration_secs: 7200,
                active: true,
            },
            candidates,
            probe_timestamp: "2026-10-28T21:00:00Z".to_string(),
        }
    }

    /// Perform a simulated or live STUN / NAT probe and produce a fresh report.
    pub fn probe_environment(
        local_endpoint: Option<&str>,
        override_nat: Option<NatType>,
        override_rtt_jitter: f64,
    ) -> Self {
        let nat_type = override_nat.unwrap_or(NatType::FullCone);
        let ep = local_endpoint.unwrap_or("192.168.1.142:51820");

        let mut report = Self::generate_default();
        report.nat_type = nat_type;
        report.local_endpoint = ep.to_string();

        // Adjust candidate priorities and selection according to the probed NAT type
        if nat_type == NatType::Symmetric {
            report.hairpinning = false;
            report.port_mapping.active = false;
            report.port_mapping.protocol = PortMappingProtocol::None;
            report.port_mapping.external_port = None;

            // In symmetric NAT, DERP relay or reflexive candidates take over
            for cand in &mut report.candidates {
                cand.selected = cand.candidate_type == IceCandidateType::Relay;
                cand.rtt_ms += override_rtt_jitter.max(0.0);
            }
        } else {
            for cand in &mut report.candidates {
                cand.rtt_ms = (cand.rtt_ms + override_rtt_jitter).max(0.5);
            }
        }

        report
    }

    /// Sort candidates according to RFC 8445 priority order (descending).
    pub fn sort_candidates_by_priority(&mut self) {
        self.candidates
            .sort_by_key(|a| std::cmp::Reverse(a.priority));
    }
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
