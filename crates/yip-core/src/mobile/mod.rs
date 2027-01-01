#![deny(unsafe_code)]

//! Mobile tunnel abstraction, packet channel, and runtime components.

pub mod backup;
pub mod channel;
pub mod ctrl;
pub mod engine;
pub mod ffi_c;
pub mod ffi_jni;
mod handles;
pub mod handshake;
pub mod obf;
pub mod proxy;
pub mod relay_set;
pub mod rendezvous;
pub mod routing;
pub mod session;

pub use channel::{
    BufferPacketChannel, BufferPacketController, EgressProtector, FdPacketChannel,
    MockPacketChannel, MockPacketController, PacketChannel, SocketProtectCallback,
};
pub use engine::{
    decode_packet, encode_packet, MobilePeer, MobileStats, MobileTunnelEngine, MobileTunnelHandle,
    PacketHeader, PACKET_TYPE_CONTROL, PACKET_TYPE_DATA, PACKET_TYPE_DECOY, PACKET_TYPE_GOSSIP,
    PACKET_TYPE_HANDSHAKE_INIT, PACKET_TYPE_HANDSHAKE_RESP,
};
pub use ffi_c::{
    yip_mobile_build_peer_register_body, yip_mobile_is_proxy_running, yip_mobile_key_backup,
    yip_mobile_start_proxy, yip_mobile_stop_proxy, yip_mobile_tunnel_create,
    yip_mobile_tunnel_destroy, yip_mobile_tunnel_feed_packet, yip_mobile_tunnel_free_string,
    yip_mobile_tunnel_get_stats, yip_mobile_tunnel_poll_inbound, yip_mobile_tunnel_start,
    yip_mobile_tunnel_stop, YipMobileHandle, YipMobileTunnelWrapper, DEFAULT_IOS_MTU,
};
pub use proxy::{ProxyStats, UserSpaceProxy, DEFAULT_PROXY_PORT};

/// Mobile VPN configuration payload passed from platform service into YIP core.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobileConfig {
    pub overlay_ipv6: String,
    pub route_mode: String,
    pub mtu: u16,
    pub keepalive_interval_secs: u64,
    pub excluded_apps: Vec<String>,
    #[serde(default)]
    pub crypto_workers: usize,
    #[serde(default)]
    pub network_id: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub ca_public: String,
    #[serde(default)]
    pub cert: String,
    #[serde(default)]
    pub roots: String,
    #[serde(default)]
    pub local_private: String,
    /// Hex-encoded 64-byte ML-KEM seed, as yipd's `local_pq_seed`. Empty for a
    /// device enrolled before it had one.
    #[serde(default)]
    pub local_pq_seed: String,
    /// Optional hex-encoded 32-byte X25519 public key (used to derive `NodeId`
    /// matching `yip-ctrl` peers when no CA cert is present).
    #[serde(default)]
    pub local_public: String,
    #[serde(default)]
    pub member_sign_private: String,
    #[serde(default)]
    pub obf_psk: String,
    /// `yip-ctrl` coordination server URL (e.g. `http://ctrl.example.com:8080`).
    #[serde(default)]
    pub control_url: String,
    /// Mesh ID returned by `yip-ctrl` enrollment.
    #[serde(default)]
    pub control_mesh_id: String,
    /// Node ID returned by `yip-ctrl` enrollment.
    #[serde(default)]
    pub control_node_id: String,
    /// Hex-encoded 32-byte Ed25519 signing seed generated on-device for `YipSig` auth.
    #[serde(default)]
    pub control_sign_private: String,
    /// Ordered relay URIs (`[primary, secondary, ...]`) assigned by `yip-ctrl` (#89).
    #[serde(default)]
    pub relays: Vec<String>,
    /// CIDRs explicitly included in the tunnel when `route_mode` is `SplitTunnel` (#88).
    #[serde(default)]
    pub split_include_cidrs: Vec<String>,
    /// CIDRs explicitly excluded (bypassed) from the tunnel (#88).
    #[serde(default)]
    pub split_exclude_cidrs: Vec<String>,
    /// Explicit exit-gateway UDP endpoint (`host:port` or `[ipv6]:port`) for `ExitNode` mode (#63).
    #[serde(default)]
    pub exit_gateway_endpoint: String,
    /// Hex-encoded 32-byte X25519 static public key of the exit gateway (#63).
    #[serde(default)]
    pub exit_gateway_public_key: String,
    /// Hex-encoded ML-KEM-768 encapsulation key of the exit gateway (#63).
    #[serde(default)]
    pub exit_gateway_pq_public_key: String,
    /// Sanitized DNS-label device name for mesh identity & DNS (#64).
    #[serde(default)]
    pub device_name: String,
    /// Per-network opt-in mesh mDNS discovery toggle (off by default, #64).
    #[serde(default)]
    pub mdns_enabled: bool,
}

impl Default for MobileConfig {
    fn default() -> Self {
        Self {
            overlay_ipv6: "fd00:7969:70::1".to_string(),
            route_mode: "MeshOnly".to_string(),
            mtu: 1420,
            keepalive_interval_secs: 25,
            excluded_apps: Vec::new(),
            crypto_workers: 0,
            network_id: String::new(),
            endpoint: String::new(),
            ca_public: String::new(),
            cert: String::new(),
            roots: String::new(),
            local_private: String::new(),
            local_pq_seed: String::new(),
            local_public: String::new(),
            member_sign_private: String::new(),
            obf_psk: String::new(),
            control_url: String::new(),
            control_mesh_id: String::new(),
            control_node_id: String::new(),
            control_sign_private: String::new(),
            relays: Vec::new(),
            split_include_cidrs: Vec::new(),
            split_exclude_cidrs: Vec::new(),
            exit_gateway_endpoint: String::new(),
            exit_gateway_public_key: String::new(),
            exit_gateway_pq_public_key: String::new(),
            device_name: String::new(),
            mdns_enabled: false,
        }
    }
}

impl MobileConfig {
    /// Returns true when an explicit cert-authenticated exit gateway (endpoint + static X25519
    /// public key + ML-KEM encapsulation key) is configured (#63).
    pub fn has_explicit_exit_gateway(&self) -> bool {
        !self.exit_gateway_endpoint.trim().is_empty()
            && !self.exit_gateway_public_key.trim().is_empty()
            && !self.exit_gateway_pq_public_key.trim().is_empty()
    }

    /// Returns true when any explicit exit-gateway field is populated (including partial configs
    /// that must reach engine validation and fail closed).
    pub fn has_any_exit_gateway_field(&self) -> bool {
        !self.exit_gateway_endpoint.trim().is_empty()
            || !self.exit_gateway_public_key.trim().is_empty()
            || !self.exit_gateway_pq_public_key.trim().is_empty()
    }

    /// Coerces exit (full tunnel) routing to `MeshOnly` when neither an explicit exit gateway
    /// nor a `yip-ctrl` netmap (`control_url`) is configured, preventing traffic from being
    /// blackholed while still allowing netmap-sourced exit gateways and fail-closed validation
    /// of partial explicit exit-gateway configs (#63).
    pub fn without_exit_mode(mut self) -> Self {
        if engine::is_exit_node_mode(&self.route_mode)
            && !self.has_any_exit_gateway_field()
            && self.control_url.trim().is_empty()
        {
            self.route_mode = "MeshOnly".to_string();
        }
        self
    }
}

impl std::fmt::Debug for MobileConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MobileConfig")
            .field("overlay_ipv6", &self.overlay_ipv6)
            .field("route_mode", &self.route_mode)
            .field("mtu", &self.mtu)
            .field("keepalive_interval_secs", &self.keepalive_interval_secs)
            .field("network_id", &self.network_id)
            .field("endpoint", &self.endpoint)
            .field("control_url", &self.control_url)
            .field("control_mesh_id", &self.control_mesh_id)
            .field("control_node_id", &self.control_node_id)
            .field("relays", &self.relays)
            .field("local_private", &"<redacted>")
            .field("local_pq_seed", &"<redacted>")
            .field("member_sign_private", &"<redacted>")
            .field("obf_psk", &"<redacted>")
            .field("control_sign_private", &"<redacted>")
            .finish()
    }
}

/// Parsed representation of an invitation or network ticket.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NetworkTicket {
    #[serde(default = "default_ticket_version")]
    pub v: u32,
    pub name: String,
    pub network_id: String,
    #[serde(default = "default_ticket_route_mode")]
    pub route_mode: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub seeds: Option<Vec<String>>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub overlay_ipv6: Option<String>,
    #[serde(default)]
    pub ca_public: Option<String>,
    #[serde(default)]
    pub cert: Option<String>,
    #[serde(default)]
    pub roots: Option<String>,
    #[serde(default)]
    pub local_private: Option<String>,
    #[serde(default)]
    pub local_pq_seed: Option<String>,
    #[serde(default)]
    pub member_sign_private: Option<String>,
    #[serde(default)]
    pub obf_psk: Option<String>,
    /// `yip-ctrl` URL for key-free enrollment tickets (#75).
    #[serde(default)]
    pub control_url: Option<String>,
    /// One-time or multi-use enrollment ticket for `POST /v1/enroll` (#75).
    #[serde(default)]
    pub control_ticket: Option<String>,
    /// Explicit exit-gateway UDP endpoint (`host:port` or `[ipv6]:port`) (#63).
    #[serde(default, alias = "exit_gateway")]
    pub exit_gateway_endpoint: Option<String>,
    /// Hex-encoded 32-byte X25519 static public key of the exit gateway (#63).
    #[serde(default)]
    pub exit_gateway_public_key: Option<String>,
    /// Hex-encoded ML-KEM-768 encapsulation key of the exit gateway (#63).
    #[serde(default)]
    pub exit_gateway_pq_public_key: Option<String>,
}

impl std::fmt::Debug for NetworkTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkTicket")
            .field("v", &self.v)
            .field("name", &self.name)
            .field("network_id", &self.network_id)
            .field("route_mode", &self.route_mode)
            .field("endpoint", &self.endpoint)
            .field("control_url", &self.control_url)
            .field(
                "control_ticket",
                &self.control_ticket.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "local_private",
                &self.local_private.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "local_pq_seed",
                &self.local_pq_seed.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "member_sign_private",
                &self.member_sign_private.as_ref().map(|_| "<redacted>"),
            )
            .field("obf_psk", &self.obf_psk.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

fn default_ticket_version() -> u32 {
    1
}

fn default_ticket_route_mode() -> String {
    "MeshOnly".to_string()
}

/// Refuse a ticket JSON object that names a field twice: parsers disagree on
/// which copy wins (serde rejects duplicates of its own fields, but ignores
/// unknown ones). Checks the top level; nested structs are checked by serde.
fn reject_duplicate_keys(json: &str) -> Result<(), String> {
    struct Keys;
    impl<'de> serde::de::Visitor<'de> for Keys {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut seen = std::collections::HashSet::new();
            while let Some(k) = map.next_key::<String>()? {
                if !seen.insert(k.clone()) {
                    return Err(serde::de::Error::custom(format!("duplicate field `{k}`")));
                }
                map.next_value::<serde::de::IgnoredAny>()?;
            }
            Ok(())
        }
    }
    let mut de = serde_json::Deserializer::from_str(json);
    serde::Deserializer::deserialize_map(&mut de, Keys)
        .map_err(|e| format!("Invalid ticket JSON: {e}"))
}

/// Whether `id` is a network ID a ticket may carry: 1 to 64 characters,
/// ASCII letters, digits, `.`, `_` and `-`, starting with a letter or digit.
/// yip's own IDs are 32 hex digits; control-plane names such as
/// `sandbox-mesh` fit too. Whitespace, look-alike letters or anything else
/// is refused, so a ticket cannot dodge the "same network" check.
pub fn is_valid_network_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Parses a raw ticket string, `yip://` URI, or Base64 payload into a validated JSON Profile string.
pub fn parse_mobile_ticket(ticket_str: &str) -> Result<String, String> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;

    let cleaned = ticket_str.trim();
    if cleaned.is_empty() {
        return Err("Invitation ticket is empty".to_string());
    }

    let decode_b64 = |b64: &str| -> Result<String, String> {
        let b64_clean = b64.trim();
        let bytes = URL_SAFE_NO_PAD
            .decode(b64_clean)
            .or_else(|_| URL_SAFE.decode(b64_clean))
            .or_else(|_| STANDARD.decode(b64_clean))
            .map_err(|e| format!("Invalid Base64 ticket payload: {e}"))?;
        String::from_utf8(bytes).map_err(|e| format!("Invalid UTF-8 in decoded ticket: {e}"))
    };

    let json_str = if cleaned.starts_with("yip://") {
        if let Ok(parsed_url) = url::Url::parse(cleaned) {
            let mut ticket_param = None;
            let mut name_param = None;
            let mut net_param = None;
            let mut mode_param = None;
            let mut endpoint_param = None;
            let mut ip_param = None;
            let mut ctrl_url_param = None;
            let mut ctrl_ticket_param = None;
            let mut exit_gw_ep_param = None;
            let mut exit_gw_pk_param = None;
            let mut exit_gw_pq_param = None;

            // A parameter given twice (under any of its names) is refused:
            // which copy wins would differ between parsers.
            let mut seen = std::collections::HashSet::new();
            for (k, v) in parsed_url.query_pairs() {
                let key = k.to_ascii_lowercase();
                let canonical = match key.as_str() {
                    "net" | "network_id" | "networkid" => "net",
                    "mode" | "route_mode" | "routemode" => "mode",
                    "ctrl" | "control_url" => "ctrl",
                    "control_ticket" | "enroll_ticket" => "control_ticket",
                    "exit_gateway" | "exit_gateway_endpoint" => "exit_gateway",
                    "exit_gateway_public_key" | "exit_gateway_pk" => "exit_gateway_pk",
                    "exit_gateway_pq_public_key" | "exit_gateway_pq" => "exit_gateway_pq",
                    "ip" | "overlay_ipv6" | "overlay_ip" | "overlayip" => "ip",
                    other => other,
                };
                if !seen.insert(canonical.to_string()) {
                    return Err(format!("Duplicate parameter '{canonical}' in yip:// link"));
                }
                match key.as_str() {
                    "ticket" => ticket_param = Some(v.to_string()),
                    "name" => name_param = Some(v.to_string()),
                    "net" | "network_id" | "networkid" => net_param = Some(v.to_string()),
                    "mode" | "route_mode" | "routemode" => mode_param = Some(v.to_string()),
                    "endpoint" => endpoint_param = Some(v.to_string()),
                    "ctrl" | "control_url" => ctrl_url_param = Some(v.to_string()),
                    "control_ticket" | "enroll_ticket" => ctrl_ticket_param = Some(v.to_string()),
                    "exit_gateway" | "exit_gateway_endpoint" => {
                        exit_gw_ep_param = Some(v.to_string())
                    }
                    "exit_gateway_public_key" | "exit_gateway_pk" => {
                        exit_gw_pk_param = Some(v.to_string())
                    }
                    "exit_gateway_pq_public_key" | "exit_gateway_pq" => {
                        exit_gw_pq_param = Some(v.to_string())
                    }
                    "ip" | "overlay_ipv6" | "overlay_ip" | "overlayip" => {
                        ip_param = Some(v.to_string())
                    }
                    _ => {}
                }
            }

            let ticket_json = if let Some(t) = ticket_param {
                if let Ok(b64_json) = decode_b64(&t) {
                    if serde_json::from_str::<serde_json::Value>(&b64_json).is_ok() {
                        Some(b64_json)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(j) = ticket_json {
                j
            } else if let Some(net) = net_param {
                let name = name_param.unwrap_or_else(|| net.clone());
                let mode = mode_param.unwrap_or_else(|| "MeshOnly".to_string());
                let ticket = NetworkTicket {
                    v: 1,
                    name,
                    network_id: net,
                    route_mode: mode,
                    endpoint: endpoint_param,
                    seeds: None,
                    created_at: None,
                    overlay_ipv6: ip_param,
                    ca_public: None,
                    cert: None,
                    roots: None,
                    local_private: None,
                    local_pq_seed: None,
                    member_sign_private: None,
                    obf_psk: None,
                    control_url: ctrl_url_param,
                    control_ticket: ctrl_ticket_param,
                    exit_gateway_endpoint: exit_gw_ep_param,
                    exit_gateway_public_key: exit_gw_pk_param,
                    exit_gateway_pq_public_key: exit_gw_pq_param,
                };
                serde_json::to_string(&ticket)
                    .map_err(|e| format!("Failed to serialize parsed ticket: {e}"))?
            } else {
                return Err("Missing ticket or network parameters in yip:// link".to_string());
            }
        } else {
            return Err("Malformed yip:// invitation link".to_string());
        }
    } else if cleaned.starts_with('{') {
        cleaned.to_string()
    } else {
        decode_b64(cleaned)?
    };

    reject_duplicate_keys(&json_str)?;

    // If it is already a full Profile, return it or validate and re-serialize
    if let Ok(profile) = serde_json::from_str::<crate::profile::Profile>(&json_str) {
        if profile.name.trim().is_empty() {
            return Err("Profile missing valid name".to_string());
        }
        if profile.network_id.trim().is_empty() {
            return Err("Profile missing valid network_id".to_string());
        }
        if !is_valid_network_id(&profile.network_id) {
            return Err(
                "Invalid network ID: use 1 to 64 letters, digits, '.', '_' or '-', starting with a letter or digit".to_string(),
            );
        }
        return serde_json::to_string(&profile)
            .map_err(|e| format!("Failed to serialize profile: {e}"));
    }

    // Otherwise parse as NetworkTicket
    let ticket: NetworkTicket =
        serde_json::from_str(&json_str).map_err(|e| format!("Failed to parse ticket JSON: {e}"))?;

    if ticket.name.trim().is_empty() {
        return Err("Ticket is missing valid network name".to_string());
    }
    if ticket.network_id.trim().is_empty() {
        return Err("Ticket is missing valid network ID".to_string());
    }
    if !is_valid_network_id(&ticket.network_id) {
        return Err("Invalid network ID: use 1 to 64 letters, digits, '.', '_' or '-', starting with a letter or digit".to_string());
    }

    let route_mode = match ticket.route_mode.as_str() {
        "FullExitNode" | "ExitNode" => crate::profile::RouteMode::ExitNode,
        "SplitTunnel" => crate::profile::RouteMode::SplitTunnel,
        _ => crate::profile::RouteMode::MeshOnly,
    };

    let mut profile = crate::profile::Profile::new(ticket.name, ticket.network_id, route_mode);
    if let Some(ep) = ticket.endpoint {
        if !ep.trim().is_empty() {
            profile.endpoint = Some(ep.trim().to_string());
        }
    }
    if let Some(ip) = ticket.overlay_ipv6 {
        if !ip.trim().is_empty() {
            profile.assigned_ip = Some(ip.trim().to_string());
        }
    }
    let trim_opt = |opt: Option<String>| -> Option<String> {
        opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };
    profile.ca_root_pubkey = trim_opt(ticket.ca_public);
    profile.member_cert_hex = trim_opt(ticket.cert);
    profile.roots_hex = trim_opt(ticket.roots);
    profile.local_private_hex = trim_opt(ticket.local_private);
    profile.local_pq_seed_hex = trim_opt(ticket.local_pq_seed);
    profile.member_sign_private_hex = trim_opt(ticket.member_sign_private);
    profile.obf_psk_hex = trim_opt(ticket.obf_psk);
    profile.control_url = trim_opt(ticket.control_url);
    profile.control_ticket = trim_opt(ticket.control_ticket);
    profile.exit_gateway_endpoint = trim_opt(ticket.exit_gateway_endpoint);
    profile.exit_gateway_public_key = trim_opt(ticket.exit_gateway_public_key);
    profile.exit_gateway_pq_public_key = trim_opt(ticket.exit_gateway_pq_public_key);

    serde_json::to_string(&profile).map_err(|e| format!("Failed to serialize profile: {e}"))
}
