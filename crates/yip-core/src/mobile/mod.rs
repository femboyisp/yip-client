#![deny(unsafe_code)]

//! Mobile tunnel abstraction, packet channel, and runtime components.

pub mod channel;
pub mod engine;
pub mod ffi_jni;

pub use channel::{
    EgressProtector, FdPacketChannel, MockPacketChannel, MockPacketController, PacketChannel,
    SocketProtectCallback,
};
pub use engine::{
    decode_packet, encode_packet, MobilePeer, MobileStats, MobileTunnelEngine, MobileTunnelHandle,
    PacketHeader, PACKET_TYPE_CONTROL, PACKET_TYPE_DATA, PACKET_TYPE_DECOY, PACKET_TYPE_GOSSIP,
    PACKET_TYPE_HANDSHAKE_INIT, PACKET_TYPE_HANDSHAKE_RESP,
};

/// Mobile VPN configuration payload passed from platform service into YIP core.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobileConfig {
    pub overlay_ipv6: String,
    pub route_mode: String,
    pub mtu: u16,
    pub keepalive_interval_secs: u64,
    pub excluded_apps: Vec<String>,
}

impl Default for MobileConfig {
    fn default() -> Self {
        Self {
            overlay_ipv6: "fd00:7969:70::1".to_string(),
            route_mode: "vpn".to_string(),
            mtu: 1420,
            keepalive_interval_secs: 25,
            excluded_apps: Vec::new(),
        }
    }
}
