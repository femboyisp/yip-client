#![deny(unsafe_code)]

//! Mobile tunnel abstraction, packet channel, and runtime components.

pub mod channel;
pub mod engine;
pub mod ffi_c;
pub mod ffi_jni;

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
    yip_mobile_tunnel_create, yip_mobile_tunnel_destroy, yip_mobile_tunnel_feed_packet,
    yip_mobile_tunnel_free_string, yip_mobile_tunnel_get_stats, yip_mobile_tunnel_poll_inbound,
    yip_mobile_tunnel_start, yip_mobile_tunnel_stop, YipMobileHandle, YipMobileTunnelWrapper,
    DEFAULT_IOS_MTU,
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
