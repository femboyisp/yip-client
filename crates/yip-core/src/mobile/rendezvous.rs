#![forbid(unsafe_code)]

//! Mobile rendezvous client bindings backed by the published `yip-rendezvous` crate.

pub use yip_rendezvous::{
    decode, derive_node_id, encode, Message as RendezvousMessage, NodeId,
    RENDEZVOUS_NODE_ID_CONTEXT_V2,
};

/// Derive a deterministic mobile identity `(public_key, node_id)` from network and overlay IP.
pub fn derive_mobile_identity(network_id: &str, overlay_ipv6: &str) -> ([u8; 32], NodeId) {
    let mut seed_input = Vec::with_capacity(network_id.len() + overlay_ipv6.len() + 1);
    seed_input.extend_from_slice(network_id.as_bytes());
    seed_input.push(b':');
    seed_input.extend_from_slice(overlay_ipv6.as_bytes());
    let pubkey = blake3::derive_key("yip-v2-mobile-identity", &seed_input);
    let node_id = derive_node_id(&pubkey);
    (pubkey, node_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn test_register_round_trip() {
        let (_, node) = derive_mobile_identity("sandbox-mesh", "fd00:7969:70::42");
        let msg = RendezvousMessage::Register { node, counter: 7 };
        let mut buf = Vec::new();
        encode(&msg, &mut buf);
        assert_eq!(decode(&buf), Some(msg));
    }

    #[test]
    fn test_peer_info_and_relay_round_trip() {
        let node = [0x11; 16];
        let addr: SocketAddr = "94.156.238.77:4444".parse().unwrap();
        let info = RendezvousMessage::PeerInfo {
            node,
            reflexive: addr,
            record: None,
        };
        let mut buf = Vec::new();
        encode(&info, &mut buf);
        assert_eq!(decode(&buf), Some(info));
    }
}
