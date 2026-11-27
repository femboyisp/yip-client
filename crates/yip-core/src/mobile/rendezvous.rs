#![forbid(unsafe_code)]

//! Wire-compatible `yip-rendezvous` v2 client protocol codec for mobile nodes.
//!
//! Matches `yip-rendezvous/src/proto.rs` tags and byte layout so iOS and Android
//! clients can register, discover peers, and exchange relay frames via `yip-rendezvous`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const RENDEZVOUS_NODE_ID_CONTEXT_V2: &str = "yip-v2-rendezvous-node-id";

pub type NodeId = [u8; 16];

/// Derive a 16-byte rendezvous node ID from a 32-byte public key.
pub fn derive_node_id(public_key: &[u8; 32]) -> NodeId {
    let digest = blake3::derive_key(RENDEZVOUS_NODE_ID_CONTEXT_V2, public_key);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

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

#[repr(u8)]
enum Tag {
    Register = 0,
    Lookup = 1,
    PeerInfo = 2,
    NotFound = 3,
    PunchHint = 4,
    RelaySend = 5,
    RelayDeliver = 6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RendezvousMessage {
    Register {
        node: NodeId,
        counter: u64,
    },
    Lookup {
        node: NodeId,
    },
    PeerInfo {
        node: NodeId,
        reflexive: SocketAddr,
    },
    NotFound {
        node: NodeId,
    },
    PunchHint {
        node: NodeId,
        reflexive: SocketAddr,
    },
    RelaySend {
        src: NodeId,
        dst: NodeId,
        payload: Vec<u8>,
    },
    RelayDeliver {
        src: NodeId,
        payload: Vec<u8>,
    },
}

fn put_addr(out: &mut Vec<u8>, addr: &SocketAddr) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

fn take_addr(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    let (&fam, rest) = buf.split_first()?;
    let (ip, used): (IpAddr, usize) = match fam {
        4 => {
            let o: [u8; 4] = rest.get(..4)?.try_into().ok()?;
            (IpAddr::V4(Ipv4Addr::from(o)), 4)
        }
        6 => {
            let o: [u8; 16] = rest.get(..16)?.try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(o)), 16)
        }
        _ => return None,
    };
    let port_bytes: [u8; 2] = rest.get(used..used + 2)?.try_into().ok()?;
    let port = u16::from_be_bytes(port_bytes);
    Some((SocketAddr::new(ip, port), 1 + used + 2))
}

/// Serialize a `RendezvousMessage` into wire bytes.
pub fn encode(msg: &RendezvousMessage, out: &mut Vec<u8>) {
    match msg {
        RendezvousMessage::Register { node, counter } => {
            out.push(Tag::Register as u8);
            out.extend_from_slice(node);
            out.extend_from_slice(&counter.to_be_bytes());
        }
        RendezvousMessage::Lookup { node } => {
            out.push(Tag::Lookup as u8);
            out.extend_from_slice(node);
        }
        RendezvousMessage::PeerInfo { node, reflexive } => {
            out.push(Tag::PeerInfo as u8);
            out.extend_from_slice(node);
            put_addr(out, reflexive);
            out.push(0); // no record
        }
        RendezvousMessage::NotFound { node } => {
            out.push(Tag::NotFound as u8);
            out.extend_from_slice(node);
        }
        RendezvousMessage::PunchHint { node, reflexive } => {
            out.push(Tag::PunchHint as u8);
            out.extend_from_slice(node);
            put_addr(out, reflexive);
        }
        RendezvousMessage::RelaySend { src, dst, payload } => {
            out.push(Tag::RelaySend as u8);
            out.extend_from_slice(src);
            out.extend_from_slice(dst);
            let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&payload[..usize::from(len)]);
        }
        RendezvousMessage::RelayDeliver { src, payload } => {
            out.push(Tag::RelayDeliver as u8);
            out.extend_from_slice(src);
            let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&payload[..usize::from(len)]);
        }
    }
}

/// Decode a `RendezvousMessage` from wire bytes.
pub fn decode(buf: &[u8]) -> Option<RendezvousMessage> {
    let (&tag, rest) = buf.split_first()?;
    match tag {
        x if x == Tag::Register as u8 => {
            if rest.len() != 24 {
                return None;
            }
            let node: NodeId = rest[..16].try_into().ok()?;
            let counter = u64::from_be_bytes(rest[16..24].try_into().ok()?);
            Some(RendezvousMessage::Register { node, counter })
        }
        x if x == Tag::Lookup as u8 => {
            if rest.len() != 16 {
                return None;
            }
            let node: NodeId = rest.try_into().ok()?;
            Some(RendezvousMessage::Lookup { node })
        }
        x if x == Tag::PeerInfo as u8 => {
            let node: NodeId = rest.get(..16)?.try_into().ok()?;
            let (reflexive, _) = take_addr(rest.get(16..)?)?;
            Some(RendezvousMessage::PeerInfo { node, reflexive })
        }
        x if x == Tag::NotFound as u8 => {
            if rest.len() != 16 {
                return None;
            }
            let node: NodeId = rest.try_into().ok()?;
            Some(RendezvousMessage::NotFound { node })
        }
        x if x == Tag::PunchHint as u8 => {
            let node: NodeId = rest.get(..16)?.try_into().ok()?;
            let (reflexive, used) = take_addr(rest.get(16..)?)?;
            if rest.len() != 16 + used {
                return None;
            }
            Some(RendezvousMessage::PunchHint { node, reflexive })
        }
        x if x == Tag::RelaySend as u8 => {
            let src: NodeId = rest.get(..16)?.try_into().ok()?;
            let dst: NodeId = rest.get(16..32)?.try_into().ok()?;
            let len = usize::from(u16::from_be_bytes(rest.get(32..34)?.try_into().ok()?));
            let payload = rest.get(34..34 + len)?.to_vec();
            if rest.len() != 34 + len {
                return None;
            }
            Some(RendezvousMessage::RelaySend { src, dst, payload })
        }
        x if x == Tag::RelayDeliver as u8 => {
            let src: NodeId = rest.get(..16)?.try_into().ok()?;
            let len = usize::from(u16::from_be_bytes(rest.get(16..18)?.try_into().ok()?));
            let payload = rest.get(18..18 + len)?.to_vec();
            if rest.len() != 18 + len {
                return None;
            }
            Some(RendezvousMessage::RelayDeliver { src, payload })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_register_round_trip() {
        let (_, node) = derive_mobile_identity("my-mesh", "fd00::1");
        let msg = RendezvousMessage::Register { node, counter: 42 };
        let mut buf = Vec::new();
        encode(&msg, &mut buf);
        assert_eq!(buf.len(), 25);
        assert_eq!(decode(&buf), Some(msg));
    }

    #[test]
    fn test_peer_info_and_relay_round_trip() {
        let node = [7u8; 16];
        let addr: SocketAddr = "94.156.238.77:4444".parse().unwrap();
        let msg = RendezvousMessage::PeerInfo {
            node,
            reflexive: addr,
        };
        let mut buf = Vec::new();
        encode(&msg, &mut buf);
        assert_eq!(decode(&buf), Some(msg));

        let relay = RendezvousMessage::RelayDeliver {
            src: [3u8; 16],
            payload: vec![1, 2, 3, 4],
        };
        let mut rbuf = Vec::new();
        encode(&relay, &mut rbuf);
        assert_eq!(decode(&rbuf), Some(relay));
    }

    #[test]
    fn test_all_variants_ipv6_and_invalid_decode() {
        let node = [0xabu8; 16];
        let src = [0x11u8; 16];
        let dst = [0x22u8; 16];
        let addr_v6: SocketAddr = "[2001:db8::1]:4444".parse().unwrap();

        let messages = vec![
            RendezvousMessage::Lookup { node },
            RendezvousMessage::NotFound { node },
            RendezvousMessage::PunchHint {
                node,
                reflexive: addr_v6,
            },
            RendezvousMessage::PeerInfo {
                node,
                reflexive: addr_v6,
            },
            RendezvousMessage::RelaySend {
                src,
                dst,
                payload: vec![9, 8, 7],
            },
        ];

        for msg in messages {
            let mut buf = Vec::new();
            encode(&msg, &mut buf);
            assert_eq!(decode(&buf), Some(msg));
        }

        // Invalid / truncated inputs
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[99]), None);
        assert_eq!(decode(&[0, 1, 2]), None); // truncated Register
        assert_eq!(decode(&[1, 1, 2]), None); // truncated Lookup
        assert_eq!(decode(&[3, 1, 2]), None); // truncated NotFound
        assert_eq!(decode(&[2, 0, 0]), None); // truncated PeerInfo
        assert_eq!(decode(&[4, 0, 0]), None); // truncated PunchHint
        assert_eq!(decode(&[5, 0, 0]), None); // truncated RelaySend
        assert_eq!(decode(&[6, 0, 0]), None); // truncated RelayDeliver
        assert_eq!(take_addr(&[99, 0, 0, 0, 0, 0, 0]), None); // invalid address family
    }
}
