#![forbid(unsafe_code)]

//! Mobile rendezvous client bindings backed by the published `yip-rendezvous` crate.

use ed25519_dalek::{Signer, SigningKey};

pub use yip_rendezvous::{
    decode, derive_node_id, encode, Message as RendezvousMessage, NodeId,
    RENDEZVOUS_NODE_ID_CONTEXT_V2,
};

fn decode_hex_bytes<const N: usize>(hex_str: &str) -> Result<[u8; N], String> {
    let trimmed = hex_str.trim();
    if trimmed.len() != N * 2 {
        return Err(format!(
            "Expected {} hex characters, got {}",
            N * 2,
            trimmed.len()
        ));
    }
    let mut out = [0u8; N];
    for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| "Invalid UTF-8 in hex string")?;
        out[i] = u8::from_str_radix(pair, 16)
            .map_err(|e| format!("Invalid hex byte at offset {}: {e}", i * 2))?;
    }
    Ok(out)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Sign an arbitrary UTF-8 message with a 32-byte hex-encoded Ed25519 private key,
/// returning a 128-character lowercase hex signature.
pub fn sign_ed25519_hex(member_sign_private_hex: &str, message: &[u8]) -> Result<String, String> {
    let key_bytes: [u8; 32] = decode_hex_bytes(member_sign_private_hex)?;
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let sig = signing_key.sign(message);
    Ok(encode_hex_lower(&sig.to_bytes()))
}

/// Sign a `POST /api/mesh/peers/register` payload according to the `yip-www` v2 contract.
pub fn sign_cloud_peer_register(
    network_id: &str,
    node_id: &str,
    overlay_ipv6: &str,
    timestamp_ms: u64,
    member_sign_private_hex: &str,
) -> Result<String, String> {
    let msg = format!(
        "yip-peer-register:{}:{}:{}:{}",
        network_id.trim(),
        node_id.trim(),
        overlay_ipv6.trim(),
        timestamp_ms
    );
    sign_ed25519_hex(member_sign_private_hex, msg.as_bytes())
}

/// Build the signed JSON request body for `POST /api/mesh/peers/register`.
pub fn build_cloud_peer_register_body(
    network_id: &str,
    node_id: &str,
    overlay_ipv6: &str,
    cert_hex: &str,
    timestamp_ms: u64,
    member_sign_private_hex: &str,
) -> Result<String, String> {
    let net = network_id.trim();
    let nid = node_id.trim();
    let ip = overlay_ipv6.trim();
    let cert = cert_hex.trim();
    if cert.is_empty() {
        return Err("Missing member cert hex".to_string());
    }
    let signature = sign_cloud_peer_register(net, nid, ip, timestamp_ms, member_sign_private_hex)?;
    Ok(serde_json::json!({
        "network_id": net,
        "node_id": nid,
        "overlay_ipv6": ip,
        "cert": cert,
        "timestamp_ms": timestamp_ms,
        "signature": signature,
    })
    .to_string())
}

/// Sign a `GET /api/mesh/peers` request according to the `yip-www` v2 contract.
pub fn sign_cloud_peer_list(
    network_id: &str,
    timestamp_ms: u64,
    member_sign_private_hex: &str,
) -> Result<String, String> {
    let msg = format!("yip-peer-list:{}:{}", network_id.trim(), timestamp_ms);
    sign_ed25519_hex(member_sign_private_hex, msg.as_bytes())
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

    #[test]
    fn test_signed_cloud_peer_register_and_list() {
        use ed25519_dalek::{Signature, Verifier};

        let secret_bytes = [0x42u8; 32];
        let signing_key = SigningKey::from_bytes(&secret_bytes);
        let verifying_key = signing_key.verifying_key();
        let priv_hex = encode_hex_lower(&secret_bytes);

        let body_str = build_cloud_peer_register_body(
            " 0123456789abcdef0123456789abcdef ",
            " node-1 ",
            " fd00:7969:70::42 ",
            "deadbeef",
            1733446493000,
            &priv_hex,
        )
        .expect("build signed register body");
        let body: serde_json::Value = serde_json::from_str(&body_str).unwrap();
        assert_eq!(body["network_id"], "0123456789abcdef0123456789abcdef");
        assert_eq!(body["node_id"], "node-1");
        assert_eq!(body["overlay_ipv6"], "fd00:7969:70::42");
        assert_eq!(body["cert"], "deadbeef");
        assert_eq!(body["timestamp_ms"], 1733446493000u64);

        let sig_hex = body["signature"].as_str().unwrap();
        let sig_bytes: [u8; 64] = decode_hex_bytes(sig_hex).unwrap();
        let sig = Signature::from_bytes(&sig_bytes);
        let expected_msg = b"yip-peer-register:0123456789abcdef0123456789abcdef:node-1:fd00:7969:70::42:1733446493000";
        verifying_key
            .verify(expected_msg, &sig)
            .expect("register signature must verify");

        let list_sig_hex = sign_cloud_peer_list(
            " 0123456789abcdef0123456789abcdef ",
            1733446493000,
            &priv_hex,
        )
        .expect("sign list query");
        let list_sig_bytes: [u8; 64] = decode_hex_bytes(&list_sig_hex).unwrap();
        let list_sig = Signature::from_bytes(&list_sig_bytes);
        let expected_list_msg = b"yip-peer-list:0123456789abcdef0123456789abcdef:1733446493000";
        verifying_key
            .verify(expected_list_msg, &list_sig)
            .expect("list signature must verify");

        // Error cases
        assert!(build_cloud_peer_register_body("net", "node", "ip", "", 1, &priv_hex).is_err());
        assert!(sign_cloud_peer_list("net", 1, "abcd").is_err());
    }
}
