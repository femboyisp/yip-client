#![forbid(unsafe_code)]

//! Mobile rendezvous client bindings backed by the published `yip-rendezvous` crate.

use ed25519_dalek::{Signer, SigningKey};
use std::net::SocketAddr;
use yip_membership::record::{record_signing_body, sign as sign_record};
use yip_membership::{Cert, Record, RootSet};

pub use yip_rendezvous::{
    decode, derive_node_id, encode, sign_reg_v2, Message as RendezvousMessage, NodeId,
    REG_TRANSPORT_UDP, RENDEZVOUS_NODE_ID_CONTEXT_V2,
};

/// Verified v2 device identity and CA trust anchors for signed rendezvous registration.
#[derive(Debug, Clone)]
pub struct SignedRendezvousIdentity {
    pub node_id: NodeId,
    pub cert: Cert,
    pub member_sign_private: [u8; 32],
    pub ca_pubkeys: Vec<[u8; 32]>,
    pub verified_roots: Vec<([u8; 32], SocketAddr)>,
}

fn decode_hex_vec(hex_str: &str) -> Result<Vec<u8>, String> {
    let trimmed = hex_str.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err(format!("Invalid hex string length: {}", trimmed.len()));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| "Invalid UTF-8 in hex string")?;
        let byte = u8::from_str_radix(pair, 16)
            .map_err(|e| format!("Invalid hex byte at offset {}: {e}", i * 2))?;
        out.push(byte);
    }
    Ok(out)
}

/// Parse a v2 ticket's member certificate, record-signing private key, and CA trust anchors.
pub fn parse_signed_identity(
    cert_hex: &str,
    member_sign_private_hex: &str,
    ca_public_hex: &str,
) -> Result<SignedRendezvousIdentity, String> {
    parse_signed_identity_with_roots(cert_hex, member_sign_private_hex, ca_public_hex, "")
}

/// Parse a v2 ticket's member certificate, record-signing private key, CA public key(s),
/// and optional signed [`RootSet`] (`roots_hex`) verified against the pinned CA anchor(s) (#83).
pub fn parse_signed_identity_with_roots(
    cert_hex: &str,
    member_sign_private_hex: &str,
    ca_public_hex: &str,
    roots_hex: &str,
) -> Result<SignedRendezvousIdentity, String> {
    let cert_bytes = decode_hex_vec(cert_hex)?;
    let cert =
        Cert::decode(&cert_bytes).ok_or_else(|| "Invalid member cert encoding".to_string())?;
    let member_sign_private: [u8; 32] = decode_hex_bytes(member_sign_private_hex)?;

    let signing_key = SigningKey::from_bytes(&member_sign_private);
    if signing_key.verifying_key().to_bytes() != cert.member_sign_pubkey {
        return Err("member_sign_private does not match cert.member_sign_pubkey".to_string());
    }

    let mut ca_pubkeys = Vec::new();
    for entry in ca_public_hex.split(',') {
        let trimmed = entry.trim();
        if !trimmed.is_empty() {
            let pk = decode_hex_bytes::<32>(trimmed)?;
            if !ca_pubkeys.contains(&pk) {
                ca_pubkeys.push(pk);
            }
        }
    }

    let mut verified_roots = Vec::new();
    if !roots_hex.trim().is_empty() {
        if ca_pubkeys.is_empty() {
            return Err("roots provided without ca_public trust anchor".to_string());
        }
        let roots_bytes = decode_hex_vec(roots_hex)?;
        let rootset = RootSet::decode(&roots_bytes)
            .ok_or_else(|| "Invalid RootSet encoding in roots".to_string())?;
        if !rootset.verify_rootset(&ca_pubkeys) {
            return Err("RootSet signature failed verification against ca_public".to_string());
        }
        verified_roots = rootset.roots;
    }

    let node_id = derive_node_id(&cert.member_pubkey);
    Ok(SignedRendezvousIdentity {
        node_id,
        cert,
        member_sign_private,
        ca_pubkeys,
        verified_roots,
    })
}

/// Build the signed registration that answers a relay's UDP `RegChallenge`:
/// our record with the given sequence number, and a proof bound to that relay
/// and challenge.
pub fn build_register_signed(
    identity: &SignedRendezvousIdentity,
    endpoints: Vec<SocketAddr>,
    seq: u64,
    relay_id: &[u8; 32],
    nonce: &[u8; 16],
) -> RendezvousMessage {
    let mut record = Record {
        node_id: identity.node_id,
        cert: identity.cert.clone(),
        endpoints,
        seq,
        tags: Vec::new(),
        sig: [0u8; 64],
    };
    let body = record_signing_body(&record);
    record.sig = sign_record(&body, &identity.member_sign_private);
    let reg_sig = sign_reg_v2(
        &identity.member_sign_private,
        relay_id,
        REG_TRANSPORT_UDP,
        nonce,
        &identity.node_id,
        seq,
    );
    RendezvousMessage::RegisterSignedV2 {
        record: Box::new(record),
        relay_id: *relay_id,
        transport: REG_TRANSPORT_UDP,
        nonce: *nonce,
        reg_sig,
    }
}

/// Verify a peer's `Record` against the trusted CA public keys and network ID.
pub fn verify_peer_record(
    record: &Record,
    ca_pubkeys: &[[u8; 32]],
    network_id: &[u8; 16],
    now_secs: u64,
) -> bool {
    if ca_pubkeys.is_empty() {
        return false;
    }
    record.verify(ca_pubkeys, network_id, now_secs, 300).is_ok()
}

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

    #[test]
    fn test_signed_rendezvous_identity_and_register_signed() {
        use yip_membership::cert::cert_signing_body;

        let ca_priv = [0x11u8; 32];
        let ca_pub = SigningKey::from_bytes(&ca_priv).verifying_key().to_bytes();
        let member_pub = [0x22u8; 32];
        let member_sign_priv = [0x33u8; 32];
        let member_sign_pub = SigningKey::from_bytes(&member_sign_priv)
            .verifying_key()
            .to_bytes();
        let network_id = [0x44u8; 16];
        let now_secs = 1_700_000_000u64;

        let mut cert = Cert {
            version: 1,
            member_pubkey: member_pub,
            member_sign_pubkey: member_sign_pub,
            network_id,
            not_before: now_secs - 60,
            not_after: now_secs + 3600,
            tags: Vec::new(),
            ca_sig: [0u8; 64],
        };
        let cert_body = cert_signing_body(&cert);
        cert.ca_sig = SigningKey::from_bytes(&ca_priv).sign(&cert_body).to_bytes();

        let mut cert_bytes = Vec::new();
        cert.encode(&mut cert_bytes);
        let cert_hex = encode_hex_lower(&cert_bytes);
        let sign_priv_hex = encode_hex_lower(&member_sign_priv);
        let ca_pub_hex = encode_hex_lower(&ca_pub);

        let identity = parse_signed_identity(&cert_hex, &sign_priv_hex, &ca_pub_hex)
            .expect("parse signed identity");
        assert_eq!(identity.node_id, derive_node_id(&member_pub));

        // Mismatched signing key must be rejected
        let wrong_priv_hex = encode_hex_lower(&[0x99u8; 32]);
        assert!(parse_signed_identity(&cert_hex, &wrong_priv_hex, &ca_pub_hex).is_err());

        let msg = build_register_signed(
            &identity,
            vec!["127.0.0.1:4444".parse().unwrap()],
            1_700_000_000_000,
            &[0x77; 32],
            &[0x88; 16],
        );
        let mut wire = Vec::new();
        encode(&msg, &mut wire);
        let decoded = decode(&wire).expect("decode RegisterSignedV2");
        match decoded {
            RendezvousMessage::RegisterSignedV2 {
                mut record,
                relay_id,
                transport,
                nonce,
                reg_sig,
            } => {
                assert_eq!((relay_id, nonce), ([0x77; 32], [0x88; 16]));
                let proof_ok = |relay_id: &[u8; 32], nonce: &[u8; 16]| {
                    yip_rendezvous::verify_reg_v2(
                        &member_sign_pub,
                        relay_id,
                        transport,
                        nonce,
                        &record.node_id,
                        record.seq,
                        &reg_sig,
                    )
                };
                assert!(proof_ok(&relay_id, &nonce));
                assert!(!proof_ok(&[0x78; 32], &nonce), "bound to the relay");
                assert!(!proof_ok(&relay_id, &[0x89; 16]), "bound to the challenge");
                assert!(verify_peer_record(
                    &record,
                    &identity.ca_pubkeys,
                    &network_id,
                    now_secs
                ));
                // Wrong CA key, wrong network, empty roots, or tampered seq must fail
                assert!(!verify_peer_record(
                    &record,
                    &[[0x55u8; 32]],
                    &network_id,
                    now_secs
                ));
                assert!(!verify_peer_record(
                    &record,
                    &identity.ca_pubkeys,
                    &[0x66u8; 16],
                    now_secs
                ));
                assert!(!verify_peer_record(&record, &[], &network_id, now_secs));
                record.seq += 1;
                assert!(!verify_peer_record(
                    &record,
                    &identity.ca_pubkeys,
                    &network_id,
                    now_secs
                ));
            }
            other => panic!("expected RegisterSignedV2, got {other:?}"),
        }

        // Valid signed RootSet verifies against ca_public and populates verified_roots.
        let root_ep: SocketAddr = "198.51.100.10:4444".parse().unwrap();
        let mut rootset = RootSet {
            version: 1,
            roots: vec![([0x33u8; 32], root_ep)],
            ca_sig: [0u8; 64],
            pq_keys: Default::default(),
        };
        let rs_body = yip_membership::cert::rootset_signing_body(&rootset);
        rootset.ca_sig = SigningKey::from_bytes(&ca_priv).sign(&rs_body).to_bytes();
        let mut rs_bytes = Vec::new();
        rootset.encode(&mut rs_bytes);
        let rs_hex = encode_hex_lower(&rs_bytes);

        let id_with_roots =
            parse_signed_identity_with_roots(&cert_hex, &sign_priv_hex, &ca_pub_hex, &rs_hex)
                .expect("valid RootSet must verify");
        assert_eq!(id_with_roots.verified_roots, vec![([0x33u8; 32], root_ep)]);

        // Roots without ca_public must fail closed.
        assert!(parse_signed_identity_with_roots(&cert_hex, &sign_priv_hex, "", &rs_hex).is_err());

        // Tampered RootSet signature must fail closed.
        let mut bad_rs = rootset.clone();
        bad_rs.ca_sig[0] ^= 0xff;
        let mut bad_rs_bytes = Vec::new();
        bad_rs.encode(&mut bad_rs_bytes);
        assert!(parse_signed_identity_with_roots(
            &cert_hex,
            &sign_priv_hex,
            &ca_pub_hex,
            &encode_hex_lower(&bad_rs_bytes)
        )
        .is_err());
    }
}
