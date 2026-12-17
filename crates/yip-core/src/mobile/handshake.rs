#![deny(unsafe_code)]

//! `yipd`-compatible PQNoise IK wire handshake for mobile clients (#52, #74).
//!
//! Wire framing matches `yip/bin/yipd/src/handshake.rs` and `wire_glue.rs`:
//! - `[0u8] || msg1` — `HandshakeInit` (Noise-IK + ML-KEM Flight 1; payload = `[TAI64N (12 B) || cert]`)
//! - `[1u8] || msg2` — `HandshakeResp` (Noise-IK Flight 2; payload = optional `cert`)
//! - `[2u8] || wire_frame` — `Data` (`yip-wire` header-protected + SipHash-authenticated AEAD frame)
//! - `[5u8] || frag_hdr || chunk` — `HandshakeFrag` (for flights exceeding 1400 B MTU)

use std::time::{SystemTime, UNIX_EPOCH};

use crate::errors::YipError;
use crate::mobile::session::YipWireSession;
use yip_crypto::{Handshake, PqKemAlgorithm};
use yip_wire::fragment::chunk_handshake_datagram;

/// Maximum unfragmented handshake datagram size before chunking via `HandshakeFrag`.
pub const MAX_HANDSHAKE_DATAGRAM_LEN: usize = 1400;

/// Length of the TAI64N anti-replay timestamp label prefixed to msg1's payload.
pub const TAI64N_LEN: usize = 12;

/// Maximum length of a membership cert carried inside msg1's Noise payload.
pub const MAX_INIT_CERT_LEN: usize = 2048;

/// 1-byte wire discriminant matching `yipd`'s `PacketType`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YipPacketType {
    HandshakeInit = 0,
    HandshakeResp = 1,
    Data = 2,
    Control = 3,
    Gossip = 4,
    HandshakeFrag = 5,
    EncryptedControl = 6,
}

impl YipPacketType {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::HandshakeInit),
            1 => Some(Self::HandshakeResp),
            2 => Some(Self::Data),
            3 => Some(Self::Control),
            4 => Some(Self::Gossip),
            5 => Some(Self::HandshakeFrag),
            6 => Some(Self::EncryptedControl),
            _ => None,
        }
    }
}

/// Derive `yip-wire`'s `(auth_key, hp_key)` from the Noise channel binding hash.
/// Byte-identical to `yipd`'s `wire_glue::derive_wire_keys`.
pub fn derive_wire_keys(channel_binding: &[u8; 32]) -> ([u8; 16], [u8; 16]) {
    let mut auth = [0u8; 16];
    let mut hp = [0u8; 16];
    let a = blake3::derive_key("yip wire auth", channel_binding);
    let h = blake3::derive_key("yip wire hp", channel_binding);
    auth.copy_from_slice(&a[..16]);
    hp.copy_from_slice(&h[..16]);
    (auth, hp)
}

/// Derive the 64-bit `conn_tag` from `(auth_key, hp_key)`, byte-identical to
/// `yipd`'s `conn_tag_from_keys` (`u64::from_be_bytes(auth_key[..8])`).
pub fn conn_tag_from_keys(auth_key: &[u8; 16], _hp_key: &[u8; 16]) -> u64 {
    u64::from_be_bytes([
        auth_key[0],
        auth_key[1],
        auth_key[2],
        auth_key[3],
        auth_key[4],
        auth_key[5],
        auth_key[6],
        auth_key[7],
    ])
}

/// Current wall-clock timestamp encoded as a 12-byte TAI64N label (8-byte BE secs + 4-byte BE nanos).
pub fn now_tai64n() -> [u8; TAI64N_LEN] {
    now_tai64n_minus(0)
}

/// Wall-clock TAI64N timestamp minus `sub_secs` (clamped at TAI64 epoch `1 << 62`),
/// used for the responder's anti-replay `boot_floor_ts`.
pub fn now_tai64n_minus(sub_secs: u64) -> [u8; TAI64N_LEN] {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let min_secs = 1u64 << 62;
    let raw_secs = min_secs.saturating_add(dur.as_secs());
    let (secs, nanos) = if raw_secs.saturating_sub(sub_secs) < min_secs {
        (min_secs, 0u32)
    } else {
        (raw_secs - sub_secs, dur.subsec_nanos())
    };
    let mut out = [0u8; TAI64N_LEN];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&nanos.to_be_bytes());
    out
}

/// Frame the msg1 Noise application payload as `[TAI64N (12 B) || cert]`.
pub fn frame_init_payload(cert: &[u8]) -> Result<Vec<u8>, YipError> {
    if cert.len() > MAX_INIT_CERT_LEN {
        return Err(YipError::Crypto(format!(
            "initiator cert payload too large ({} > {MAX_INIT_CERT_LEN})",
            cert.len()
        )));
    }
    let mut out = Vec::with_capacity(TAI64N_LEN + cert.len());
    out.extend_from_slice(&now_tai64n());
    out.extend_from_slice(cert);
    Ok(out)
}

/// Split a received msg1 Noise application payload into `(tai64n_label, cert_bytes)`.
pub fn parse_init_payload(payload: &[u8]) -> Option<([u8; TAI64N_LEN], &[u8])> {
    let ts: [u8; TAI64N_LEN] = payload.get(..TAI64N_LEN)?.try_into().ok()?;
    Some((ts, &payload[TAI64N_LEN..]))
}

/// Fragment a handshake datagram into `HandshakeFrag` chunks if it exceeds `MAX_HANDSHAKE_DATAGRAM_LEN`.
pub fn maybe_chunk_handshake(pkt: Vec<u8>, msg_id: u32) -> Vec<Vec<u8>> {
    if pkt.len() > MAX_HANDSHAKE_DATAGRAM_LEN {
        chunk_handshake_datagram(&pkt, MAX_HANDSHAKE_DATAGRAM_LEN, msg_id)
    } else {
        vec![pkt]
    }
}

/// Result of completing the responder side of a PQNoise IK handshake.
pub struct ResponderHandshakeOutcome {
    pub session: YipWireSession,
    pub response_datagrams: Vec<Vec<u8>>,
    pub remote_static_pub: [u8; 32],
    pub peer_tai64n: [u8; TAI64N_LEN],
    pub peer_cert_bytes: Vec<u8>,
}

/// In-flight initiator PQNoise IK handshake awaiting `[HandshakeResp] || msg2`.
pub struct WireHandshake {
    handshake: Handshake,
    pub peer_static_pub: [u8; 32],
}

impl std::fmt::Debug for WireHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireHandshake")
            .field("algorithm", &self.handshake.algorithm())
            .finish_non_exhaustive()
    }
}

impl WireHandshake {
    /// Start an initiator PQNoise IK handshake toward `peer_static_pub` using `peer_pq_ek`.
    ///
    /// Returns `(pending_handshake, datagrams_to_send)` where `datagrams_to_send` is either
    /// a single `[HandshakeInit] || msg1` datagram or `HandshakeFrag` chunks when > 1400 B.
    pub fn start_initiator(
        local_priv: &[u8; 32],
        peer_static_pub: &[u8; 32],
        peer_pq_ek: &[u8],
        own_cert_bytes: &[u8],
        msg_id: u32,
    ) -> Result<(Self, Vec<Vec<u8>>), YipError> {
        let mut handshake =
            Handshake::initiator_with_remote_pq_ek(local_priv, peer_static_pub, peer_pq_ek)
                .map_err(|e| YipError::Crypto(format!("PQNoise initiator init failed: {e}")))?;
        let payload = frame_init_payload(own_cert_bytes)?;
        let msg1 = handshake
            .write_message(&payload)
            .map_err(|e| YipError::Crypto(format!("PQNoise write msg1 failed: {e}")))?;

        let mut init_pkt = Vec::with_capacity(1 + msg1.len());
        init_pkt.push(YipPacketType::HandshakeInit as u8);
        init_pkt.extend_from_slice(&msg1);

        let datagrams = maybe_chunk_handshake(init_pkt, msg_id);
        Ok((
            Self {
                handshake,
                peer_static_pub: *peer_static_pub,
            },
            datagrams,
        ))
    }

    /// Consume `[HandshakeResp] || msg2` and produce the established [`YipWireSession`]
    /// along with the responder's application payload (optional cert bytes).
    ///
    /// On error, returns `(self, YipError)` so the caller can keep the in-flight handshake
    /// intact against spoofed/corrupted responses (preventing off-path DoS).
    pub fn complete_initiator(
        mut self,
        resp_pkt: &[u8],
    ) -> Result<(YipWireSession, Vec<u8>), (Self, YipError)> {
        if resp_pkt.len() < 1 + yip_crypto::FLIGHT_2_BASE_LEN
            || resp_pkt[0] != YipPacketType::HandshakeResp as u8
        {
            return Err((
                self,
                YipError::Crypto("expected valid HandshakeResp packet".to_string()),
            ));
        }
        let resp_payload = match self.handshake.read_message(&resp_pkt[1..]) {
            Ok(p) => p,
            Err(e) => {
                return Err((
                    self,
                    YipError::Crypto(format!("PQNoise read msg2 failed: {e}")),
                ));
            }
        };
        match YipWireSession::from_yip_handshake(self.handshake) {
            Ok(session) => Ok((session, resp_payload)),
            Err(e) => {
                // Handshake was consumed by into_session; cannot recover, return dummy error
                // via panic-free path (into_session only fails if handshake wasn't finished,
                // which cannot happen after read_message succeeded).
                unreachable!("into_session after read_message failed: {e}")
            }
        }
    }

    /// Infer the KEM parameter set from a `HandshakeInit` flight length and complete
    /// the responder side in a single step.
    pub fn respond(
        local_priv: &[u8; 32],
        init_pkt: &[u8],
        own_cert_bytes: &[u8],
        msg_id: u32,
    ) -> Result<ResponderHandshakeOutcome, YipError> {
        if init_pkt.is_empty() || init_pkt[0] != YipPacketType::HandshakeInit as u8 {
            return Err(YipError::Crypto(
                "expected HandshakeInit packet".to_string(),
            ));
        }
        let msg_len = init_pkt.len() - 1;
        let kem = if msg_len >= 1664 {
            PqKemAlgorithm::MlKem1024
        } else if msg_len >= 1184 {
            PqKemAlgorithm::MlKem768
        } else if msg_len >= 864 {
            PqKemAlgorithm::MlKem512
        } else {
            PqKemAlgorithm::MlKem768
        };
        Self::respond_with_kem(local_priv, init_pkt, own_cert_bytes, kem, msg_id)
    }

    /// Complete the responder side with an explicit [`PqKemAlgorithm`].
    pub fn respond_with_kem(
        local_priv: &[u8; 32],
        init_pkt: &[u8],
        own_cert_bytes: &[u8],
        kem: PqKemAlgorithm,
        msg_id: u32,
    ) -> Result<ResponderHandshakeOutcome, YipError> {
        if init_pkt.is_empty() || init_pkt[0] != YipPacketType::HandshakeInit as u8 {
            return Err(YipError::Crypto(
                "expected HandshakeInit packet".to_string(),
            ));
        }
        let mut handshake = Handshake::responder_with_kem(local_priv, kem)
            .map_err(|e| YipError::Crypto(format!("PQNoise responder init failed: {e}")))?;
        let init_payload = handshake
            .read_message(&init_pkt[1..])
            .map_err(|e| YipError::Crypto(format!("PQNoise read msg1 failed: {e}")))?;
        let (peer_tai64n, peer_cert_slice) =
            parse_init_payload(&init_payload).ok_or_else(|| {
                YipError::Crypto("HandshakeInit payload missing TAI64N timestamp".to_string())
            })?;
        let peer_cert_bytes = peer_cert_slice.to_vec();

        let remote_static_pub = handshake
            .remote_static()
            .ok_or_else(|| YipError::Crypto("responder missing remote static key".to_string()))?;

        let msg2 = handshake
            .write_message(own_cert_bytes)
            .map_err(|e| YipError::Crypto(format!("PQNoise write msg2 failed: {e}")))?;
        let mut resp_pkt = Vec::with_capacity(1 + msg2.len());
        resp_pkt.push(YipPacketType::HandshakeResp as u8);
        resp_pkt.extend_from_slice(&msg2);
        let response_datagrams = maybe_chunk_handshake(resp_pkt, msg_id);

        let session = YipWireSession::from_yip_handshake(handshake)?;
        Ok(ResponderHandshakeOutcome {
            session,
            response_datagrams,
            remote_static_pub,
            peer_tai64n,
            peer_cert_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yip_crypto::{derive_pq_keypair, generate_keypair};
    use yip_wire::fragment::HandshakeReassembler;

    #[test]
    fn wire_handshake_roundtrip_and_yipd_data_exchange() {
        let init_kp = generate_keypair();
        let resp_kp = generate_keypair();
        let (resp_pq_ek, _) = derive_pq_keypair(&resp_kp.private, PqKemAlgorithm::MlKem768);

        let (pending, init_dgs) = WireHandshake::start_initiator(
            &init_kp.private,
            &resp_kp.public,
            resp_pq_ek.as_bytes(),
            b"init-cert",
            42,
        )
        .expect("start initiator");
        assert!(format!("{pending:?}").contains("WireHandshake"));
        assert_eq!(init_dgs.len(), 1);
        assert_eq!(init_dgs[0][0], YipPacketType::HandshakeInit as u8);

        let outcome = WireHandshake::respond(&resp_kp.private, &init_dgs[0], b"resp-cert", 43)
            .expect("responder complete");
        assert_eq!(outcome.remote_static_pub, init_kp.public);
        assert_eq!(outcome.peer_cert_bytes, b"init-cert");
        assert_eq!(outcome.response_datagrams.len(), 1);
        assert_eq!(
            outcome.response_datagrams[0][0],
            YipPacketType::HandshakeResp as u8
        );

        let (mut init_sess, resp_cert) = pending
            .complete_initiator(&outcome.response_datagrams[0])
            .expect("initiator complete");
        assert_eq!(resp_cert, b"resp-cert");

        let mut resp_sess = outcome.session;
        assert_eq!(init_sess.conn_tag, resp_sess.conn_tag);

        let pkt = init_sess
            .seal_yipd_data(b"hello yipd wire")
            .expect("seal yipd data");
        assert_eq!(pkt[0], YipPacketType::Data as u8);
        let opened = resp_sess.open_yipd_data(&pkt).expect("open yipd data");
        assert_eq!(opened, b"hello yipd wire");
        // Replay rejected
        assert!(resp_sess.open_yipd_data(&pkt).is_err());

        let reply = resp_sess.seal_yipd_data(b"pong yipd").expect("seal reply");
        assert_eq!(init_sess.open_yipd_data(&reply).unwrap(), b"pong yipd");

        // Verify conn_tag matches yipd's conn_tag_from_keys(auth_key, hp_key) formula
        let auth_key = [0x11u8; 16];
        let hp_key = [0x22u8; 16];
        assert_eq!(
            conn_tag_from_keys(&auth_key, &hp_key),
            u64::from_be_bytes([0x11; 8])
        );
    }

    #[test]
    fn wire_handshake_mlkem1024_fragmentation_and_reassembly() {
        let init_kp = generate_keypair();
        let resp_kp = generate_keypair();
        let (resp_pq_ek, _) = derive_pq_keypair(&resp_kp.private, PqKemAlgorithm::MlKem1024);

        let (pending, init_frags) = WireHandshake::start_initiator(
            &init_kp.private,
            &resp_kp.public,
            resp_pq_ek.as_bytes(),
            &[0xAB; 256],
            99,
        )
        .expect("start ML-KEM-1024 initiator");
        assert!(
            init_frags.len() >= 2,
            "ML-KEM-1024 + cert must fragment over 1400 B MTU"
        );
        assert!(init_frags
            .iter()
            .all(|f| f[0] == YipPacketType::HandshakeFrag as u8));

        let mut reassembler = HandshakeReassembler::new();
        let mut assembled = None;
        for frag in &init_frags {
            if let Ok(Some(full)) = reassembler.process_datagram(frag) {
                assembled = Some(full);
            }
        }
        let full_init = assembled.expect("reassembled ML-KEM-1024 init");
        let outcome = WireHandshake::respond(&resp_kp.private, &full_init, b"", 100)
            .expect("respond to reassembled ML-KEM-1024");
        assert_eq!(outcome.peer_cert_bytes, vec![0xAB; 256]);

        let (mut init_sess, _) = pending
            .complete_initiator(&outcome.response_datagrams[0])
            .expect("complete initiator");
        let mut resp_sess = outcome.session;
        let dg = init_sess.seal_yipd_data(b"pq-1024").unwrap();
        assert_eq!(resp_sess.open_yipd_data(&dg).unwrap(), b"pq-1024");
    }

    #[test]
    fn packet_type_and_error_paths() {
        for b in 0..=6u8 {
            assert!(YipPacketType::from_byte(b).is_some());
        }
        assert!(YipPacketType::from_byte(255).is_none());
        assert!(frame_init_payload(&vec![0u8; MAX_INIT_CERT_LEN + 1]).is_err());
        assert!(parse_init_payload(&[0u8; 5]).is_none());

        let kp = generate_keypair();
        assert!(WireHandshake::respond(&kp.private, &[], b"", 1).is_err());
        assert!(WireHandshake::respond(&kp.private, &[9u8; 20], b"", 1).is_err());
    }
}
