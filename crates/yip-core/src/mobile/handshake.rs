#![deny(unsafe_code)]

//! `yipd`-compatible PQNoise IK wire handshake for mobile clients (#52, #74).
//!
//! Wire framing matches yip 0.3.0's `bin/yipd/src/handshake.rs` and `wire_glue.rs`:
//! - `[0u8] || msg1 || mac1` — `HandshakeInit` (Noise-IK + ML-KEM Flight 1;
//!   payload = `[form (1 B) || TAI64N (12 B) || cert]`)
//! - `[1u8] || msg2` — `HandshakeResp` (Noise-IK Flight 2; payload = optional `cert`,
//!   then optional fields)
//! - `[2u8] || wire_frame` — `Data` (`yip-wire` header-protected + SipHash-authenticated AEAD frame)
//! - `[3u8] || counter (8 B BE) || sealed control frame` — `Control` (path and MTU checks)
//! - `[5u8] || frag_hdr || chunk` — `HandshakeFrag` (for flights exceeding 1400 B MTU)
//! - `[10u8] || cookie || tag` — `HandshakeCookie`, a responder's request to repeat the Init
//! - `[11u8] || cookie || msg1 || mac1` — `HandshakeInitCookie`, an Init that does

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::errors::YipError;
use crate::mobile::session::YipWireSession;
use yip_crypto::cookie::{reply_tag_ok, Cookie, Mac1Key};
use yip_crypto::{CryptoError, Handshake, PqKemAlgorithm};
use yip_wire::cookie::{
    encode_init_with_cookie, msg1_ephemeral, split_mac1, CookieReply, MAC1_LEN,
};
use yip_wire::fragment::chunk_handshake_datagram;

/// Maximum unfragmented handshake datagram size before chunking via `HandshakeFrag`.
pub const MAX_HANDSHAKE_DATAGRAM_LEN: usize = 1400;

/// Length of the TAI64N anti-replay timestamp label prefixed to msg1's payload.
pub const TAI64N_LEN: usize = 12;

/// Maximum length of a membership cert carried inside msg1's Noise payload.
pub const MAX_INIT_CERT_LEN: usize = 2048;

/// Form byte that leads the msg1 payload of a plain Init: `form || ts || cert`.
const INIT_FORM_PLAIN: u8 = 0;
/// Form byte of an Init that echoes a cookie: `form || ts || cookie || cert`.
const INIT_FORM_COOKIE: u8 = 1;

/// Most times one handshake attempt rebuilds its Init for a cookie.
const MAX_COOKIE_REBUILDS: usize = 3;
/// Most times one handshake attempt rebuilds its Init with a new timestamp.
const MAX_INIT_REFRESHES: usize = 4;
/// Replies that do not open which one handshake reads per second. Anyone can
/// send them, and each costs a DH or two for every version of the Init.
const MAX_REFUSALS_PER_SEC: u32 = 64;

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
    HandshakeCookie = 10,
    HandshakeInitCookie = 11,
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
            10 => Some(Self::HandshakeCookie),
            11 => Some(Self::HandshakeInitCookie),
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

/// Derive the wire codec's `(auth_key, hp_key)` for one direction of a session
/// from that direction's first data key. Byte-identical to `yipd`'s
/// `wire_glue::derive_direction_keys`.
pub fn derive_direction_keys(
    auth_key: &[u8; 16],
    hp_key: &[u8; 16],
    data_key: &[u8; 32],
) -> ([u8; 16], [u8; 16]) {
    let derive = |context: &str, key: &[u8; 16]| {
        let mut kdf = blake3::Hasher::new_derive_key(context);
        kdf.update(key);
        kdf.update(data_key);
        let mut out = [0u8; 16];
        kdf.finalize_xof().fill(&mut out);
        out
    };
    (
        derive("yip v1 wire auth, one direction", auth_key),
        derive("yip v1 wire hp, one direction", hp_key),
    )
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

/// Frame the msg1 Noise application payload as `[form || TAI64N (12 B) || cert]`,
/// with `cookie` before the cert in an Init that echoes one.
///
/// The form byte says inside the encrypted payload which kind of Init it is:
/// the outer packet type is not authenticated.
pub fn frame_init_payload(cookie: Option<&Cookie>, cert: &[u8]) -> Result<Vec<u8>, YipError> {
    if cert.len() > MAX_INIT_CERT_LEN {
        return Err(YipError::Crypto(format!(
            "initiator cert payload too large ({} > {MAX_INIT_CERT_LEN})",
            cert.len()
        )));
    }
    let cookie = cookie.map(|c| c.as_slice());
    let mut out = Vec::with_capacity(1 + TAI64N_LEN + cookie.map_or(0, <[u8]>::len) + cert.len());
    out.push(if cookie.is_some() {
        INIT_FORM_COOKIE
    } else {
        INIT_FORM_PLAIN
    });
    out.extend_from_slice(&now_tai64n());
    out.extend_from_slice(cookie.unwrap_or_default());
    out.extend_from_slice(cert);
    Ok(out)
}

/// Split a plain Init's msg1 payload into `(tai64n_label, cert_bytes)`.
/// `None` if it does not start with the plain form byte or is too short.
pub fn parse_init_payload(payload: &[u8]) -> Option<([u8; TAI64N_LEN], &[u8])> {
    let (&form, rest) = payload.split_first()?;
    if form != INIT_FORM_PLAIN {
        return None;
    }
    let ts: [u8; TAI64N_LEN] = rest.get(..TAI64N_LEN)?.try_into().ok()?;
    Some((ts, &rest[TAI64N_LEN..]))
}

/// The responder's cert in a msg2 payload. Fields may follow it (yipd adds the
/// address it saw the Init come from); this client has no use for them.
/// A payload that does not start with a whole cert is returned whole, for the
/// cert check to judge.
fn resp_payload_cert(payload: &[u8]) -> &[u8] {
    match yip_membership::Cert::decode_prefix(payload) {
        Some((_, used)) => &payload[..used],
        None => payload,
    }
}

/// Whether an Init ends in a `mac1` for the responder whose key is `key`.
/// Checked before anything is spent on it.
pub fn init_mac1_ok(key: &Mac1Key, init_pkt: &[u8]) -> bool {
    key.check(init_pkt)
}

/// The initiator's ephemeral key in a plain Init. It is the same in every
/// version of the Init of one attempt, so it names the attempt.
pub fn init_ephemeral(init_pkt: &[u8]) -> Option<[u8; 32]> {
    init_pkt.get(1..33)?.try_into().ok()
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

/// This node's static keys, as a handshake responder needs them.
#[derive(Clone, Copy)]
pub struct LocalStatic<'a> {
    pub private: &'a [u8; 32],
    /// ML-KEM seed (`local_pq_seed`). `None` for a device enrolled before it
    /// had one: its cert or controller entry publishes the key derived from
    /// `private`, so that is the one it must keep answering with.
    pub pq_seed: Option<&'a [u8; 64]>,
}

/// In-flight initiator PQNoise IK handshake awaiting `[HandshakeResp] || msg2`.
pub struct WireHandshake {
    handshake: Handshake,
    pub peer_static_pub: [u8; 32],
    /// The cert each version of the Init carries.
    own_cert: Vec<u8>,
    /// Our ephemeral key, the same in every version of the Init.
    init_eph: [u8; 32],
    /// The versions this one was rebuilt from, oldest first: an answer to an
    /// earlier Init can still arrive.
    priors: Vec<Handshake>,
    /// How many of `priors` are timestamp refreshes, not cookie rebuilds.
    refreshes: usize,
    /// The last cookie the responder sent.
    cookie: Option<Cookie>,
    /// When the current second of refused replies began, and how many it had.
    refusals: Option<(Instant, u32)>,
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
    /// a single `[HandshakeInit] || msg1 || mac1` datagram or `HandshakeFrag` chunks when > 1400 B.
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
        let payload = frame_init_payload(None, own_cert_bytes)?;
        let msg1 = handshake
            .write_message(&payload)
            .map_err(|e| YipError::Crypto(format!("PQNoise write msg1 failed: {e}")))?;
        let init_eph = msg1_ephemeral(&msg1)
            .ok_or_else(|| YipError::Crypto("PQNoise msg1 too short".to_string()))?;

        let state = Self {
            handshake,
            peer_static_pub: *peer_static_pub,
            own_cert: own_cert_bytes.to_vec(),
            init_eph,
            priors: Vec::new(),
            refreshes: 0,
            cookie: None,
            refusals: None,
        };
        let datagrams = state.init_datagrams(&msg1, msg_id);
        Ok((state, datagrams))
    }

    /// `msg1` as the datagrams to send: with the cookie if there is one, then `mac1`.
    fn init_datagrams(&self, msg1: &[u8], msg_id: u32) -> Vec<Vec<u8>> {
        let mut pkt = match &self.cookie {
            Some(c) => encode_init_with_cookie(c, msg1),
            None => {
                let mut p = Vec::with_capacity(1 + msg1.len() + MAC1_LEN);
                p.push(YipPacketType::HandshakeInit as u8);
                p.extend_from_slice(msg1);
                p
            }
        };
        let mac1 = Mac1Key::new(&self.peer_static_pub).tag(&pkt);
        pkt.extend_from_slice(&mac1);
        maybe_chunk_handshake(pkt, msg_id)
    }

    /// Rebuild the Init around the same ephemeral key with a new timestamp and
    /// the current cookie, keeping the current handshake as a prior.
    fn rebuild(&mut self, msg_id: u32) -> Option<Vec<Vec<u8>>> {
        let payload = frame_init_payload(self.cookie.as_ref(), &self.own_cert).ok()?;
        let (next, msg1) = self.handshake.rebuild_initiation(&payload).ok()?;
        self.priors
            .push(std::mem::replace(&mut self.handshake, next));
        Some(self.init_datagrams(&msg1, msg_id))
    }

    /// Answer a responder's `HandshakeCookie`: the datagrams to send (and
    /// resend) in place of the Init so far. `None` if the reply is not for
    /// this Init, or too many were answered already.
    pub fn answer_cookie(&mut self, reply_pkt: &[u8], msg_id: u32) -> Option<Vec<Vec<u8>>> {
        let reply = CookieReply::decode(reply_pkt)?;
        if !reply_tag_ok(
            &self.peer_static_pub,
            &self.init_eph,
            &reply.cookie,
            &reply.tag,
        ) || self.priors.len() - self.refreshes >= MAX_COOKIE_REBUILDS
        {
            return None;
        }
        self.cookie = Some(reply.cookie);
        self.rebuild(msg_id)
    }

    /// Give an unanswered Init a new timestamp: a responder that started after
    /// the Init was made refuses the old one. `None` after too many.
    pub fn refresh_init(&mut self, msg_id: u32) -> Option<Vec<Vec<u8>>> {
        if self.refreshes >= MAX_INIT_REFRESHES {
            return None;
        }
        let dgs = self.rebuild(msg_id)?;
        self.refreshes += 1;
        Some(dgs)
    }

    /// The latest Init first, then the ones it was rebuilt from, newest first.
    /// The one that `msg2` answers becomes the handshake.
    fn read_latest_or_prior(&mut self, msg2: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut last = match self.handshake.read_message(msg2) {
            Ok(payload) => return Ok(payload),
            Err(e) => e,
        };
        for prior in self.priors.iter_mut().rev() {
            match prior.read_message(msg2) {
                Ok(payload) => {
                    std::mem::swap(&mut self.handshake, prior);
                    return Ok(payload);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Whether one more reply may be read this second.
    fn may_read_reply(&mut self) -> bool {
        match self.refusals {
            Some((since, n)) if since.elapsed() < Duration::from_secs(1) => {
                n < MAX_REFUSALS_PER_SEC
            }
            _ => {
                self.refusals = Some((Instant::now(), 0));
                true
            }
        }
    }

    /// Consume `[HandshakeResp] || msg2` and produce the established [`YipWireSession`]
    /// along with the responder's cert bytes (empty without membership).
    ///
    /// On error, returns `(self, YipError)` so the caller can keep the in-flight handshake
    /// intact against spoofed/corrupted responses (preventing off-path DoS).
    // The error hands the whole handshake back to the caller, which keeps it.
    #[allow(clippy::result_large_err)]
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
        if !self.may_read_reply() {
            return Err((
                self,
                YipError::Crypto("too many replies that do not open".to_string()),
            ));
        }
        let resp_payload = match self.read_latest_or_prior(&resp_pkt[1..]) {
            Ok(p) => p,
            Err(e) => {
                if let Some((_, n)) = &mut self.refusals {
                    *n += 1;
                }
                return Err((
                    self,
                    YipError::Crypto(format!("PQNoise read msg2 failed: {e}")),
                ));
            }
        };
        match YipWireSession::from_yip_handshake(self.handshake) {
            Ok(session) => Ok((session, resp_payload_cert(&resp_payload).to_vec())),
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
        local: LocalStatic<'_>,
        init_pkt: &[u8],
        own_cert_bytes: &[u8],
        msg_id: u32,
    ) -> Result<ResponderHandshakeOutcome, YipError> {
        let msg_len = init_pkt.len().saturating_sub(1 + MAC1_LEN);
        let kem = if msg_len >= 1664 {
            PqKemAlgorithm::MlKem1024
        } else if msg_len >= 1184 {
            PqKemAlgorithm::MlKem768
        } else if msg_len >= 864 {
            PqKemAlgorithm::MlKem512
        } else {
            PqKemAlgorithm::MlKem768
        };
        Self::respond_with_kem(local, init_pkt, own_cert_bytes, kem, msg_id)
    }

    /// Complete the responder side with an explicit [`PqKemAlgorithm`].
    ///
    /// The Init's `mac1` is taken off but not checked: a caller on the network
    /// checks it first ([`init_mac1_ok`]).
    pub fn respond_with_kem(
        local: LocalStatic<'_>,
        init_pkt: &[u8],
        own_cert_bytes: &[u8],
        kem: PqKemAlgorithm,
        msg_id: u32,
    ) -> Result<ResponderHandshakeOutcome, YipError> {
        if init_pkt.first() != Some(&(YipPacketType::HandshakeInit as u8)) {
            return Err(YipError::Crypto(
                "expected HandshakeInit packet".to_string(),
            ));
        }
        let msg1 = split_mac1(init_pkt)
            .and_then(|body| body.get(1..))
            .ok_or_else(|| YipError::Crypto("HandshakeInit too short for its mac1".to_string()))?;
        let mut handshake = match local.pq_seed {
            Some(seed) => Handshake::responder_with_kem_and_seed(local.private, seed, kem),
            None => Handshake::responder_with_kem(local.private, kem),
        }
        .map_err(|e| YipError::Crypto(format!("PQNoise responder init failed: {e}")))?;
        let init_payload = handshake
            .read_message(msg1)
            .map_err(|e| YipError::Crypto(format!("PQNoise read msg1 failed: {e}")))?;
        let (peer_tai64n, peer_cert_slice) =
            parse_init_payload(&init_payload).ok_or_else(|| {
                YipError::Crypto(
                    "HandshakeInit payload has no plain form and timestamp".to_string(),
                )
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
    use crate::mobile::session::Inbound;
    use yip_crypto::cookie::reply_tag;
    use yip_crypto::{derive_pq_keypair, generate_keypair, generate_pq_seed};
    use yip_transport::ControlFrame;
    use yip_wire::fragment::HandshakeReassembler;

    fn only_private(private: &[u8; 32]) -> LocalStatic<'_> {
        LocalStatic {
            private,
            pq_seed: None,
        }
    }

    fn packet(bytes: &[u8]) -> Inbound {
        Inbound::Packet(bytes.to_vec())
    }

    /// An Init toward a fresh responder key, and that key.
    fn started() -> (WireHandshake, Vec<u8>, yip_crypto::Keypair) {
        let resp_kp = generate_keypair();
        let (ek, _) = derive_pq_keypair(&resp_kp.private, PqKemAlgorithm::MlKem768);
        let (pending, dgs) = WireHandshake::start_initiator(
            &generate_keypair().private,
            &resp_kp.public,
            ek.as_bytes(),
            b"",
            1,
        )
        .unwrap();
        (pending, dgs[0].clone(), resp_kp)
    }

    fn cookie_reply(responder_pub: &[u8; 32], init: &[u8], cookie: Cookie) -> Vec<u8> {
        let tag = reply_tag(responder_pub, &init_ephemeral(init).unwrap(), &cookie);
        CookieReply { cookie, tag }.encode().to_vec()
    }

    #[test]
    fn the_seed_is_the_key_that_answers() {
        let kp = generate_keypair();
        let seed = generate_pq_seed();
        let (ek, _) =
            yip_crypto::generate_pq_keypair_from_seed_for_algo(PqKemAlgorithm::MlKem768, &seed);
        let (pending, init) = WireHandshake::start_initiator(
            &generate_keypair().private,
            &kp.public,
            ek.as_bytes(),
            b"",
            1,
        )
        .unwrap();
        let with_seed = LocalStatic {
            private: &kp.private,
            pq_seed: Some(&seed),
        };
        let answer = |local| {
            WireHandshake::respond(local, &init[0], b"", 2)
                .ok()
                .map(|o| o.response_datagrams[0].clone())
        };
        // A decapsulation with the wrong key shows on one side or the other.
        let pending = match answer(only_private(&kp.private)) {
            Some(wrong) => pending.complete_initiator(&wrong).unwrap_err().0,
            None => pending,
        };
        let right = answer(with_seed).expect("answers with its seed");
        assert!(pending.complete_initiator(&right).is_ok());
    }

    #[test]
    fn mac1_names_the_responder() {
        let (_, init, resp_kp) = started();
        assert!(init_mac1_ok(&Mac1Key::new(&resp_kp.public), &init));
        assert!(!init_mac1_ok(
            &Mac1Key::new(&generate_keypair().public),
            &init
        ));
    }

    #[test]
    fn a_cookie_is_echoed_and_an_answer_to_either_init_is_read() {
        let (mut pending, init, resp_kp) = started();
        let cookie = [7; yip_wire::cookie::COOKIE_LEN];
        let mut forged = cookie_reply(&resp_kp.public, &init, cookie);
        *forged.last_mut().unwrap() ^= 1;
        assert!(pending.answer_cookie(&forged, 2).is_none());

        let reply = cookie_reply(&resp_kp.public, &init, cookie);
        let again = pending.answer_cookie(&reply, 2).expect("rebuilt").remove(0);
        assert_eq!(again[0], YipPacketType::HandshakeInitCookie as u8);
        assert!(init_mac1_ok(&Mac1Key::new(&resp_kp.public), &again));
        let (echoed, msg1) =
            yip_wire::cookie::decode_init_with_cookie(split_mac1(&again).unwrap()).unwrap();
        assert_eq!(echoed, cookie);
        let mut responder =
            Handshake::responder_with_kem(&resp_kp.private, PqKemAlgorithm::MlKem768).unwrap();
        let payload = responder.read_message(msg1).unwrap();
        assert_eq!(payload[0], INIT_FORM_COOKIE);
        assert_eq!(payload[1 + TAI64N_LEN..], cookie);

        // The first Init got through after all.
        let outcome =
            WireHandshake::respond(only_private(&resp_kp.private), &init, b"", 3).unwrap();
        let (mut ours, _) = pending
            .complete_initiator(&outcome.response_datagrams[0])
            .expect("a prior Init's answer");
        let mut theirs = outcome.session;
        let dg = ours.seal_yipd_data(b"hi").unwrap();
        assert_eq!(theirs.open_yipd(&dg).unwrap(), packet(b"hi"));
    }

    #[test]
    fn cookies_and_refreshes_are_bounded() {
        let (mut pending, init, resp_kp) = started();
        for n in 0..MAX_INIT_REFRESHES {
            let next = pending.refresh_init(2).expect("refreshed").remove(0);
            assert_eq!(init_ephemeral(&next), init_ephemeral(&init), "refresh {n}");
            assert_ne!(next, init);
        }
        assert!(pending.refresh_init(2).is_none());
        for n in 0..MAX_COOKIE_REBUILDS {
            let cookie = [n as u8; yip_wire::cookie::COOKIE_LEN];
            let reply = cookie_reply(&resp_kp.public, &init, cookie);
            assert!(pending.answer_cookie(&reply, 2).is_some(), "cookie {n}");
        }
        let reply = cookie_reply(&resp_kp.public, &init, [9; yip_wire::cookie::COOKIE_LEN]);
        assert!(pending.answer_cookie(&reply, 2).is_none());
    }

    #[test]
    fn a_flood_of_bad_replies_does_not_end_the_handshake() {
        let (mut pending, init, resp_kp) = started();
        let mut junk = vec![0x55; 1 + yip_crypto::FLIGHT_2_BASE_LEN];
        junk[0] = YipPacketType::HandshakeResp as u8;
        for _ in 0..MAX_REFUSALS_PER_SEC + 10 {
            pending = pending.complete_initiator(&junk).unwrap_err().0;
        }
        // Next second.
        pending.refusals = Some((Instant::now() - Duration::from_secs(1), u32::MAX));
        let outcome =
            WireHandshake::respond(only_private(&resp_kp.private), &init, b"", 3).unwrap();
        assert!(pending
            .complete_initiator(&outcome.response_datagrams[0])
            .is_ok());
    }

    #[test]
    fn control_frames_cross_once() {
        let (pending, init, resp_kp) = started();
        let outcome =
            WireHandshake::respond(only_private(&resp_kp.private), &init, b"", 3).unwrap();
        let (mut ours, _) = pending
            .complete_initiator(&outcome.response_datagrams[0])
            .unwrap();
        let mut theirs = outcome.session;
        let probe = ControlFrame::MtuProbe {
            probe_id: 7,
            target_symbol_size: 6 + 64,
            padding: vec![0; 64],
        };
        let dg = theirs.seal_control(&probe).unwrap();
        assert_eq!(dg[0], YipPacketType::Control as u8);
        assert_eq!(ours.open_yipd(&dg).unwrap(), Inbound::Control(probe));
        assert!(ours.open_yipd(&dg).is_err(), "a repeat");
        assert!(theirs.open_yipd(&dg).is_err(), "its own");
    }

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

        let outcome = WireHandshake::respond(
            only_private(&resp_kp.private),
            &init_dgs[0],
            b"resp-cert",
            43,
        )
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
        let opened = resp_sess.open_yipd(&pkt).expect("open yipd data");
        assert_eq!(opened, packet(b"hello yipd wire"));
        // Replay rejected
        assert!(resp_sess.open_yipd(&pkt).is_err());

        let reply = resp_sess.seal_yipd_data(b"pong yipd").expect("seal reply");
        assert_eq!(init_sess.open_yipd(&reply).unwrap(), packet(b"pong yipd"));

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
        let outcome = WireHandshake::respond(only_private(&resp_kp.private), &full_init, b"", 100)
            .expect("respond to reassembled ML-KEM-1024");
        assert_eq!(outcome.peer_cert_bytes, vec![0xAB; 256]);

        let (mut init_sess, _) = pending
            .complete_initiator(&outcome.response_datagrams[0])
            .expect("complete initiator");
        let mut resp_sess = outcome.session;
        let dg = init_sess.seal_yipd_data(b"pq-1024").unwrap();
        assert_eq!(resp_sess.open_yipd(&dg).unwrap(), packet(b"pq-1024"));
    }

    #[test]
    fn packet_type_and_error_paths() {
        for b in (0..=6u8).chain([10, 11]) {
            assert!(YipPacketType::from_byte(b).is_some());
        }
        assert!(YipPacketType::from_byte(255).is_none());
        assert!(frame_init_payload(None, &vec![0u8; MAX_INIT_CERT_LEN + 1]).is_err());
        assert!(parse_init_payload(&[0u8; 5]).is_none());

        let kp = generate_keypair();
        assert!(WireHandshake::respond(only_private(&kp.private), &[], b"", 1).is_err());
        assert!(WireHandshake::respond(only_private(&kp.private), &[9u8; 20], b"", 1).is_err());
    }
}
