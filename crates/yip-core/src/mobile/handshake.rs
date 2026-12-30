#![deny(unsafe_code)]

//! `yipd`-compatible PQNoise IK wire handshake for mobile clients (#52, #74).
//!
//! Wire framing matches handshake v3 in `bin/yipd/src/handshake.rs` and `wire_glue.rs`:
//! - `[0u8] || msg1 || mac1` — `HandshakeInit` (Noise-IK + ML-KEM Flight 1;
//!   payload = form, TAI64N timestamp, optional cookie and padded certificate)
//! - `[1u8] || msg2` — `HandshakeResp` (Noise-IK + ephemeral ML-KEM Flight 2; payload = optional `cert`,
//!   then optional fields)
//! - `[2u8] || wire_frame` — `Data` (`yip-wire` header-protected + SipHash-authenticated AEAD frame)
//! - `[3u8] || counter (8 B BE) || sealed control frame` — `Control` (path and MTU checks)
//! - `[5u8] || frag_hdr || chunk` — `HandshakeFrag` (for flights exceeding the datagram budget)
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

/// Reserve the RelaySend tag, source, destination and obfuscation envelope,
/// so a flight still fits when an attempt changes from direct to relayed.
pub(super) const MTU_BUDGET: usize = 1420;
const RELAY_OVERHEAD: usize = 1 + 2 * std::mem::size_of::<yip_membership::NodeId>();
pub const MAX_HANDSHAKE_DATAGRAM_LEN: usize = MTU_BUDGET - RELAY_OVERHEAD - yip_obf::MIN_ENVELOPE;
pub(super) const REPLY_PAD_LIMIT: usize = 24;

/// Even the largest wrapped, relayed reply must be strictly shorter than
/// the reassembled Init. Apply the same bound to a cached answer.
pub(super) fn reply_fits(reply: &[Vec<u8>], init_len: usize) -> bool {
    let overhead = RELAY_OVERHEAD + yip_obf::MIN_ENVELOPE + REPLY_PAD_LIMIT;
    reply.iter().map(|d| d.len() + overhead).sum::<usize>() < init_len
}

/// Length of the TAI64N anti-replay timestamp label prefixed to msg1's payload.
pub const TAI64N_LEN: usize = 12;

/// Maximum length of a membership cert carried inside msg1's Noise payload.
pub const MAX_INIT_CERT_LEN: usize = 2048;

/// Form byte that leads the msg1 payload of a plain Init: `form || ts || cert`.
const INIT_FORM_PLAIN: u8 = 0;
/// Form byte of an Init that echoes a cookie: `form || ts || cookie || cert`.
const INIT_FORM_COOKIE: u8 = 1;
const INIT_FORM_PADDED: u8 = 2;
const INIT_FORM_COOKIE_PADDED: u8 = 3;

/// Most times one handshake attempt rebuilds its Init for a cookie.
const MAX_COOKIE_REBUILDS: usize = 3;
/// Most times one handshake attempt rebuilds its Init with a new timestamp.
const MAX_INIT_REFRESHES: usize = 4;
/// Replies that do not open which one handshake reads per second. Anyone can
/// send them. Each surviving version can require DH and KEM decapsulation.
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

/// Frame an Init with the default ML-KEM parameter set.
pub fn frame_init_payload(cookie: Option<&Cookie>, cert: &[u8]) -> Result<Vec<u8>, YipError> {
    frame_init_payload_for(PqKemAlgorithm::MlKem768, cookie, cert)
}

/// Leave room for the responder's certificate without allowing amplification.
fn padded_cert_len(kem: PqKemAlgorithm, len: usize) -> usize {
    len.max(2368 + kem.flight_2_base_len() - kem.flight_1_base_len())
}

fn frame_init_payload_for(
    kem: PqKemAlgorithm,
    cookie: Option<&Cookie>,
    cert: &[u8],
) -> Result<Vec<u8>, YipError> {
    if cert.len() > MAX_INIT_CERT_LEN {
        return Err(YipError::Crypto(format!(
            "initiator cert payload too large ({} > {MAX_INIT_CERT_LEN})",
            cert.len()
        )));
    }
    let form = match (cookie.is_some(), cert.is_empty()) {
        (false, true) => INIT_FORM_PLAIN,
        (true, true) => INIT_FORM_COOKIE,
        (false, false) => INIT_FORM_PADDED,
        (true, false) => INIT_FORM_COOKIE_PADDED,
    };
    let mut out = vec![form];
    out.extend_from_slice(&now_tai64n());
    if let Some(cookie) = cookie {
        out.extend_from_slice(cookie);
    }
    if !cert.is_empty() {
        let len = u16::try_from(cert.len()).expect("bounded by MAX_INIT_CERT_LEN");
        out.extend_from_slice(&len.to_be_bytes());
        let end = out.len() + padded_cert_len(kem, cert.len());
        out.extend_from_slice(cert);
        out.resize(end, 0);
    }
    Ok(out)
}

/// Split a plain Init. The authenticated form must agree with the outer type.
pub fn parse_init_payload(payload: &[u8]) -> Option<([u8; TAI64N_LEN], &[u8])> {
    use PqKemAlgorithm::{MlKem1024, MlKem512, MlKem768};
    parse_init_payload_for(payload, &[MlKem512, MlKem768, MlKem1024])
}

/// Network callers require the exact padding width for their configured KEM.
fn parse_init_payload_for<'a>(
    payload: &'a [u8],
    kems: &[PqKemAlgorithm],
) -> Option<([u8; TAI64N_LEN], &'a [u8])> {
    let (&form, rest) = payload.split_first()?;
    let (ts, field) = rest.split_first_chunk::<TAI64N_LEN>()?;
    match form {
        INIT_FORM_PLAIN if field.len() <= MAX_INIT_CERT_LEN => Some((*ts, field)),
        INIT_FORM_PADDED => {
            let (length, padded) = field.split_first_chunk::<2>()?;
            let len = usize::from(u16::from_be_bytes(*length));
            // A root retry may pad an empty certificate so a member's
            // response fits. The width and every padding byte still count.
            if len > MAX_INIT_CERT_LEN
                || !kems
                    .iter()
                    .any(|&kem| padded.len() == padded_cert_len(kem, len))
                || padded[len..].iter().any(|&b| b != 0)
            {
                return None;
            }
            Some((*ts, &padded[..len]))
        }
        _ => None,
    }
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

/// A plain Init always carries the form byte and the timestamp.
pub(super) fn min_init_len(kem: PqKemAlgorithm) -> usize {
    1 + kem.flight_1_base_len() + 1 + TAI64N_LEN + MAC1_LEN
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
    /// Returns `(pending_handshake, datagrams_to_send)` where `datagrams_to_send` contains
    /// `HandshakeFrag` chunks of `[HandshakeInit] || msg1 || mac1`.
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
        let payload = frame_init_payload_for(handshake.algorithm(), None, own_cert_bytes)?;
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
        let payload = frame_init_payload_for(
            self.handshake.algorithm(),
            self.cookie.as_ref(),
            &self.own_cert,
        )
        .ok()?;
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
        if resp_pkt.len() < 1 + self.handshake.algorithm().flight_2_base_len()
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

    /// Respond with the mobile default, ML-KEM-768. The length of a
    /// padded membership Init does not identify its parameter set.
    /// Callers configured for ML-KEM-512 or ML-KEM-1024 must pass it
    /// explicitly to [`Self::respond_with_kem`].
    pub fn respond(
        local: LocalStatic<'_>,
        init_pkt: &[u8],
        own_cert_bytes: &[u8],
        msg_id: u32,
    ) -> Result<ResponderHandshakeOutcome, YipError> {
        Self::respond_with_kem(
            local,
            init_pkt,
            own_cert_bytes,
            PqKemAlgorithm::MlKem768,
            msg_id,
        )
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
        if init_pkt.len() < min_init_len(kem)
            || YipPacketType::from_byte(init_pkt[0]) != Some(YipPacketType::HandshakeInit)
        {
            return Err(YipError::Crypto(
                "expected HandshakeInit packet".to_string(),
            ));
        }
        if init_pkt.len() > min_init_len(kem) + 2 + MAX_INIT_CERT_LEN
            || own_cert_bytes.len() > MAX_INIT_CERT_LEN
        {
            return Err(YipError::Crypto("Handshake certificate too large".into()));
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
        let (peer_tai64n, peer_cert_slice) = parse_init_payload_for(&init_payload, &[kem])
            .ok_or_else(|| {
                YipError::Crypto("invalid HandshakeInit payload or certificate padding".to_string())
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

        if !reply_fits(&response_datagrams, init_pkt.len()) {
            return Err(YipError::Crypto("HandshakeResp too large for Init".into()));
        }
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

    // Deliver the final chunk first. Completion must wait for every
    // fragment even when UDP reorders a flight.
    fn reassemble(dgs: &[Vec<u8>]) -> Vec<u8> {
        let mut reassembler = HandshakeReassembler::new();
        for (i, dg) in dgs.iter().rev().enumerate() {
            assert!(dg.len() <= MAX_HANDSHAKE_DATAGRAM_LEN);
            if let Some(full) = reassembler.process_datagram(dg).unwrap() {
                assert_eq!(i + 1, dgs.len());
                return full;
            }
        }
        panic!("incomplete handshake flight")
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
        (pending, reassemble(&dgs), resp_kp)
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
        let init = reassemble(&init);
        let answer = |local| {
            WireHandshake::respond(local, &init, b"", 2)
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
        let again = reassemble(&pending.answer_cookie(&reply, 2).expect("rebuilt"));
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
            let next = reassemble(&pending.refresh_init(2).expect("refreshed"));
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
        assert_eq!(init_dgs.len(), 3);
        let init = reassemble(&init_dgs);
        assert_eq!(
            YipPacketType::from_byte(init[0]),
            Some(YipPacketType::HandshakeInit)
        );

        let outcome = WireHandshake::respond_with_kem(
            only_private(&resp_kp.private),
            &init,
            b"resp-cert",
            PqKemAlgorithm::MlKem768,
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
            "ML-KEM-1024 + cert must fragment at the handshake MTU"
        );
        assert!(init_frags
            .iter()
            .all(|f| f[0] == YipPacketType::HandshakeFrag as u8));

        let full_init = reassemble(&init_frags);
        let outcome = WireHandshake::respond_with_kem(
            only_private(&resp_kp.private),
            &full_init,
            b"",
            PqKemAlgorithm::MlKem1024,
            100,
        )
        .expect("respond to reassembled ML-KEM-1024");
        assert_eq!(outcome.peer_cert_bytes, vec![0xAB; 256]);

        assert_eq!(outcome.response_datagrams.len(), 2);
        let (mut init_sess, _) = pending
            .complete_initiator(&reassemble(&outcome.response_datagrams))
            .expect("complete initiator");
        let mut resp_sess = outcome.session;
        let dg = init_sess.seal_yipd_data(b"pq-1024").unwrap();
        assert_eq!(resp_sess.open_yipd(&dg).unwrap(), packet(b"pq-1024"));
    }

    #[test]
    fn wire_handshake_mlkem512_accepts_its_shorter_reply() {
        let init_kp = generate_keypair();
        let resp_kp = generate_keypair();
        let kem = PqKemAlgorithm::MlKem512;
        let (ek, _) = derive_pq_keypair(&resp_kp.private, kem);
        let (pending, init) =
            WireHandshake::start_initiator(&init_kp.private, &resp_kp.public, &ek, b"", 1).unwrap();
        assert_eq!(init.len(), 2);
        let init = reassemble(&init);
        let outcome =
            WireHandshake::respond_with_kem(only_private(&resp_kp.private), &init, b"", kem, 2)
                .unwrap();
        let response = reassemble(&outcome.response_datagrams);
        assert_eq!(response.len(), 1 + kem.flight_2_base_len());
        assert!(pending.complete_initiator(&response).is_ok());
    }

    #[test]
    fn padded_members_use_the_configured_suite_even_when_lengths_overlap() {
        use PqKemAlgorithm::{MlKem1024, MlKem512, MlKem768};
        let (initiator, responder) = (generate_keypair(), generate_keypair());
        let local = only_private(&responder.private);
        for kem in [MlKem512, MlKem768, MlKem1024] {
            let (ek, _) = derive_pq_keypair(&responder.private, kem);
            for len in [1, 1350, MAX_INIT_CERT_LEN] {
                let cert = vec![0xab; len];
                let (pending, packets) = WireHandshake::start_initiator(
                    &initiator.private,
                    &responder.public,
                    &ek,
                    &cert,
                    1,
                )
                .unwrap();
                let init = reassemble(&packets);
                let outcome = if kem == MlKem768 {
                    assert!(init.len() >= min_init_len(MlKem1024));
                    WireHandshake::respond(local, &init, &[], 2)
                } else {
                    assert!(WireHandshake::respond(local, &init, &[], 2).is_err());
                    WireHandshake::respond_with_kem(local, &init, &[], kem, 2)
                }
                .unwrap();
                assert_eq!(outcome.peer_cert_bytes, cert);
                pending
                    .complete_initiator(&reassemble(&outcome.response_datagrams))
                    .unwrap();
            }
        }
    }

    #[test]
    fn a_padded_root_retry_needs_the_exact_width_and_zero_padding() {
        use PqKemAlgorithm::{MlKem1024, MlKem512, MlKem768};
        for kem in [MlKem512, MlKem768, MlKem1024] {
            let mut frame = vec![INIT_FORM_PADDED];
            frame.extend_from_slice(&now_tai64n());
            frame.extend_from_slice(&0u16.to_be_bytes());
            frame.resize(frame.len() + padded_cert_len(kem, 0), 0);
            for configured in [MlKem512, MlKem768, MlKem1024] {
                assert_eq!(
                    parse_init_payload_for(&frame, &[configured]).map(|(_, cert)| cert.len()),
                    (kem == configured).then_some(0)
                );
            }
            frame.push(0);
            assert!(parse_init_payload_for(&frame, &[kem]).is_none());
            frame.pop();
            *frame.last_mut().unwrap() = 1;
            assert!(parse_init_payload_for(&frame, &[kem]).is_none());
        }
    }

    #[test]
    fn padded_member_init_and_cookie_have_canonical_lengths() {
        use PqKemAlgorithm::{MlKem1024, MlKem512, MlKem768};
        let cookie = [9; yip_wire::cookie::COOKIE_LEN];
        for (kem, size) in [(MlKem512, 1520), (MlKem768, 1136), (MlKem1024, 752)] {
            let plain = frame_init_payload_for(kem, None, b"abc").unwrap();
            let cert_offset = 1 + TAI64N_LEN;
            assert_eq!(plain.len(), cert_offset + 2 + size);
            assert_eq!(parse_init_payload(&plain).unwrap().1, b"abc");
            for configured in [MlKem512, MlKem768, MlKem1024] {
                assert_eq!(
                    parse_init_payload_for(&plain, &[configured]).is_some(),
                    kem == configured
                );
            }
            let echo = frame_init_payload_for(kem, Some(&cookie), b"abc").unwrap();
            assert_eq!(echo[0], INIT_FORM_COOKIE_PADDED);
            let (got_cookie, field) = echo[cert_offset..].split_at(cookie.len());
            assert_eq!(got_cookie, cookie);
            assert_eq!(field, &plain[cert_offset..]);
            assert!(parse_init_payload(&echo).is_none());
            assert!(parse_init_payload(&plain[..plain.len() - 1]).is_none());
            let mut bad = plain.clone();
            *bad.last_mut().unwrap() = 1;
            assert!(parse_init_payload(&bad).is_none());
            for len in [0u16, u16::MAX] {
                let mut bad = plain.clone();
                bad[cert_offset..cert_offset + 2].copy_from_slice(&len.to_be_bytes());
                assert!(parse_init_payload(&bad).is_none());
            }

            let max_reply =
                maybe_chunk_handshake(vec![1; 1 + kem.flight_2_base_len() + MAX_INIT_CERT_LEN], 1);
            let init_len = min_init_len(kem) + 2 + size;
            assert!(reply_fits(&max_reply, init_len));
            assert!(!reply_fits(&max_reply, min_init_len(kem)));
        }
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
