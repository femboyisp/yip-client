#![forbid(unsafe_code)]

//! Mobile tunnel engine managing dual-direction cryptographic packet routing,
//! anti-replay sliding window verification, endpoint roaming, and NAT keepalives.

use crate::errors::YipError;
use crate::mobile::channel::{EgressProtector, PacketChannel};
use crate::mobile::ctrl::{hex_decode_32, CtrlSyncClient};
use crate::mobile::handshake::{
    init_ephemeral, init_mac1_ok, now_tai64n_minus, LocalStatic, WireHandshake, YipPacketType,
    TAI64N_LEN,
};
use crate::mobile::obf::{ObfKey, Obfuscation};
use crate::mobile::relay_set::{resolve_relay_uri_async, RelaySet, WantedRelays};
use crate::mobile::rendezvous::{self, NodeId, RendezvousMessage};
use crate::mobile::routing::{extract_ip_src, NetmapRoutingTable, SplitTunnelPolicy};
use crate::mobile::session::{Inbound, YipWireSession};
use crate::mobile::MobileConfig;
use crate::tunnel::{StateCallback, TunnelState, TunnelStateMachine};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{compiler_fence, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use yip_crypto::cookie::Mac1Key;
use yip_crypto::{
    derive_pq_keypair, generate_keypair, generate_pq_keypair_from_seed_for_algo, generate_pq_seed,
    PqKemAlgorithm,
};
use yip_proto::addr::node_addr;
use yip_proto::ctrl::NetmapDelta;
use yip_proto::extract_ip_dst;
use yip_transport::ControlFrame;
use yip_wire::fragment::HandshakeReassembler;
use zeroize::Zeroizing;

pub const PACKET_TYPE_HANDSHAKE_INIT: u8 = 0;
pub const PACKET_TYPE_HANDSHAKE_RESP: u8 = 1;
pub const PACKET_TYPE_DATA: u8 = 2;
pub const PACKET_TYPE_CONTROL: u8 = 3;
pub const PACKET_TYPE_GOSSIP: u8 = 4;
pub const PACKET_TYPE_DECOY: u8 = 5;

pub const HEADER_LEN: usize = 28;
pub const AUTH_TAG_LEN: usize = 16;
pub const MIN_PACKET_LEN: usize = HEADER_LEN + AUTH_TAG_LEN;

/// Maximum PQNoise IK handshake retransmits before clearing `pending_handshake`.
const MAX_HANDSHAKE_RETRIES: u8 = 5;

/// Retransmits at which an unanswered Init gets a new timestamp: a responder
/// that started after the Init was made refuses the old one.
const INIT_REFRESH_RETRIES: [u8; 2] = [1, 3];
/// Times an Init is sent to a peer's address before it goes over the relay.
const DIRECT_SENDS: u8 = 2;
/// How long a peer that did not answer directly is only tried over the relay.
const DIRECT_RETRY_AFTER: Duration = Duration::from_secs(30);
/// Each try that fails doubles that wait, this many times at most.
const DIRECT_RETRY_DOUBLINGS: u32 = 4;
/// yipd takes one new handshake of a peer in 5 s.
const NEXT_HANDSHAKE_GAP: Duration = Duration::from_secs(6);
/// A session whose data stays unanswered this long is lost, as in yipd: a peer
/// that is there answers, if only with an empty packet.
const UNANSWERED: Duration = Duration::from_secs(15);
/// How long a session the peer asked for waits for its first packet.
const NEXT_SESSION_WAIT: Duration = Duration::from_secs(90);
/// How far a peer's clock may be behind this device's start, as in yipd.
const BOOT_FLOOR_SECS: u64 = 5;
/// The address of a peer that is reached over the relay.
const VIA_RELAY: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

/// How long a relay may take to answer a registration challenge request.
const REG_CHALLENGE_WAIT: Duration = Duration::from_secs(10);

/// Encoded length of a path challenge: an `MtuProbe` with no padding.
const PATH_CHALLENGE_LEN: u16 = 6;
/// Addresses of one peer challenged at a time; one more replaces the oldest.
const MAX_PATH_CANDIDATES: usize = 4;
/// Challenges sent to one address before it is left alone.
const MAX_PATH_CHALLENGES: u32 = 4;
/// The wait after the first challenge to an address; it doubles each time.
const PATH_CHALLENGE_GAP: Duration = Duration::from_millis(250);
/// How long an address that did not answer is left alone.
const PATH_SILENT: Duration = Duration::from_secs(60);

/// The device's ML-KEM seed as 128 hex characters; `None` if there is none.
fn parse_pq_seed(hex: &str) -> Result<Option<Zeroizing<[u8; 64]>>, YipError> {
    if hex.trim().is_empty() {
        return Ok(None);
    }
    let bad = || YipError::Crypto("Invalid local_pq_seed: expected 128 hex characters".to_string());
    let bytes = Zeroizing::new(decode_hex_vec(hex).map_err(|_| bad())?);
    let seed: &[u8; 64] = bytes.as_slice().try_into().map_err(|_| bad())?;
    Ok(Some(Zeroizing::new(*seed)))
}

/// Wrapper for X25519 static private key material that zeroes its bytes on drop.
struct ZeroizingKey([u8; 32]);

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        self.0.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

#[derive(Debug)]
struct PendingHandshake {
    handshake: WireHandshake,
    init_dgs: Vec<Vec<u8>>,
    last_sent_at: Instant,
    retries: u8,
    endpoint: SocketAddr,
    relay_dst: Option<NodeId>,
    /// Times the Init went to an address of the peer, not over the relay.
    direct_sends: u8,
}

/// An address a peer may have moved to. An authenticated packet from a new
/// address proves only that the peer sent it: anyone who sees a packet can
/// send a copy from elsewhere. So the peer's traffic moves there only once it
/// answers a sealed challenge from that same address, as in yipd.
#[derive(Debug)]
struct PathCandidate {
    addr: SocketAddr,
    id: u16,
    sent: u32,
    last_sent: Instant,
    /// The peer's traffic just left this address.
    left: bool,
}

/// Maximum grace window to retain a previous `YipWireSession` for in-flight packets after a rekey (#63).
const PREV_SESSION_GRACE: Duration = Duration::from_secs(15);

#[derive(Debug)]
struct AnsweredInit {
    ephemeral: [u8; 32],
    /// Where it came from; `None`: over the relay.
    src: Option<SocketAddr>,
    answer: Vec<Vec<u8>>,
}

#[derive(Debug, Default)]
struct PeerRuntimeState {
    wire_session: Option<YipWireSession>,
    /// Previous `YipWireSession` retained briefly across a rekey so in-flight packets decrypt cleanly (#63).
    prev_wire_session: Option<YipWireSession>,
    /// Hard expiry deadline for `prev_wire_session` to preserve post-rekey forward secrecy (#63).
    prev_wire_session_expires_at: Option<Instant>,
    /// Monotonic counter incremented each time a new PQNoise IK session is established/rotated (#63).
    session_generation: u64,
    /// True when `wire_session` uses `yipd` `[PacketType::Data] || wire_frame` framing.
    yipd_framing: bool,
    full_node_id: Option<NodeId>,
    remote_static_pub: Option<[u8; 32]>,
    /// The mesh address derived from `remote_static_pub`. Only this peer has it.
    overlay_addr: Option<Ipv6Addr>,
    remote_pq_ek: Option<Vec<u8>>,
    pending_handshake: Option<PendingHandshake>,
    last_accepted_init_ts: Option<[u8; TAI64N_LEN]>,
    /// The ephemeral key of the last Init answered, and the answer: the peer
    /// repeats an Init whose answer was lost, and must not get a second session.
    answered_init: Option<AnsweredInit>,
    path_candidates: Vec<PathCandidate>,
    /// The session of an Init answered while there was one already. As in yipd
    /// it takes over with the peer's first packet on it.
    next_session: Option<(YipWireSession, Instant)>,
    /// The peer's address as last reported, or where it last answered.
    known_address: Option<SocketAddr>,
    /// The other one of the two, if they differ: tried in turn.
    other_address: Option<SocketAddr>,
    /// While the session goes over the relay: when to try that address next,
    /// and how often that has failed.
    direct_retry_at: Option<Instant>,
    direct_failures: u32,
    /// Data went out at this time and nothing has come back since.
    unanswered_since: Option<Instant>,
    /// The session is taken for lost, and a new one asked for.
    recovering: bool,
    /// The last handshake was ours, so the peer has accepted an Init from here.
    /// yipd leaves a relayed session only for an Init newer than such a one.
    peer_took_init: bool,
    /// Send an empty packet at the next tick unless data goes out first: after
    /// data came in, as the peer takes a session whose data stays unanswered for
    /// lost, and with every keepalive.
    owes_answer: bool,
    last_handshake_secs: Option<u64>,
    /// Smoothed RTT; `None` until measured. `Some(0.0)` is a real reading
    /// below the estimator's 1 ms resolution.
    rtt_ms: Option<f64>,
    pq_state: String,
    /// Human-readable / DNS-sanitized device name learned from `CtrlPeer.name` (#64).
    peer_name: Option<String>,
    seen_relays: Vec<SocketAddr>,
}

impl PeerRuntimeState {
    /// Takes the peer's key, which must be the one its node id comes from.
    fn set_static_pub(&mut self, key: [u8; 32]) {
        if self.remote_static_pub != Some(key) {
            self.remote_static_pub = Some(key);
            self.overlay_addr = Some(node_addr(&key));
        }
    }
}

/// PQ state of a peer awaiting a PQNoise IK handshake (no shared network key is ever derived).
pub const PQ_STATE_NONE: &str = "awaiting PQNoise_IK handshake";
/// PQ state of a peer with an established PQNoise IK + ML-KEM-768 session.
pub const PQ_STATE_PQNOISE: &str = "PQNoise_IK + ML-KEM-768";
/// PQ state of a peer whose session state is not known.
pub const PQ_STATE_UNKNOWN: &str = "unknown";

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Summary representation of an active mobile peer endpoint.
#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
pub struct MobilePeerSummary {
    pub id: String,
    pub endpoint: String,
    /// `None` (JSON null) until measured; a reading below 1 ms is 0 (shown
    /// as "<1 ms"), not "not measured".
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    /// Seconds since the last packet from the peer that proved to be its own.
    pub handshake_secs_ago: u64,
    pub pq_kyber_state: String,
    pub alias: String,
    /// `alias` is the name the controller gave the peer (`CtrlPeer.name`):
    /// a suggestion nobody signed, shown with an "unverified name" marker.
    /// False for the key-based fallback `peer-xxxxxx`.
    #[serde(default)]
    pub name_unverified: bool,
    /// Whether a handshake with the peer has completed. Until then
    /// `handshake_secs_ago` is 0 and means nothing.
    #[serde(default)]
    pub handshake_seen: bool,
}

/// Real-time mobile tunnel performance and security metrics.
#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
pub struct MobileStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub replay_drops: u64,
    pub active_peers: usize,
    #[serde(default)]
    pub local_node_id: String,
    #[serde(default)]
    pub peers: Vec<MobilePeerSummary>,
    #[serde(default)]
    pub self_ipv4: Option<String>,
    #[serde(default)]
    pub self_ipv6: Option<String>,
    #[serde(default)]
    pub routes_v4: Vec<String>,
    #[serde(default)]
    pub routes_v6: Vec<String>,
    /// The `/128` of every peer known so far, for the system's routing table.
    #[serde(default)]
    pub peer_routes: Vec<String>,
}

#[derive(Default)]
pub(crate) struct MobileStatsInner {
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_packets: AtomicU64,
    pub tx_packets: AtomicU64,
    pub replay_drops: AtomicU64,
    pub active_peers: AtomicUsize,
}

/// Represents an active mobile peer endpoint with cryptographic session state.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobilePeer {
    pub peer_id: [u8; 8],
    pub endpoint: SocketAddr,
    pub traffic_secret: [u8; 32],
    pub send_counter: u64,
    pub replay_floor: u64,
    pub latest_counter: u64,
    pub epoch: u64,
    pub replay_window: [u64; 4],
}

impl Default for MobilePeer {
    fn default() -> Self {
        Self {
            peer_id: [0; 8],
            endpoint: SocketAddr::from(([127, 0, 0, 1], 0)),
            traffic_secret: [0; 32],
            send_counter: 0,
            replay_floor: 0,
            latest_counter: 0,
            epoch: 1,
            replay_window: [0; 4],
        }
    }
}

impl MobilePeer {
    /// Creates a new MobilePeer with initial send and replay counters at zero.
    pub fn new(peer_id: [u8; 8], endpoint: SocketAddr, traffic_secret: [u8; 32]) -> Self {
        Self {
            peer_id,
            endpoint,
            traffic_secret,
            send_counter: 0,
            replay_floor: 0,
            latest_counter: 0,
            epoch: 1,
            replay_window: [0; 4],
        }
    }

    /// Convenience constructor with a 64-bit integer peer ID.
    pub fn from_u64_id(id: u64, endpoint: SocketAddr, traffic_secret: [u8; 32]) -> Self {
        Self::new(id.to_le_bytes(), endpoint, traffic_secret)
    }

    /// Returns the 64-bit unsigned integer interpretation of the peer ID.
    pub fn peer_id_u64(&self) -> u64 {
        u64::from_le_bytes(self.peer_id)
    }

    /// Returns the current remote endpoint socket address.
    pub fn remote(&self) -> SocketAddr {
        self.endpoint
    }

    /// Updates the remote endpoint socket address.
    pub fn set_remote(&mut self, endpoint: SocketAddr) {
        self.endpoint = endpoint;
    }

    /// Returns a reference to the 32-byte symmetric traffic cipher key.
    pub fn cipher_key(&self) -> &[u8; 32] {
        &self.traffic_secret
    }

    /// Checks whether an inbound nonce is acceptable under the anti-replay window without mutating state.
    /// Rejects zero nonces, nonces older than or equal to replay_floor, and duplicate nonces.
    pub fn check_nonce(&self, nonce: u64) -> bool {
        if nonce == 0 {
            return false;
        }
        if nonce <= self.replay_floor {
            return false;
        }
        if nonce <= self.latest_counter {
            let diff = self.latest_counter - nonce;
            if diff >= 256 {
                return false;
            }
            let word_idx = (diff / 64) as usize;
            let bit_idx = (diff % 64) as usize;
            if (self.replay_window[word_idx] & (1u64 << bit_idx)) != 0 {
                return false;
            }
        }
        true
    }

    /// Commits an authenticated nonce into the 256-bit sliding replay window.
    pub fn commit_nonce(&mut self, nonce: u64) {
        if nonce > self.latest_counter {
            let shift = (nonce - self.latest_counter) as usize;
            shift_window_256(&mut self.replay_window, shift);
            self.replay_window[0] |= 1u64;
            self.latest_counter = nonce;
            self.replay_floor = self.latest_counter.saturating_sub(256);
        } else if nonce > self.replay_floor {
            let diff = self.latest_counter - nonce;
            if diff < 256 {
                let word_idx = (diff / 64) as usize;
                let bit_idx = (diff % 64) as usize;
                self.replay_window[word_idx] |= 1u64 << bit_idx;
            }
        }
    }
}

/// Bit-shift helper for the 256-bit sliding window bitmap.
fn shift_window_256(bitmap: &mut [u64; 4], shift: usize) {
    if shift == 0 {
        return;
    }
    if shift >= 256 {
        *bitmap = [0; 4];
        return;
    }
    let word_shift = shift / 64;
    let bit_shift = shift % 64;

    let mut new_bitmap = [0u64; 4];
    for i in 0..4 {
        if i + word_shift < 4 {
            new_bitmap[i + word_shift] |= bitmap[i] << bit_shift;
        }
        if bit_shift > 0 && i + word_shift + 1 < 4 {
            new_bitmap[i + word_shift + 1] |= bitmap[i] >> (64 - bit_shift);
        }
    }
    *bitmap = new_bitmap;
}

/// Parsed wire format header of a YIP overlay datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketHeader {
    pub packet_type: u8,
    pub flags: u8,
    pub epoch: u64,
    pub nonce: u64,
    pub sender_id: [u8; 8],
    pub payload_len: u16,
}

impl PacketHeader {
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0] = self.packet_type;
        buf[1] = self.flags;
        buf[2..10].copy_from_slice(&self.epoch.to_le_bytes());
        buf[10..18].copy_from_slice(&self.nonce.to_le_bytes());
        buf[18..26].copy_from_slice(&self.sender_id);
        buf[26..28].copy_from_slice(&self.payload_len.to_le_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8; HEADER_LEN]) -> Self {
        let packet_type = buf[0];
        let flags = buf[1];
        let epoch = u64::from_le_bytes(buf[2..10].try_into().expect("valid slice"));
        let nonce = u64::from_le_bytes(buf[10..18].try_into().expect("valid slice"));
        let mut sender_id = [0u8; 8];
        sender_id.copy_from_slice(&buf[18..26]);
        let payload_len = u16::from_le_bytes(buf[26..28].try_into().expect("valid slice"));
        Self {
            packet_type,
            flags,
            epoch,
            nonce,
            sender_id,
            payload_len,
        }
    }
}

/// Encrypts payload bytes using BLAKE3 keyed extendable-output keystream.
pub fn encrypt_payload(
    key: &[u8; 32],
    epoch: u64,
    nonce: u64,
    sender_id: &[u8; 8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut kdf = blake3::Hasher::new_keyed(key);
    kdf.update(b"yip-v1-keystream");
    kdf.update(&epoch.to_le_bytes());
    kdf.update(&nonce.to_le_bytes());
    kdf.update(sender_id);
    let mut xof = kdf.finalize_xof();

    let mut ciphertext = plaintext.to_vec();
    let mut keystream = vec![0u8; plaintext.len()];
    xof.fill(&mut keystream);
    for (c, k) in ciphertext.iter_mut().zip(keystream.iter()) {
        *c ^= k;
    }
    ciphertext
}

/// Decrypts payload bytes using BLAKE3 keyed extendable-output keystream.
pub fn decrypt_payload(
    key: &[u8; 32],
    epoch: u64,
    nonce: u64,
    sender_id: &[u8; 8],
    ciphertext: &[u8],
) -> Vec<u8> {
    encrypt_payload(key, epoch, nonce, sender_id, ciphertext)
}

/// Computes a 16-byte authentication tag over header and ciphertext using BLAKE3 keyed MAC.
pub fn compute_auth_tag(
    key: &[u8; 32],
    header_bytes: &[u8; HEADER_LEN],
    ciphertext: &[u8],
) -> [u8; AUTH_TAG_LEN] {
    let mut mac = blake3::Hasher::new_keyed(key);
    mac.update(b"yip-v1-authtag");
    mac.update(header_bytes);
    mac.update(ciphertext);
    let full_hash = mac.finalize();
    let mut tag = [0u8; AUTH_TAG_LEN];
    tag.copy_from_slice(&full_hash.as_bytes()[..AUTH_TAG_LEN]);
    tag
}

/// Verifies authentication tag in constant time.
pub fn verify_auth_tag(
    key: &[u8; 32],
    header_bytes: &[u8; HEADER_LEN],
    ciphertext: &[u8],
    expected_tag: &[u8; AUTH_TAG_LEN],
) -> bool {
    let computed = compute_auth_tag(key, header_bytes, ciphertext);
    let mut diff = 0u8;
    for (a, b) in computed.iter().zip(expected_tag.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Encodes and protects a complete YIP wire frame.
pub fn encode_packet(key: &[u8; 32], header: &PacketHeader, plaintext: &[u8]) -> Vec<u8> {
    let header_bytes = header.to_bytes();
    let ciphertext = encrypt_payload(
        key,
        header.epoch,
        header.nonce,
        &header.sender_id,
        plaintext,
    );
    let tag = compute_auth_tag(key, &header_bytes, &ciphertext);

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len() + AUTH_TAG_LEN);
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    out
}

/// Decodes and verifies a complete YIP wire frame.
pub fn decode_packet(key: &[u8; 32], raw: &[u8]) -> Result<(PacketHeader, Vec<u8>), YipError> {
    if raw.len() < MIN_PACKET_LEN {
        return Err(YipError::Crypto(format!(
            "Packet too short: {} bytes, minimum is {}",
            raw.len(),
            MIN_PACKET_LEN
        )));
    }
    let mut header_bytes = [0u8; HEADER_LEN];
    header_bytes.copy_from_slice(&raw[..HEADER_LEN]);
    let header = PacketHeader::from_bytes(&header_bytes);

    let expected_len = HEADER_LEN + header.payload_len as usize + AUTH_TAG_LEN;
    if raw.len() != expected_len {
        return Err(YipError::Crypto(format!(
            "Packet length mismatch: actual {} bytes, expected {} bytes",
            raw.len(),
            expected_len
        )));
    }

    let ciphertext = &raw[HEADER_LEN..(HEADER_LEN + header.payload_len as usize)];
    let mut tag = [0u8; AUTH_TAG_LEN];
    tag.copy_from_slice(&raw[(HEADER_LEN + header.payload_len as usize)..expected_len]);

    if !verify_auth_tag(key, &header_bytes, ciphertext, &tag) {
        return Err(YipError::Crypto("Authentication tag mismatch".to_string()));
    }

    let plaintext = decrypt_payload(
        key,
        header.epoch,
        header.nonce,
        &header.sender_id,
        ciphertext,
    );
    Ok((header, plaintext))
}

/// Note a peer and the address reported for it. The report is no proof, so a
/// session stays where it is: over the relay, the address is tried with a new
/// handshake (see [`direct_try_due`]); one that is direct ignores it, as yipd
/// does.
fn upsert_rendezvous_peer(
    peers: &Arc<RwLock<Vec<MobilePeer>>>,
    peer_runtime: &Arc<RwLock<HashMap<[u8; 8], PeerRuntimeState>>>,
    stats: &Arc<MobileStatsInner>,
    node: NodeId,
    reflexive: SocketAddr,
) {
    let mut peer_id = [0u8; 8];
    peer_id.copy_from_slice(&node[..8]);
    let mut p_guard = peers.write().expect("peers lock");
    let mut rt_guard = peer_runtime.write().expect("peer runtime lock");
    let entry = rt_guard.entry(peer_id).or_default();
    entry.full_node_id = Some(node);
    // No handshake time here: registering a peer is not a handshake, and
    // the peer list would read "rekey 0s ago" for a peer never reached.
    if entry.pq_state.is_empty() {
        entry.pq_state = PQ_STATE_NONE.to_string();
    }
    let Some(existing) = p_guard.iter_mut().find(|p| p.peer_id == peer_id) else {
        // Never derive key material from network_id (#74); zeroed placeholder cannot
        // transmit until a real PQNoise IK wire session is established.
        entry.known_address = Some(reflexive).filter(|a| a.port() != 0);
        p_guard.push(MobilePeer::new(peer_id, reflexive, [0u8; 32]));
        stats.active_peers.store(p_guard.len(), Ordering::Relaxed);
        return;
    };
    if reflexive.port() == 0 {
        return;
    }
    let new = ![entry.known_address, entry.other_address].contains(&Some(reflexive));
    if new {
        entry.known_address = Some(reflexive);
        entry.direct_failures = 0;
    }
    if entry.wire_session.is_some() && entry.yipd_framing {
        return;
    }
    let relayed = existing.endpoint.port() == 0;
    // An Init that already went over the relay stays there; the next one goes
    // to the address again.
    let gave_up = |p: &PendingHandshake| p.direct_sends >= DIRECT_SENDS;
    if (new || relayed) && !(relayed && entry.pending_handshake.as_ref().is_some_and(gave_up)) {
        existing.endpoint = entry.known_address.unwrap_or(reflexive);
    }
}

/// The address to try next, after `tried` if a try was direct.
fn next_address(rt: &mut PeerRuntimeState, tried: bool) -> Option<SocketAddr> {
    if tried && rt.other_address.is_some() {
        std::mem::swap(&mut rt.known_address, &mut rt.other_address);
    }
    rt.known_address
}

/// Where to send a new handshake now, for a peer whose session goes over the
/// relay and whose address is known: there, or first over the relay to a peer
/// that has not accepted a handshake from here.
fn direct_try_due(rt: &mut PeerRuntimeState, now: Instant) -> Option<SocketAddr> {
    if rt.wire_session.is_none() || rt.pending_handshake.is_some() {
        return None;
    }
    if rt.direct_retry_at.is_none_or(|at| now < at) {
        return None;
    }
    let addr = rt.known_address?;
    let doublings = rt.direct_failures.min(DIRECT_RETRY_DOUBLINGS);
    rt.direct_retry_at = Some(now + DIRECT_RETRY_AFTER * 2u32.pow(doublings));
    rt.direct_failures = rt.direct_failures.saturating_add(1);
    Some(if rt.peer_took_init { addr } else { VIA_RELAY })
}

/// A handshake of ours with the peer completed over this path (`None`: the
/// relay), or it was the first one, so its traffic takes it too.
fn use_handshake_path(
    peers: &mut [MobilePeer],
    peer_id: [u8; 8],
    rt: &mut PeerRuntimeState,
    src: Option<SocketAddr>,
    ours: bool,
) {
    if src.is_some() {
        // An Init alone does not prove its source.
        if ours || rt.known_address.is_none() {
            rt.known_address = src;
            rt.other_address = None;
        } else if rt.known_address != src {
            rt.other_address = src;
        }
        rt.direct_retry_at = None;
        rt.direct_failures = 0;
    } else {
        // A handshake over the relay that only prepared the direct one is
        // followed by that.
        let wait = if ours && !rt.peer_took_init && rt.direct_retry_at.is_some() {
            NEXT_HANDSHAKE_GAP
        } else {
            DIRECT_RETRY_AFTER
        };
        rt.direct_retry_at = Some(Instant::now() + wait);
    }
    rt.peer_took_init = ours;
    if let Some(peer) = peers.iter_mut().find(|p| p.peer_id == peer_id) {
        peer.endpoint = src.unwrap_or(VIA_RELAY);
    }
}

/// Make `session` the peer's current one; the old one still opens what is on
/// its way.
fn install_session(rt: &mut PeerRuntimeState, session: YipWireSession) {
    rt.prev_wire_session = rt.wire_session.take();
    rt.prev_wire_session_expires_at = rt
        .prev_wire_session
        .as_ref()
        .map(|_| Instant::now() + PREV_SESSION_GRACE);
    rt.wire_session = Some(session);
    rt.next_session = None;
    rt.unanswered_since = None;
    rt.recovering = false;
    rt.session_generation = rt.session_generation.saturating_add(1);
    rt.yipd_framing = true;
    rt.path_candidates.clear();
    rt.last_handshake_secs = Some(now_epoch_secs());
    rt.pq_state = PQ_STATE_PQNOISE.to_string();
}

/// Start a handshake with the peer towards `endpoint`. Returns its datagrams;
/// `None` if the peer's keys are not known.
fn begin_handshake(
    rt: &mut PeerRuntimeState,
    local_private: &[u8; 32],
    own_cert_bytes: &[u8],
    hs_msg_id: &mut u32,
    endpoint: SocketAddr,
    relay_dst: Option<NodeId>,
) -> Option<Vec<Vec<u8>>> {
    let (public, pq_ek) = (rt.remote_static_pub?, rt.remote_pq_ek.as_ref()?);
    *hs_msg_id = hs_msg_id.wrapping_add(1).max(1);
    let (handshake, dgs) =
        WireHandshake::start_initiator(local_private, &public, pq_ek, own_cert_bytes, *hs_msg_id)
            .ok()?;
    rt.pending_handshake = Some(PendingHandshake {
        handshake,
        init_dgs: dgs.clone(),
        last_sent_at: Instant::now(),
        retries: 0,
        endpoint,
        relay_dst,
        direct_sends: u8::from(endpoint.port() != 0),
    });
    Some(dgs)
}

/// Handles an inbound `HandshakeFrag`, `HandshakeInit`, or `HandshakeResp` datagram
/// (from direct UDP or `RelayDeliver`). Returns:
/// - `Ok(Some(reply_datagrams))` if a `HandshakeInit` was accepted, or a responder asked for its
///   Init again with a cookie, and datagrams should be sent back
/// - `Ok(None)` if the datagram was a handshake/fragment packet that was handled (or dropped)
/// - `Err(())` if the datagram is NOT a handshake packet and should continue to data processing.
#[allow(clippy::too_many_arguments)]
fn handle_inbound_handshake_datagram(
    raw: &[u8],
    src_addr: Option<SocketAddr>,
    relay_src_node: Option<NodeId>,
    local: LocalStatic<'_>,
    local_public: &[u8; 32],
    mac1_key: &Mac1Key,
    own_cert_bytes: &[u8],
    signed_identity: &Option<rendezvous::SignedRendezvousIdentity>,
    removed_nodes: &HashSet<NodeId>,
    boot_floor_ts: &[u8; TAI64N_LEN],
    peers: &Arc<RwLock<Vec<MobilePeer>>>,
    peer_runtime: &Arc<RwLock<HashMap<[u8; 8], PeerRuntimeState>>>,
    stats: &Arc<MobileStatsInner>,
    reassembler: &mut HandshakeReassembler,
    hs_msg_id: &mut u32,
) -> Result<Option<Vec<Vec<u8>>>, ()> {
    if raw.is_empty() {
        return Err(());
    }
    let assembled_buf: Vec<u8>;
    let pkt: &[u8] = if raw[0] == YipPacketType::HandshakeFrag as u8 {
        // Key relayed fragments per relay_src_node via a synthetic IPv6 SocketAddr so
        // concurrent relayed handshakes cannot collide in HandshakeReassembler.
        let reasm_src = src_addr.or_else(|| {
            relay_src_node.map(|n| SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(n), 1, 0, 0)))
        });
        match reassembler.process_datagram_from(reasm_src, raw) {
            Ok(Some(full)) => {
                assembled_buf = full;
                &assembled_buf
            }
            _ => return Ok(None),
        }
    } else if raw[0] == YipPacketType::HandshakeInit as u8
        || raw[0] == YipPacketType::HandshakeResp as u8
        || raw[0] == YipPacketType::HandshakeCookie as u8
    {
        raw
    } else {
        return Err(());
    };

    if pkt.is_empty() {
        return Ok(None);
    }

    if pkt[0] == YipPacketType::HandshakeCookie as u8 {
        // Only a responder reached directly asks for a cookie.
        let Some(addr) = src_addr else {
            return Ok(None);
        };
        let mut rt_guard = peer_runtime.write().expect("peer runtime lock");
        let Some(pending) = rt_guard
            .values_mut()
            .filter_map(|rt| rt.pending_handshake.as_mut())
            .find(|p| p.endpoint == addr)
        else {
            return Ok(None);
        };
        *hs_msg_id = hs_msg_id.wrapping_add(1).max(1);
        let Some(dgs) = pending.handshake.answer_cookie(pkt, *hs_msg_id) else {
            return Ok(None);
        };
        pending.init_dgs.clone_from(&dgs);
        pending.last_sent_at = Instant::now();
        return Ok(Some(dgs));
    }

    if pkt[0] == YipPacketType::HandshakeInit as u8 {
        // Nothing is spent on an Init from someone who does not know our key.
        if !init_mac1_ok(mac1_key, pkt) {
            return Ok(None);
        }
        // The peer repeats an Init whose answer got lost: the same answer again.
        if let Some(eph) = init_ephemeral(pkt) {
            let rt_guard = peer_runtime.read().expect("peer runtime lock");
            let repeat = rt_guard.values().find_map(|rt| {
                rt.answered_init
                    .as_ref()
                    .filter(|a| a.ephemeral == eph)
                    .map(|a| (rt.full_node_id, a))
            });
            if let Some((node, answered)) = repeat {
                let from_peer = match relay_src_node {
                    Some(src) => node == Some(src),
                    None => src_addr == answered.src,
                };
                return Ok(from_peer.then(|| answered.answer.clone()));
            }
        }
        *hs_msg_id = hs_msg_id.wrapping_add(1).max(1);
        // Respond with MlKem768 (matching local_pq_ek) so ML-KEM-768 + large PQ certs
        // are never misclassified as ML-KEM-1024.
        let Ok(outcome) = WireHandshake::respond_with_kem(
            local,
            pkt,
            own_cert_bytes,
            PqKemAlgorithm::MlKem768,
            *hs_msg_id,
        ) else {
            return Ok(None);
        };
        if !verify_handshake_cert(
            signed_identity,
            &outcome.peer_cert_bytes,
            &outcome.remote_static_pub,
        ) {
            return Ok(None);
        }
        let peer_node = yip_membership::node_id(&outcome.remote_static_pub);
        if removed_nodes.contains(&peer_node) {
            return Ok(None);
        }
        // Verify relay envelope source matches the authenticated Noise static key.
        if let Some(relay_src) = relay_src_node {
            if relay_src != peer_node {
                return Ok(None);
            }
        }
        let mut pid = [0u8; 8];
        pid.copy_from_slice(&peer_node[..8]);

        // Pre-session admission, TAI64N freshness/anti-replay, and glare tie-breaking.
        {
            let rt_guard = peer_runtime.read().expect("peer runtime lock");
            let existing = rt_guard.get(&pid);
            // When membership/CA is disabled, only admit already-known peers (drop unknown keys).
            if signed_identity.is_none()
                && existing.is_none_or(|rt| {
                    rt.remote_static_pub != Some(outcome.remote_static_pub)
                        && rt.full_node_id != Some(peer_node)
                })
            {
                return Ok(None);
            }
            // Enforce strict per-peer TAI64N monotonicity and boot-floor anti-replay gate.
            let floor = existing
                .and_then(|rt| rt.last_accepted_init_ts.as_ref())
                .unwrap_or(boot_floor_ts);
            if outcome.peer_tai64n <= *floor {
                stats.replay_drops.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            // Deterministic glare tie-breaking (identical to yipd): lower static pubkey wins initiator.
            if existing.is_some_and(|rt| rt.pending_handshake.is_some())
                && *local_public < outcome.remote_static_pub
            {
                return Ok(None);
            }
        }

        upsert_rendezvous_peer(peers, peer_runtime, stats, peer_node, VIA_RELAY);
        {
            let mut p_guard = peers.write().expect("peers lock");
            let mut rt_guard = peer_runtime.write().expect("peer runtime lock");
            let entry = rt_guard.entry(pid).or_default();
            entry.set_static_pub(outcome.remote_static_pub);
            entry.last_accepted_init_ts = Some(outcome.peer_tai64n);
            entry.answered_init = init_ephemeral(pkt).map(|ephemeral| AnsweredInit {
                ephemeral,
                src: src_addr,
                answer: outcome.response_datagrams.clone(),
            });
            if entry.wire_session.is_some() && entry.yipd_framing {
                entry.next_session = Some((outcome.session, Instant::now() + NEXT_SESSION_WAIT));
            } else {
                entry.pending_handshake = None;
                use_handshake_path(&mut p_guard, pid, entry, src_addr, false);
                install_session(entry, outcome.session);
            }
        }
        stats.rx_packets.fetch_add(1, Ordering::Relaxed);
        stats
            .rx_bytes
            .fetch_add(raw.len() as u64, Ordering::Relaxed);
        return Ok(Some(outcome.response_datagrams));
    }

    if pkt[0] == YipPacketType::HandshakeResp as u8 {
        if pkt.len() < 1 + yip_crypto::FLIGHT_2_BASE_LEN {
            return Ok(None);
        }
        // Strict peer matching only — never steal another peer's pending_handshake on unknown src.
        let Some(pid) = (if let Some(node) = relay_src_node {
            let mut id = [0u8; 8];
            id.copy_from_slice(&node[..8]);
            Some(id)
        } else if let Some(addr) = src_addr {
            // Where a handshake waits for its answer, or did before it went
            // over the relay.
            let rt_guard = peer_runtime.read().expect("peer runtime lock");
            let sent_to = |want: fn(&PeerRuntimeState, SocketAddr) -> bool| {
                let mut all = rt_guard.iter();
                all.find(|(_, rt)| rt.pending_handshake.is_some() && want(rt, addr))
                    .map(|(id, _)| *id)
            };
            sent_to(|rt, a| rt.pending_handshake.as_ref().map(|p| p.endpoint) == Some(a))
                .or_else(|| sent_to(|rt, a| rt.known_address == Some(a)))
        } else {
            None
        }) else {
            return Ok(None);
        };

        let pending_opt = {
            let mut rt_guard = peer_runtime.write().expect("peer runtime lock");
            rt_guard
                .get_mut(&pid)
                .and_then(|rt| rt.pending_handshake.take())
        };

        if let Some(mut pending) = pending_opt {
            let expected_pub = pending.handshake.peer_static_pub;
            match pending.handshake.complete_initiator(pkt) {
                Ok((mut session, resp_cert_bytes)) => {
                    if verify_handshake_cert(signed_identity, &resp_cert_bytes, &expected_pub) {
                        let mut p_guard = peers.write().expect("peers lock");
                        let mut rt_guard = peer_runtime.write().expect("peer runtime lock");
                        let entry = rt_guard.entry(pid).or_default();
                        use_handshake_path(&mut p_guard, pid, entry, src_addr, true);
                        // The responder keeps the old session until the first
                        // packet of the new one: an empty one, if need be.
                        let confirm = session.seal_yipd_data(&[]).ok();
                        install_session(entry, session);
                        stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                        stats
                            .rx_bytes
                            .fetch_add(raw.len() as u64, Ordering::Relaxed);
                        return Ok(confirm.map(|c| vec![c]));
                    }
                }
                Err((returned_hs, _)) => {
                    // Restore pending handshake so a spoofed/corrupted packet cannot abort it.
                    pending.handshake = returned_hs;
                    let mut rt_guard = peer_runtime.write().expect("peer runtime lock");
                    if let Some(entry) = rt_guard.get_mut(&pid) {
                        entry.pending_handshake = Some(pending);
                    }
                }
            }
        }
        return Ok(None);
    }

    Err(())
}

/// What an inbound peer datagram asks of the event loop.
#[derive(Default)]
struct InboundOutcome {
    /// A decrypted inner packet and the peer it came from.
    packet: Option<([u8; 8], Vec<u8>)>,
    /// A sealed answer for wherever the datagram came from.
    reply: Option<Vec<u8>>,
    /// Sealed challenges, each for the address it checks.
    challenges: Vec<(Vec<u8>, SocketAddr)>,
}

/// Seal a challenge for the peer to acknowledge from the address it is sent to.
fn seal_path_challenge(ws: &mut YipWireSession, id: u16) -> Option<Vec<u8>> {
    ws.seal_control(&ControlFrame::MtuProbe {
        probe_id: id,
        target_symbol_size: PATH_CHALLENGE_LEN,
        padding: Vec::new(),
    })
    .ok()
}

/// A challenge for `addr`, unless it had one lately. `None` if there is
/// nothing to send now.
fn challenge_path(rt: &mut PeerRuntimeState, addr: SocketAddr, left: bool) -> Option<Vec<u8>> {
    let now = Instant::now();
    let ws = rt.wire_session.as_mut()?;
    if let Some(c) = rt.path_candidates.iter_mut().find(|c| c.addr == addr) {
        let since = now.saturating_duration_since(c.last_sent);
        if c.sent >= MAX_PATH_CHALLENGES {
            if since < PATH_SILENT {
                return None;
            }
            c.sent = 0;
        } else if since < PATH_CHALLENGE_GAP * 2u32.pow(c.sent.saturating_sub(1)) {
            return None;
        }
        c.sent += 1;
        c.last_sent = now;
        return seal_path_challenge(ws, c.id);
    }
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).ok()?;
    let id = u16::from_be_bytes(id);
    let dg = seal_path_challenge(ws, id)?;
    if rt.path_candidates.len() >= MAX_PATH_CANDIDATES {
        // Not the address the traffic just left: whoever has many addresses
        // challenged could keep traffic it diverted.
        let oldest = rt.path_candidates.iter().position(|c| !c.left).unwrap_or(0);
        rt.path_candidates.remove(oldest);
    }
    rt.path_candidates.push(PathCandidate {
        addr,
        id,
        sent: 1,
        last_sent: now,
        left,
    });
    Some(dg)
}

/// An authenticated `yipd` datagram of the peer came from `src`: move the
/// peer's traffic there if this answers the challenge sent there, else begin
/// to challenge the address if it is a new one.
fn note_peer_source(
    rt: &mut PeerRuntimeState,
    endpoint: &mut SocketAddr,
    src: SocketAddr,
    inbound: &Inbound,
    out: &mut InboundOutcome,
) {
    if *endpoint == src {
        return;
    }
    let answered = match inbound {
        Inbound::Control(ControlFrame::MtuProbeAck {
            probe_id,
            accepted_symbol_size: PATH_CHALLENGE_LEN,
        }) => rt
            .path_candidates
            .iter()
            .position(|c| c.addr == src && c.id == *probe_id),
        _ => None,
    };
    if let Some(i) = answered {
        let moved_back = rt.path_candidates[i].left;
        rt.path_candidates.clear();
        let old = std::mem::replace(endpoint, src);
        rt.known_address = Some(src);
        rt.other_address = None;
        rt.direct_retry_at = None;
        rt.direct_failures = 0;
        // If the peer is still at the old address after all, its answer moves
        // the traffic back.
        if old.port() != 0 && !moved_back {
            if let Some(dg) = challenge_path(rt, old, true) {
                out.challenges.push((dg, old));
            }
        }
    } else if let Some(dg) = challenge_path(rt, src, false) {
        out.challenges.push((dg, src));
    }
}

/// Process a single inbound peer datagram (either direct UDP or unwrapped from `RelayDeliver`),
/// trying `YipWireSession` (`yipd` framing or raw wire frame) first and falling back to
/// explicitly pre-keyed legacy 28-byte `PacketHeader` peers (never zeroed/network_id keys).
fn process_inbound_peer_datagram(
    raw: &[u8],
    src_addr: Option<SocketAddr>,
    peers: &Arc<RwLock<Vec<MobilePeer>>>,
    peer_runtime: &Arc<RwLock<HashMap<[u8; 8], PeerRuntimeState>>>,
    stats: &Arc<MobileStatsInner>,
) -> InboundOutcome {
    let mut out = InboundOutcome::default();
    // 1. Try real `yip-wire` + `yip-crypto::Session` decryption across active sessions
    {
        // Locked in this order everywhere: peers, then runtime state.
        let mut p_guard = peers.write().expect("peers lock");
        let mut rt_guard = peer_runtime.write().expect("peer runtime lock");
        let now = now_epoch_secs();
        let now_inst = Instant::now();
        for (peer_id, rt) in rt_guard.iter_mut() {
            if rt
                .prev_wire_session_expires_at
                .is_some_and(|exp| now_inst >= exp)
            {
                rt.prev_wire_session = None;
                rt.prev_wire_session_expires_at = None;
            }
            let yipd_framing = rt.yipd_framing;
            let open = |ws: &mut YipWireSession| {
                if yipd_framing {
                    ws.open_yipd(raw)
                } else {
                    ws.open_frame(raw).map(Inbound::Packet)
                }
            };
            if rt.next_session.as_ref().is_some_and(|n| now_inst >= n.1) {
                rt.next_session = None;
            }
            let Some(ws) = rt.wire_session.as_mut() else {
                continue;
            };
            let mut taken_over = false;
            let (inbound, on_current) = match open(ws) {
                Ok(inbound) => {
                    if let Some(srtt_ms) = ws.rtt.srtt_ms() {
                        rt.rtt_ms = Some(srtt_ms as f64);
                    }
                    (inbound, true)
                }
                Err(_) => match rt.next_session.as_mut().map(|n| n.0.open_yipd(raw)) {
                    Some(Ok(inbound)) => {
                        taken_over = true;
                        (inbound, false)
                    }
                    _ => match rt.prev_wire_session.as_mut().map(open) {
                        Some(Ok(inbound)) => (inbound, false),
                        _ => continue,
                    },
                },
            };
            rt.unanswered_since = None;
            rt.recovering = false;
            if let Some((session, _)) = rt.next_session.take_if(|_| taken_over) {
                install_session(rt, session);
                rt.pending_handshake = None;
                rt.peer_took_init = false;
                // The peer went over to the relay with it. A direct address
                // is taken below, once it answers.
                if src_addr.is_none() {
                    if let Some(peer) = p_guard.iter_mut().find(|p| p.peer_id == *peer_id) {
                        if peer.endpoint.port() != 0 {
                            rt.known_address.get_or_insert(peer.endpoint);
                            peer.endpoint = VIA_RELAY;
                        }
                    }
                    rt.direct_retry_at = Some(now_inst + DIRECT_RETRY_AFTER);
                }
            }
            if on_current {
                rt.prev_wire_session = None;
                rt.prev_wire_session_expires_at = None;
            }
            rt.last_handshake_secs = Some(now);
            if let Some(addr) = src_addr {
                if let Some(peer) = p_guard.iter_mut().find(|p| p.peer_id == *peer_id) {
                    if yipd_framing {
                        note_peer_source(rt, &mut peer.endpoint, addr, &inbound, &mut out);
                    } else {
                        peer.endpoint = addr;
                    }
                }
            }
            stats.rx_packets.fetch_add(1, Ordering::Relaxed);
            stats
                .rx_bytes
                .fetch_add(raw.len() as u64, Ordering::Relaxed);
            match inbound {
                Inbound::Packet(plaintext) => {
                    if !plaintext.is_empty() {
                        rt.owes_answer = true;
                        out.packet = Some((*peer_id, plaintext));
                    }
                }
                Inbound::Partial => rt.owes_answer = true,
                // yipd checks a new address of ours, or how large a packet may
                // be, and waits for this.
                Inbound::Control(ControlFrame::MtuProbe {
                    probe_id,
                    target_symbol_size,
                    ..
                }) => {
                    let ack = ControlFrame::MtuProbeAck {
                        probe_id,
                        accepted_symbol_size: target_symbol_size,
                    };
                    let sealed = rt.wire_session.as_mut().map(|ws| ws.seal_control(&ack));
                    if let Some(Ok(dg)) = sealed {
                        rt.owes_answer = false;
                        out.reply = Some(dg);
                    }
                }
                Inbound::Control(_) => {}
            }
            return out;
        }
    }

    // 2. Fallback to legacy 28-byte PacketHeader datagram
    if raw.len() < MIN_PACKET_LEN {
        return out;
    }
    let mut header_bytes = [0u8; HEADER_LEN];
    header_bytes.copy_from_slice(&raw[..HEADER_LEN]);
    let header = PacketHeader::from_bytes(&header_bytes);
    let expected_len = HEADER_LEN + header.payload_len as usize + AUTH_TAG_LEN;
    if raw.len() != expected_len {
        return out;
    }
    let ciphertext = &raw[HEADER_LEN..(HEADER_LEN + header.payload_len as usize)];
    let mut auth_tag = [0u8; AUTH_TAG_LEN];
    auth_tag.copy_from_slice(&raw[(HEADER_LEN + header.payload_len as usize)..expected_len]);

    let processing_res = {
        let mut p_guard = peers.write().expect("peers lock");
        let rt_guard = peer_runtime.read().expect("peer runtime lock");
        let peer_idx_opt = p_guard
            .iter()
            .position(|p| p.peer_id == header.sender_id)
            .or_else(|| if p_guard.len() == 1 { Some(0) } else { None });

        if let Some(idx) = peer_idx_opt {
            let peer = &mut p_guard[idx];
            // Never accept legacy PacketHeader frames with an all-zero placeholder key
            // or for a peer that already has an established PQNoise wire_session.
            let has_wire_session = rt_guard
                .get(&peer.peer_id)
                .is_some_and(|rt| rt.wire_session.is_some());
            if peer.traffic_secret == [0u8; 32] || has_wire_session {
                None
            } else if !peer.check_nonce(header.nonce) {
                stats.replay_drops.fetch_add(1, Ordering::Relaxed);
                None
            } else if !verify_auth_tag(&peer.traffic_secret, &header_bytes, ciphertext, &auth_tag) {
                None
            } else {
                peer.commit_nonce(header.nonce);
                if let Some(addr) = src_addr {
                    if peer.endpoint != addr {
                        peer.endpoint = addr;
                    }
                }
                Some((
                    peer.traffic_secret,
                    header.epoch,
                    header.nonce,
                    header.sender_id,
                    header.packet_type,
                    peer.peer_id,
                ))
            }
        } else {
            None
        }
    };

    if let Some((secret, p_epoch, p_nonce, p_sender_id, p_type, matched_peer_id)) = processing_res {
        let plaintext = decrypt_payload(&secret, p_epoch, p_nonce, &p_sender_id, ciphertext);
        {
            let mut rt_guard = peer_runtime.write().expect("peer runtime lock");
            let entry = rt_guard.entry(matched_peer_id).or_default();
            entry.last_handshake_secs = Some(now_epoch_secs());
            if entry.pq_state.is_empty() {
                entry.pq_state = PQ_STATE_NONE.to_string();
            }
        }
        stats.rx_packets.fetch_add(1, Ordering::Relaxed);
        stats
            .rx_bytes
            .fetch_add(raw.len() as u64, Ordering::Relaxed);
        if p_type == PACKET_TYPE_DATA && !plaintext.is_empty() {
            out.packet = Some((matched_peer_id, plaintext));
        }
    }
    out
}

/// The peer a packet from the apps goes to, by yipd's rules: whoever has the
/// destination address, else whoever a route names. A lone peer gets the rest
/// of a family without routes, but IPv6 only in a mesh without a CA. Anything
/// else goes nowhere.
fn peer_for_packet(
    pkt: &[u8],
    peers: &[MobilePeer],
    runtime: &HashMap<[u8; 8], PeerRuntimeState>,
    routes: &NetmapRoutingTable,
    has_ca: bool,
) -> Option<usize> {
    let dst = extract_ip_dst(pkt);
    let owner = match dst {
        Some(IpAddr::V6(v6)) => address_owner(runtime, v6),
        _ => None,
    };
    if let Some(id) = owner.or_else(|| dst.and_then(|ip| routes.lookup_ip(ip))) {
        return peers.iter().position(|p| p.peer_id == id);
    }
    let lone_gets_it = match dst {
        Some(IpAddr::V6(_)) => !has_ca && !routes.has_routes(false),
        Some(IpAddr::V4(_)) => !routes.has_routes(true),
        None => true,
    };
    (peers.len() == 1 && lone_gets_it).then_some(0)
}

/// The peer whose key `addr` is derived from.
fn address_owner(runtime: &HashMap<[u8; 8], PeerRuntimeState>, addr: Ipv6Addr) -> Option<[u8; 8]> {
    runtime
        .iter()
        .find(|(_, rt)| rt.overlay_addr == Some(addr))
        .map(|(id, _)| *id)
}

/// Whether a packet that came from `peer` may have its source address. An
/// IPv6 address nobody here is known to have is taken only from a lone peer in
/// a mesh without a CA; yipd is less strict there.
fn source_fits_peer(
    pkt: &[u8],
    peer: [u8; 8],
    own: &[Ipv6Addr],
    peer_count: usize,
    runtime: &HashMap<[u8; 8], PeerRuntimeState>,
    routes: &NetmapRoutingTable,
    has_ca: bool,
) -> bool {
    let Some(src) = extract_ip_src(pkt) else {
        return true;
    };
    if src.is_loopback() || src.is_multicast() || routes.is_self(src) {
        return false;
    }
    match src {
        IpAddr::V4(v4) => {
            if v4.is_link_local() || v4.is_broadcast() {
                return false;
            }
            if peer_count == 1 && !routes.has_routes(true) {
                return true;
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unicast_link_local() || v6.to_ipv4_mapped().is_some() || own.contains(&v6) {
                return false;
            }
            if let Some(owner) = address_owner(runtime, v6) {
                return owner == peer;
            }
            if !has_ca && peer_count == 1 && !routes.has_routes(false) {
                return true;
            }
        }
    }
    routes.lookup_ip(src) == Some(peer)
}

fn resolve_rendezvous_endpoint(endpoint: &str) -> Option<SocketAddr> {
    use std::net::ToSocketAddrs;
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Some(addr);
    }
    trimmed
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.next())
}

pub(crate) fn is_exit_node_mode(route_mode: &str) -> bool {
    matches!(
        route_mode.trim().to_ascii_lowercase().as_str(),
        "exitnode" | "exit" | "vpn" | "fullexitnode" | "full" | "exit_node" | "exit-node"
    )
}

fn verify_handshake_cert(
    signed_identity: &Option<rendezvous::SignedRendezvousIdentity>,
    cert_bytes: &[u8],
    expected_member_pub: &[u8; 32],
) -> bool {
    let Some(ref id) = signed_identity else {
        return true;
    };
    if id.ca_pubkeys.is_empty() {
        return false;
    }
    let Some(cert) = yip_membership::Cert::decode(cert_bytes) else {
        return false;
    };
    let now_secs = now_epoch_secs();
    yip_membership::verify_cert(
        &cert,
        &id.ca_pubkeys,
        &id.cert.network_id,
        expected_member_pub,
        now_secs,
        300,
    )
    .is_ok()
}

#[cfg(test)]
fn is_mesh_overlay_packet(pkt: &[u8]) -> bool {
    !pkt.is_empty() && (pkt[0] >> 4) == 6 && pkt.len() >= 40 && pkt[24] == 0xfd
}

/// Mobile tunnel engine coordinating packet channels, cryptographic loops, and socket protection.
pub struct MobileTunnelEngine {
    channel: Box<dyn PacketChannel>,
    protector: EgressProtector,
    config: MobileConfig,
    peers: Arc<RwLock<Vec<MobilePeer>>>,
    socket: std::net::UdpSocket,
    stats: Arc<MobileStatsInner>,
    local_sender_id: [u8; 8],
    relay_set: RelaySet,
    local_node_id: NodeId,
    local_private: ZeroizingKey,
    local_pq_seed: Option<Zeroizing<[u8; 64]>>,
    obfuscation: Obfuscation,
    local_public: [u8; 32],
    own_cert_bytes: Vec<u8>,
    signed_identity: Option<rendezvous::SignedRendezvousIdentity>,
    peer_runtime: Arc<RwLock<HashMap<[u8; 8], PeerRuntimeState>>>,
    routing_table: Arc<RwLock<NetmapRoutingTable>>,
    explicit_exit_gateway_id: Option<[u8; 8]>,
    state_machine: TunnelStateMachine,
}

/// Bind a UDP socket. When `bind_addr` is an IPv6 address (e.g. `[::]:0`),
/// clears `IPV6_V6ONLY` so a single socket handles both IPv6 and IPv4-mapped peers/relays
/// on Linux, macOS, iOS, Android, and Windows, falling back to `0.0.0.0:0` only if IPv6
/// is unavailable on the host.
fn bind_dual_stack_udp(bind_addr: &str) -> Result<std::net::UdpSocket, YipError> {
    if let Ok(SocketAddr::V6(v6_addr)) = bind_addr.parse::<SocketAddr>() {
        if let Ok(sock) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
            let _ = sock.set_only_v6(false);
            if sock.bind(&SockAddr::from(v6_addr)).is_ok() {
                return Ok(sock.into());
            }
        }
        if bind_addr == "[::]:0" {
            return std::net::UdpSocket::bind("0.0.0.0:0")
                .map_err(|e| YipError::Io(format!("Failed to bind mobile transport socket: {e}")));
        }
    }
    std::net::UdpSocket::bind(bind_addr)
        .map_err(|e| YipError::Io(format!("Failed to bind mobile transport socket: {e}")))
}

/// A non-blocking socket from [`bind_dual_stack_udp`] that the platform keeps
/// out of the tunnel.
fn bind_protected_udp(
    bind_addr: &str,
    protector: &EgressProtector,
) -> Result<std::net::UdpSocket, YipError> {
    let socket = bind_dual_stack_udp(bind_addr)?;
    #[cfg(unix)]
    {
        let raw_fd = socket.as_raw_fd();
        if !protector.protect(raw_fd) {
            return Err(YipError::Io(format!(
                "Egress protector rejected socket descriptor {raw_fd}"
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = protector;
    socket
        .set_nonblocking(true)
        .map_err(|e| YipError::Io(format!("Failed to set socket non-blocking: {e}")))?;
    Ok(socket)
}

/// Convert `SocketAddr::V4` to IPv4-mapped IPv6 (`::ffff:a.b.c.d`) when sending on a
/// dual-stack IPv6 socket so `sendto()` succeeds across all OSes.
fn normalize_udp_dst(socket_is_v6: bool, dst: SocketAddr) -> SocketAddr {
    if socket_is_v6 {
        if let SocketAddr::V4(v4) = dst {
            return SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0));
        }
    }
    dst
}

/// Unmap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) source addresses back to `SocketAddr::V4`
/// so peer/relay lookup tables match consistently regardless of socket family.
fn unmap_v4_mapped(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = addr {
        if let Some(v4) = v6.ip().to_ipv4_mapped() {
            return SocketAddr::V4(SocketAddrV4::new(v4, v6.port()));
        }
    }
    addr
}

/// The engine's UDP socket. Everything it sends goes through [`Self::to_relay`]
/// or [`Self::to_peer`], which add the network's obfuscation.
struct WireSocket {
    sock: Arc<tokio::net::UdpSocket>,
    is_v6: bool,
    obf: Obfuscation,
    peers: Arc<RwLock<Vec<MobilePeer>>>,
    peer_runtime: Arc<RwLock<HashMap<[u8; 8], PeerRuntimeState>>>,
    stats: Arc<MobileStatsInner>,
}

impl WireSocket {
    async fn send(&self, dg: Option<Cow<'_, [u8]>>, dst: SocketAddr) -> std::io::Result<usize> {
        let dg = dg.ok_or(std::io::ErrorKind::InvalidInput)?;
        self.sock
            .send_to(&dg, normalize_udp_dst(self.is_v6, dst))
            .await
    }

    /// Send `msg`, an encoded relay message.
    async fn to_relay(&self, msg: &[u8], relay: SocketAddr) -> std::io::Result<usize> {
        self.send(self.obf.wrap_relay(msg), relay).await
    }

    /// Send `dg` to the peer at `dst`. `session` is the obfuscation key of its
    /// session where the caller has it, else the one at that address.
    async fn to_peer(
        &self,
        dg: &[u8],
        dst: SocketAddr,
        session: Option<ObfKey>,
    ) -> std::io::Result<usize> {
        let session = session.or_else(|| self.session_keys(dst).0.first().copied());
        self.send(self.obf.wrap_peer(session, dg), dst).await
    }

    /// The sessions' obfuscation keys, those of peers at `addr` first, and how
    /// many those are. A peer's current session comes before its previous one.
    fn session_keys(&self, addr: SocketAddr) -> (Vec<ObfKey>, usize) {
        if !self.obf.is_on() {
            return (Vec::new(), 0);
        }
        let here: HashSet<[u8; 8]> = self
            .peers
            .read()
            .expect("peers lock")
            .iter()
            .filter(|p| p.endpoint == addr)
            .map(|p| p.peer_id)
            .collect();
        let (mut near, mut far) = (Vec::new(), Vec::new());
        for (id, rt) in self.peer_runtime.read().expect("peer runtime lock").iter() {
            let next = rt.next_session.as_ref().map(|n| &n.0);
            let keys = [
                rt.wire_session.as_ref(),
                next,
                rt.prev_wire_session.as_ref(),
            ];
            let keys = keys.into_iter().flatten().map(YipWireSession::obf_key);
            if here.contains(id) {
                near.extend(keys);
            } else {
                far.extend(keys);
            }
        }
        let count = near.len();
        near.append(&mut far);
        (near, count)
    }

    /// The tunnel datagram in `dg` and the session key it was under.
    fn open_from_peer<'a>(
        &self,
        src: SocketAddr,
        dg: &'a [u8],
    ) -> Option<(Cow<'a, [u8]>, Option<ObfKey>)> {
        let (keys, here) = self.session_keys(src);
        self.obf.unwrap_peer(&keys, here, dg)
    }

    /// Count a datagram in the tunnel's statistics if it went out.
    fn count(&self, sent: std::io::Result<usize>) {
        if let Ok(sent) = sent {
            self.stats.tx_packets.fetch_add(1, Ordering::Relaxed);
            self.stats
                .tx_bytes
                .fetch_add(sent as u64, Ordering::Relaxed);
        }
    }
}

/// Looks relay names up beside the packet loop and sends it what was found.
/// One answer waits at a time: another lookup adds nothing to it.
fn resolve_relays(wanted: WantedRelays, found: &RelayAnswers) {
    let found = found.clone();
    tokio::spawn(async move {
        let _ = found.try_send(wanted.resolve().await);
    });
}

type RelayAnswers = tokio::sync::mpsc::Sender<Vec<(Option<String>, String, SocketAddr)>>;

/// How long until a relay is asked about the same unknown sender again.
const ASK_AGAIN_AFTER: Duration = Duration::from_secs(5);
/// Unknown senders each relay is asked about within that time.
const MAX_ASKED_SENDERS: usize = 16;

/// Whether to ask `relay` about `sender`. Each relay has a limit of its own, so
/// that one can't use up another's.
fn may_ask_about(
    asked: &mut HashMap<(SocketAddr, NodeId), Instant>,
    relay: SocketAddr,
    sender: NodeId,
    now: Instant,
) -> bool {
    asked.retain(|_, at| now.saturating_duration_since(*at) < ASK_AGAIN_AFTER);
    let at_relay = asked.keys().filter(|(r, _)| *r == relay).count();
    if at_relay >= MAX_ASKED_SENDERS || asked.contains_key(&(relay, sender)) {
        return false;
    }
    asked.insert((relay, sender), now);
    true
}

/// `payload` for `dst`, wrapped for a relay to deliver.
fn relay_wrapped(src: NodeId, dst: NodeId, payload: Vec<u8>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(36 + payload.len());
    rendezvous::encode(
        &RendezvousMessage::RelaySend { src, dst, payload },
        &mut buf,
    );
    buf
}

/// The local ML-KEM-768 encapsulation key peers seal their Init to: from the
/// device's seed, or, on a device enrolled before it had one, from its X25519 key.
fn local_encaps_key(private: &[u8; 32], seed: Option<&[u8; 64]>) -> Vec<u8> {
    let algo = PqKemAlgorithm::MlKem768;
    let (ek, _) = match seed {
        Some(seed) => generate_pq_keypair_from_seed_for_algo(algo, seed),
        None => derive_pq_keypair(private, algo),
    };
    ek.as_bytes().to_vec()
}

impl MobileTunnelEngine {
    /// Creates a new MobileTunnelEngine with an egress protected dual-stack UDP transport socket.
    pub fn new(
        channel: Box<dyn PacketChannel>,
        protector: EgressProtector,
        config: MobileConfig,
        peers: Vec<MobilePeer>,
    ) -> Result<Self, YipError> {
        // Default to dual-stack [::]:0 (IPV6_V6ONLY=0) so both IPv6 and IPv4 relays/peers
        // (including dynamic NetmapDelta additions) work on one socket (#88).
        Self::with_bind_addr_str(channel, protector, config, peers, "[::]:0")
    }

    /// Creates a new MobileTunnelEngine binding to a specific address string.
    pub fn with_bind_addr_str(
        channel: Box<dyn PacketChannel>,
        protector: EgressProtector,
        config: MobileConfig,
        mut peers: Vec<MobilePeer>,
        bind_addr: &str,
    ) -> Result<Self, YipError> {
        let mut config = config;
        let exit_mode_enabled = is_exit_node_mode(&config.route_mode);
        let relay_set = RelaySet::from_config(&config.relays, &config.endpoint);
        let has_ca_fields = !config.cert.trim().is_empty()
            || !config.member_sign_private.trim().is_empty()
            || !config.ca_public.trim().is_empty()
            || !config.roots.trim().is_empty();
        let signed_identity = if has_ca_fields {
            Some(
                rendezvous::parse_signed_identity_with_roots(
                    &config.cert,
                    &config.member_sign_private,
                    &config.ca_public,
                    &config.roots,
                )
                .map_err(|e| YipError::Crypto(format!("Invalid signed mesh identity: {e}")))?,
            )
        } else {
            None
        };
        let had_local_private = !config.local_private.trim().is_empty();
        let (local_private, local_public, local_pq_seed) = if had_local_private {
            let priv_bytes = hex_decode_32(&config.local_private)
                .map_err(|e| YipError::Crypto(format!("Invalid local_private key: {e}")))?;
            let pub_bytes = hex_decode_32(&config.local_public)
                .ok()
                .or_else(|| signed_identity.as_ref().map(|id| id.cert.member_pubkey))
                .ok_or_else(|| {
                    YipError::Crypto(
                        "local_private requires matching local_public or signed cert".to_string(),
                    )
                })?;
            let seed = parse_pq_seed(&config.local_pq_seed)?;
            (ZeroizingKey(priv_bytes), pub_bytes, seed)
        } else {
            let kp = generate_keypair();
            (
                ZeroizingKey(kp.private),
                kp.public,
                Some(generate_pq_seed()),
            )
        };
        // A seed that is not the one behind the cert's key would leave this
        // device unable to answer any peer.
        if let (Some(seed), Some(published)) = (
            local_pq_seed.as_deref(),
            signed_identity
                .as_ref()
                .filter(|_| had_local_private)
                .and_then(|id| id.cert.pq_encaps_key()),
        ) {
            let own = local_encaps_key(&local_private.0, Some(seed));
            if own.len() == published.len() && own != published {
                return Err(YipError::Crypto(
                    "local_pq_seed does not match the key in the cert".to_string(),
                ));
            }
        }
        // Scrub raw hex private key from MobileConfig once parsed into ZeroizingKey.
        zeroize::Zeroize::zeroize(&mut config.local_private);
        zeroize::Zeroize::zeroize(&mut config.local_pq_seed);
        let obfuscation = Obfuscation::from_config(&config.obf_psk)?;
        zeroize::Zeroize::zeroize(&mut config.obf_psk);
        let own_cert_bytes = decode_hex_vec(&config.cert).unwrap_or_default();
        let local_node_id = if let Some(ref id) = signed_identity {
            id.node_id
        } else if let Ok(pk) = hex_decode_32(&config.local_public) {
            yip_membership::node_id(&pk)
        } else if had_local_private {
            yip_membership::node_id(&local_public)
        } else {
            rendezvous::derive_mobile_identity(&config.network_id, &config.overlay_ipv6).1
        };

        let mut peer_runtime_map: HashMap<[u8; 8], PeerRuntimeState> = HashMap::new();
        let mut routing_table_inner = NetmapRoutingTable::with_exit_routes(exit_mode_enabled);
        let mut explicit_exit_gateway_id: Option<[u8; 8]> = None;

        // Register explicit cert-authenticated exit gateway from ticket/config (#63).
        // Never derive a gateway from rendezvous:4445; fail closed on malformed gateway fields.
        let has_any_exit_gw_field = !config.exit_gateway_endpoint.trim().is_empty()
            || !config.exit_gateway_public_key.trim().is_empty()
            || !config.exit_gateway_pq_public_key.trim().is_empty();
        if exit_mode_enabled && has_any_exit_gw_field {
            let gw_addr =
                resolve_rendezvous_endpoint(&config.exit_gateway_endpoint).ok_or_else(|| {
                    YipError::Crypto(
                        "Invalid exit_gateway_endpoint: expected host:port or [ipv6]:port"
                            .to_string(),
                    )
                })?;
            if gw_addr.port() == 0 {
                return Err(YipError::Crypto(
                    "Invalid exit_gateway_endpoint: port must be non-zero".to_string(),
                ));
            }
            let gw_pub = hex_decode_32(&config.exit_gateway_public_key)
                .map_err(|e| YipError::Crypto(format!("Invalid exit_gateway_public_key: {e}")))?;
            let gw_pq_ek = decode_hex_vec(&config.exit_gateway_pq_public_key).map_err(|e| {
                YipError::Crypto(format!("Invalid exit_gateway_pq_public_key: {e}"))
            })?;
            // Validate exact ML-KEM encapsulation key format & length against yip-crypto at startup
            // so malformed PQ keys fail closed instead of blackholing traffic.
            yip_crypto::Handshake::initiator_with_remote_pq_ek(
                &local_private.0,
                &gw_pub,
                &gw_pq_ek,
            )
            .map_err(|e| YipError::Crypto(format!("Invalid exit_gateway_pq_public_key: {e}")))?;
            let gw_node = yip_membership::node_id(&gw_pub);
            let mut gw_pid = [0u8; 8];
            gw_pid.copy_from_slice(&gw_node[..8]);
            if let Some(existing) = peers.iter_mut().find(|p| p.peer_id == gw_pid) {
                existing.endpoint = gw_addr;
            } else {
                peers.push(MobilePeer::new(gw_pid, gw_addr, [0u8; 32]));
            }
            peer_runtime_map.insert(
                gw_pid,
                PeerRuntimeState {
                    full_node_id: Some(gw_node),
                    remote_static_pub: Some(gw_pub),
                    overlay_addr: Some(node_addr(&gw_pub)),
                    remote_pq_ek: Some(gw_pq_ek),
                    known_address: Some(gw_addr),
                    pq_state: PQ_STATE_NONE.to_string(),
                    ..PeerRuntimeState::default()
                },
            );
            routing_table_inner.set_exit_gateway(gw_pid);
            explicit_exit_gateway_id = Some(gw_pid);
        }

        let std_socket = bind_protected_udp(bind_addr, &protector)?;

        let stats = Arc::new(MobileStatsInner::default());
        stats.active_peers.store(peers.len(), Ordering::Relaxed);

        let mut local_sender_id = [0u8; 8];
        if let Some(first) = peers.first() {
            local_sender_id = first.peer_id;
        } else {
            local_sender_id.copy_from_slice(&local_node_id[..8]);
        }

        Ok(Self {
            channel,
            protector,
            config,
            peers: Arc::new(RwLock::new(peers)),
            socket: std_socket,
            stats,
            local_sender_id,
            relay_set,
            local_node_id,
            local_private,
            local_pq_seed,
            obfuscation,
            local_public,
            own_cert_bytes,
            signed_identity,
            peer_runtime: Arc::new(RwLock::new(peer_runtime_map)),
            routing_table: Arc::new(RwLock::new(routing_table_inner)),
            explicit_exit_gateway_id,
            state_machine: TunnelStateMachine::new(),
        })
    }

    /// Sets an explicit local sender ID used for outbound packet headers.
    pub fn with_local_sender_id(mut self, id: [u8; 8]) -> Self {
        self.local_sender_id = id;
        self
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, YipError> {
        self.socket
            .local_addr()
            .map_err(|e| YipError::Io(format!("Failed to get local socket address: {e}")))
    }

    /// Starts the asynchronous dual-direction tunnel event loop and returns an operating handle.
    pub fn start(self) -> MobileTunnelHandle {
        let local_addr = self.socket.local_addr().ok();
        let socket_is_v6 = local_addr.is_some_and(|a| a.is_ipv6());
        // A new socket after a network change gets any free port.
        let rebind_addr = local_addr.map(|a| SocketAddr::new(a.ip(), 0).to_string());
        let local_addr = Arc::new(RwLock::new(local_addr));
        let bound_addr = Arc::clone(&local_addr);
        let protector = self.protector;
        let tokio_socket = tokio::net::UdpSocket::from_std(self.socket)
            .expect("Failed to convert std::net::UdpSocket to tokio::net::UdpSocket");
        let udp_socket = Arc::new(tokio_socket);

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let (lookup_tx, mut lookup_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<NodeId>>();
        let (netmap_tx, mut netmap_rx) = tokio::sync::mpsc::unbounded_channel::<NetmapDelta>();
        let (channel_tx, mut channel_rx) =
            tokio::sync::mpsc::unbounded_channel::<Box<dyn PacketChannel>>();
        let (network_tx, mut network_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let (relays_tx, mut relays_rx) = tokio::sync::mpsc::channel(1);
        let (rekey_tx, mut rekey_rx) = tokio::sync::mpsc::unbounded_channel::<Option<[u8; 8]>>();
        let explicit_exit_gateway_id = self.explicit_exit_gateway_id;
        let stats = Arc::clone(&self.stats);
        let peers = Arc::clone(&self.peers);
        let mut channel = self.channel;
        let config = self.config;
        let local_sender_id = self.local_sender_id;
        let mut relay_set = self.relay_set;
        let mut wire = WireSocket {
            sock: Arc::clone(&udp_socket),
            is_v6: socket_is_v6,
            obf: self.obfuscation,
            peers: Arc::clone(&self.peers),
            peer_runtime: Arc::clone(&self.peer_runtime),
            stats: Arc::clone(&self.stats),
        };
        let local_node_id = self.local_node_id;
        let local_private = self.local_private;
        let local_pq_seed = self.local_pq_seed;
        let local_public = self.local_public;
        let own_cert_bytes = self.own_cert_bytes;
        let signed_identity = self.signed_identity;
        let peer_runtime = Arc::clone(&self.peer_runtime);
        let routing_table = Arc::clone(&self.routing_table);
        let split_policy = SplitTunnelPolicy::from_config(
            &config.route_mode,
            &config.split_include_cidrs,
            &config.split_exclude_cidrs,
        );
        let state_machine = self.state_machine.clone();
        // Refused only if already active; the engine restarts from there.
        let _ = state_machine.begin_connect();
        let local_endpoint = udp_socket
            .local_addr()
            .ok()
            .filter(|a| !a.ip().is_unspecified());

        // Start background yip-ctrl sync automatically when control credentials are configured.
        let mut ctrl_fwd_handle = None;
        let ctrl_sync = if !config.control_url.trim().is_empty()
            && !config.control_mesh_id.trim().is_empty()
            && !config.control_node_id.trim().is_empty()
            && !config.control_sign_private.trim().is_empty()
        {
            hex_decode_32(&config.control_sign_private)
                .ok()
                .and_then(|mut sk_bytes| {
                    let sign_key = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
                    sk_bytes.fill(0);
                    CtrlSyncClient::start(
                        config.control_url.clone(),
                        config.control_mesh_id.clone(),
                        config.control_node_id.clone(),
                        sign_key,
                        0,
                        local_endpoint.map(|a| a.to_string()),
                    )
                    .ok()
                })
                .map(|(client, mut rx)| {
                    let tx = netmap_tx.clone();
                    ctrl_fwd_handle = Some(tokio::spawn(async move {
                        while let Some(delta) = rx.recv().await {
                            if tx.send(delta).is_err() {
                                break;
                            }
                        }
                    }));
                    Arc::new(client)
                })
        } else {
            None
        };

        let local_pq_ek = local_encaps_key(&local_private.0, local_pq_seed.as_deref());
        let mut own_addrs = vec![node_addr(&local_public)];
        let configured = config.overlay_ipv6.split('/').next().unwrap_or_default();
        own_addrs.extend(configured.trim().parse::<Ipv6Addr>());

        let loop_state_machine = state_machine.clone();
        let join_handle = tokio::spawn(async move {
            let _ = loop_state_machine.mark_connected();
            let mut tun_buf = vec![0u8; (config.mtu as usize + 256).max(2048)];
            let mut udp_buf = vec![0u8; 65536];
            let mut rdv_seq: u64 = 0;
            let mut id_seed = [0u8; 4];
            let _ = getrandom::fill(&mut id_seed);
            let mut hs_msg_id: u32 = u32::from_be_bytes(id_seed).max(1);
            let boot_floor_ts = now_tai64n_minus(BOOT_FLOOR_SECS);
            let mut hs_reassembler = HandshakeReassembler::new();
            let mut known_peer_nodes: Vec<NodeId> = Vec::new();

            let local = LocalStatic {
                private: &local_private.0,
                pq_seed: local_pq_seed.as_deref(),
            };
            let mac1_key = Mac1Key::new(&local_public);
            // Only a peer already listed here may be moved or relayed by a relay.
            let is_known = |node: &NodeId| {
                peer_runtime
                    .read()
                    .expect("peer runtime lock")
                    .get(&node[..8])
                    .is_some_and(|rt| rt.full_node_id == Some(*node))
            };
            // Nodes the controller took out of the mesh. Their certificates may
            // still be valid, so they stay out until it lists them again.
            let mut removed_nodes: HashSet<NodeId> = HashSet::new();
            // Senders a relay was asked about, and when.
            let mut asked_senders: HashMap<(SocketAddr, NodeId), Instant> = HashMap::new();
            let may_deliver = |peer: [u8; 8], pkt: &[u8]| {
                // Locked in this order everywhere: peers, runtime state, routes.
                let p_guard = peers.read().expect("peers lock");
                let rt_guard = peer_runtime.read().expect("peer runtime lock");
                let routes = routing_table.read().expect("routing table lock");
                let has_ca = signed_identity.is_some();
                source_fits_peer(
                    pkt,
                    peer,
                    &own_addrs,
                    p_guard.len(),
                    &rt_guard,
                    &routes,
                    has_ca,
                )
            };
            // Relays asked for a registration challenge: when, and how often.
            let mut challenged_relays: HashMap<SocketAddr, (Instant, u8)> = HashMap::new();

            let build_reg_msg = |seq_state: &mut u64| -> RendezvousMessage {
                if signed_identity.is_some() {
                    // The signed record follows once the relay sends its challenge.
                    RendezvousMessage::RegChallengeReq
                } else {
                    *seq_state = seq_state.wrapping_add(1);
                    RendezvousMessage::Register {
                        node: local_node_id,
                        counter: *seq_state,
                    }
                }
            };

            // Dual-register on all assigned relays; when multiple relays are assigned,
            // also send self-lookup liveness probes so failover can detect dead relays.
            if !relay_set.is_empty() {
                let mut reg_buf = Vec::with_capacity(256);
                rendezvous::encode(&build_reg_msg(&mut rdv_seq), &mut reg_buf);
                let probe_liveness = relay_set.slots().len() > 1;
                let mut self_lookup = Vec::with_capacity(24);
                if probe_liveness {
                    rendezvous::encode(
                        &RendezvousMessage::Lookup {
                            node: local_node_id,
                        },
                        &mut self_lookup,
                    );
                }
                let now = Instant::now();
                for rdv_addr in relay_set.all_addrs() {
                    if signed_identity.is_some() {
                        challenged_relays.insert(rdv_addr, (now, 1));
                    }
                    if let Ok(sent) = wire.to_relay(&reg_buf, rdv_addr).await {
                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                        stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                    }
                    if probe_liveness {
                        if let Ok(sent) = wire.to_relay(&self_lookup, rdv_addr).await {
                            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                            stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                            relay_set.mark_probe_sent(rdv_addr, now);
                        }
                    }
                }
            }
            let mut keepalive_interval = if config.keepalive_interval_secs > 0 {
                tokio::time::interval(Duration::from_secs(config.keepalive_interval_secs))
            } else {
                tokio::time::interval(Duration::from_secs(86400))
            };
            keepalive_interval.tick().await;

            // Dedicated 4 s failover probe timer (independent of keepalive_interval_secs)
            // so unanswered probes reliably trigger the ~11 s active / ~30 s idle deadlines (#89).
            let mut probe_interval = tokio::time::interval(Duration::from_secs(4));
            probe_interval.tick().await;
            let mut last_traffic_at: Option<Instant> = None;

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = probe_interval.tick() => {
                        let now = Instant::now();
                        if relay_set.slots().len() > 1 {
                            let mut self_lookup = Vec::with_capacity(24);
                            rendezvous::encode(
                                &RendezvousMessage::Lookup {
                                    node: local_node_id,
                                },
                                &mut self_lookup,
                            );
                            for rdv_addr in relay_set.all_addrs() {
                                if let Ok(sent) = wire.to_relay(&self_lookup, rdv_addr).await {
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                    relay_set.mark_probe_sent(rdv_addr, now);
                                }
                            }
                        }
                        // Ask again where a registration challenge got lost.
                        challenged_relays.retain(|addr, (_, asked)| {
                            *asked < 3 && relay_set.contains_addr(*addr)
                        });
                        for (addr, (at, asked)) in &mut challenged_relays {
                            let mut req = Vec::with_capacity(64);
                            rendezvous::encode(&RendezvousMessage::RegChallengeReq, &mut req);
                            wire.count(wire.to_relay(&req, *addr).await);
                            *at = now;
                            *asked += 1;
                        }
                        // An empty packet answers a peer that has had nothing back.
                        let owed = {
                            let p_guard = peers.read().expect("peers lock");
                            let mut rt_guard = peer_runtime.write().expect("peer runtime lock");
                            let mut owed = Vec::new();
                            for peer in p_guard.iter() {
                                let Some(rt) = rt_guard.get_mut(&peer.peer_id) else {
                                    continue;
                                };
                                if !(std::mem::take(&mut rt.owes_answer) && rt.yipd_framing) {
                                    continue;
                                }
                                let sealed = rt.wire_session.as_mut().map(|ws| ws.seal_yipd_data(&[]));
                                if let Some(Ok(dg)) = sealed {
                                    owed.push((
                                        vec![dg],
                                        peer.endpoint,
                                        rt.full_node_id,
                                        rt.seen_relays.clone(),
                                    ));
                                }
                            }
                            owed
                        };
                        // Retransmit or expire in-flight PQNoise IK handshakes on UDP loss.
                        let hs_retransmits = {
                            let mut out = owed;
                            let mut p_guard = peers.write().expect("peers lock");
                            let mut rt_guard = peer_runtime.write().expect("peer runtime lock");
                            for (pid, rt) in rt_guard.iter_mut() {
                                if rt
                                    .prev_wire_session_expires_at
                                    .is_some_and(|exp| now >= exp)
                                {
                                    rt.prev_wire_session = None;
                                    rt.prev_wire_session_expires_at = None;
                                }
                                let lost = rt.wire_session.is_some()
                                    && rt.pending_handshake.is_none()
                                    && rt.unanswered_since.is_some_and(|at| {
                                        now.saturating_duration_since(at) >= UNANSWERED
                                    });
                                let endpoint =
                                    p_guard.iter().find(|p| p.peer_id == *pid).map(|p| p.endpoint);
                                let start = if let (true, Some(endpoint)) = (lost, endpoint) {
                                    // Only data sent after this asks again.
                                    rt.unanswered_since = None;
                                    rt.recovering = true;
                                    // A direct one begins where the peer is now said
                                    // to be.
                                    let addr = match rt.known_address {
                                        Some(known) if endpoint.port() != 0 => {
                                            if known != endpoint {
                                                rt.other_address = Some(endpoint);
                                            }
                                            known
                                        }
                                        _ => endpoint,
                                    };
                                    Some((addr, rt.full_node_id))
                                } else {
                                    direct_try_due(rt, now).map(|addr| {
                                        // One for the address never goes over the
                                        // relay: a session is there already.
                                        (addr, rt.full_node_id.filter(|_| addr == VIA_RELAY))
                                    })
                                };
                                if let Some((addr, relay_dst)) = start {
                                    if let Some(dgs) = begin_handshake(
                                        rt,
                                        &local_private.0,
                                        &own_cert_bytes,
                                        &mut hs_msg_id,
                                        addr,
                                        relay_dst,
                                    ) {
                                        out.push((dgs, addr, relay_dst, rt.seen_relays.clone()));
                                    }
                                    continue;
                                }
                                if let Some(ref mut pending) = rt.pending_handshake {
                                    let direct_try =
                                        pending.relay_dst.is_none() && rt.wire_session.is_some();
                                    if pending.retries >= MAX_HANDSHAKE_RETRIES
                                        || (direct_try && pending.direct_sends >= DIRECT_SENDS)
                                    {
                                        let tried = pending.direct_sends > 0;
                                        rt.pending_handshake = None;
                                        if std::mem::take(&mut rt.recovering) {
                                            rt.wire_session = None;
                                            rt.next_session = None;
                                            rt.unanswered_since = None;
                                            rt.pq_state = PQ_STATE_NONE.to_string();
                                        }
                                        // The next one starts at an address again.
                                        let next = next_address(rt, tried);
                                        if let (None, Some(addr)) = (&rt.wire_session, next) {
                                            if let Some(peer) =
                                                p_guard.iter_mut().find(|p| p.peer_id == *pid)
                                            {
                                                peer.endpoint = addr;
                                            }
                                        }
                                    } else if now.saturating_duration_since(pending.last_sent_at) >= Duration::from_secs(3) {
                                        pending.retries += 1;
                                        pending.last_sent_at = now;
                                        if INIT_REFRESH_RETRIES.contains(&pending.retries) {
                                            hs_msg_id = hs_msg_id.wrapping_add(1).max(1);
                                            if let Some(dgs) = pending.handshake.refresh_init(hs_msg_id) {
                                                pending.init_dgs = dgs;
                                            }
                                        }
                                        // It went to the relay before an address was
                                        // known: try that address too.
                                        if pending.endpoint.port() == 0
                                            && pending.direct_sends < DIRECT_SENDS
                                        {
                                            if let Some(peer) =
                                                p_guard.iter().find(|p| p.peer_id == *pid)
                                            {
                                                pending.endpoint = peer.endpoint;
                                            }
                                        }
                                        if pending.direct_sends >= DIRECT_SENDS
                                            && pending.endpoint.port() != 0
                                            && pending.relay_dst.is_some()
                                            && !relay_set.is_empty()
                                            && explicit_exit_gateway_id != Some(*pid)
                                        {
                                            pending.endpoint = VIA_RELAY;
                                            // A new one: a peer that did get the last, and
                                            // whose answer was lost, takes only that as a
                                            // move to the relay.
                                            hs_msg_id = hs_msg_id.wrapping_add(1).max(1);
                                            if let Some(Ok((handshake, dgs))) =
                                                rt.remote_pq_ek.as_ref().map(|pq_ek| {
                                                    WireHandshake::start_initiator(
                                                        &local_private.0,
                                                        &pending.handshake.peer_static_pub,
                                                        pq_ek,
                                                        &own_cert_bytes,
                                                        hs_msg_id,
                                                    )
                                                })
                                            {
                                                pending.handshake = handshake;
                                                pending.init_dgs = dgs;
                                            }
                                            // An established session keeps its path: only
                                            // the new handshake changes it.
                                            if rt.wire_session.is_none() {
                                                if let Some(peer) =
                                                    p_guard.iter_mut().find(|p| p.peer_id == *pid)
                                                {
                                                    peer.endpoint = VIA_RELAY;
                                                }
                                            }
                                        }
                                        if pending.endpoint.port() != 0 {
                                            pending.direct_sends =
                                                pending.direct_sends.saturating_add(1);
                                        }
                                        out.push((
                                            pending.init_dgs.clone(),
                                            pending.endpoint,
                                            pending.relay_dst,
                                            rt.seen_relays.clone(),
                                        ));
                                    }
                                }
                            }
                            out
                        };
                        for (dgs, ep, relay_dst, seen_relays) in hs_retransmits {
                            let chosen_relay = relay_set.select_relay_for_peer(&seen_relays, true, now);
                            for dg in dgs {
                                let send_res = match (relay_dst, chosen_relay) {
                                    (Some(dst), Some(rdv_addr)) if ep.port() == 0 => {
                                        let mut relay_buf = Vec::with_capacity(36 + dg.len());
                                        rendezvous::encode(
                                            &RendezvousMessage::RelaySend {
                                                src: local_node_id,
                                                dst,
                                                payload: dg,
                                            },
                                            &mut relay_buf,
                                        );
                                        wire.to_relay(&relay_buf, rdv_addr).await
                                    }
                                    _ if ep.port() != 0 => wire.to_peer(&dg, ep, None).await,
                                    _ => continue,
                                };
                                if let Ok(sent) = send_res {
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                    Some(delta) = netmap_rx.recv() => {
                        if delta.keepalive {
                            continue;
                        }
                        if delta.full_snapshot || delta.self_ipv4.is_some() || delta.self_ipv6.is_some() {
                            routing_table
                                .write()
                                .expect("routing table lock")
                                .update_self_ips(
                                    delta.self_ipv4.as_deref(),
                                    delta.self_ipv6.as_deref(),
                                    delta.full_snapshot,
                                );
                        }
                        if let Some(ref relays) = delta.relays {
                            relay_set.set_wanted(relays);
                            let mut resolved = Vec::with_capacity(relays.len());
                            for r in relays {
                                if let Some(addr) = resolve_relay_uri_async(&r.uri).await {
                                    resolved.push((r.id.clone(), r.uri.clone(), addr));
                                }
                            }
                            if relay_set.apply_resolved_relays(resolved, local_endpoint)
                                && !relay_set.is_empty()
                            {
                                // Prune stale seen_relays entries no longer in the assigned set.
                                if let Ok(mut rt) = peer_runtime.write() {
                                    for entry in rt.values_mut() {
                                        entry.seen_relays.retain(|a| relay_set.contains_addr(*a));
                                    }
                                }
                                let mut reg_buf = Vec::with_capacity(256);
                                rendezvous::encode(&build_reg_msg(&mut rdv_seq), &mut reg_buf);
                                let probe_liveness = relay_set.slots().len() > 1;
                                let mut self_lookup = Vec::with_capacity(24);
                                if probe_liveness {
                                    rendezvous::encode(
                                        &RendezvousMessage::Lookup {
                                            node: local_node_id,
                                        },
                                        &mut self_lookup,
                                    );
                                }
                                let now = Instant::now();
                                for rdv_addr in relay_set.all_addrs() {
                                    if signed_identity.is_some() {
                                        challenged_relays.insert(rdv_addr, (now, 1));
                                    }
                                    if let Ok(sent) = wire.to_relay(&reg_buf, rdv_addr).await {
                                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                        stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                    }
                                    if probe_liveness {
                                        if let Ok(sent) =
                                            wire.to_relay(&self_lookup, rdv_addr).await
                                        {
                                            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                            stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                            relay_set.mark_probe_sent(rdv_addr, now);
                                        }
                                    }
                                    for &peer_node in &known_peer_nodes {
                                        let mut lookup_buf = Vec::with_capacity(24);
                                        rendezvous::encode(
                                            &RendezvousMessage::Lookup { node: peer_node },
                                            &mut lookup_buf,
                                        );
                                        if let Ok(sent) =
                                            wire.to_relay(&lookup_buf, rdv_addr).await
                                        {
                                            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                            stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                        }

                        let mut snapshot_keep_ids: HashSet<[u8; 8]> = HashSet::new();
                        let mut snapshot_keep_nodes: HashSet<NodeId> = HashSet::new();

                        for peer in &delta.upsert_peers {
                            let Ok(pk) = hex_decode_32(&peer.public_key) else {
                                continue;
                            };
                            let node = yip_membership::node_id(&pk);
                            if node == local_node_id {
                                continue;
                            }
                            let mut pid = [0u8; 8];
                            pid.copy_from_slice(&node[..8]);
                            // Listed, so not removed, even if its certificate has not
                            // reached the controller yet. What the phone knows about it
                            // then comes from its own record or handshake.
                            snapshot_keep_ids.insert(pid);
                            snapshot_keep_nodes.insert(node);
                            removed_nodes.remove(&node);
                            // Extract optional cert + PQ encapsulation key for real PQNoise IK handshakes (#52, #74).
                            let decoded_cert = peer
                                .cert_hex
                                .as_deref()
                                .and_then(|h| decode_hex_vec(h).ok())
                                .and_then(|b| yip_membership::Cert::decode(&b));
                            if let Some(ref id) = signed_identity {
                                if !id.ca_pubkeys.is_empty() {
                                    let now_secs = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_secs();
                                    let cert_ok = decoded_cert.as_ref().is_some_and(|cert| {
                                        yip_membership::verify_cert(
                                            cert,
                                            &id.ca_pubkeys,
                                            &id.cert.network_id,
                                            &pk,
                                            now_secs,
                                            300,
                                        )
                                        .is_ok()
                                    });
                                    if !cert_ok {
                                        continue;
                                    }
                                }
                            }
                            let peer_pq_ek = peer
                                .pq_public_key
                                .as_deref()
                                .and_then(|h| decode_hex_vec(h).ok())
                                .or_else(|| {
                                    decoded_cert
                                        .as_ref()
                                        .and_then(|c| c.pq_encaps_key().map(|k| k.to_vec()))
                                });
                            if !known_peer_nodes.contains(&node) {
                                known_peer_nodes.push(node);
                            }
                            let ep = peer
                                .endpoint
                                .as_deref()
                                .and_then(|s| s.parse::<SocketAddr>().ok())
                                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
                            upsert_rendezvous_peer(&peers, &peer_runtime, &stats, node, ep);
                            routing_table
                                .write()
                                .expect("routing table lock")
                                .upsert_peer(pid, peer);
                            {
                                let mut rt_guard =
                                    peer_runtime.write().expect("peer runtime lock");
                                let entry = rt_guard.entry(pid).or_default();
                                entry.set_static_pub(pk);
                                if let Some(ek) = peer_pq_ek {
                                    entry.remote_pq_ek = Some(ek);
                                }
                                entry.peer_name = peer
                                    .name
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(crate::dns::sanitize_dns_label);
                            }
                            for rdv_addr in relay_set.all_addrs() {
                                let mut lookup_buf = Vec::with_capacity(24);
                                rendezvous::encode(
                                    &RendezvousMessage::Lookup { node },
                                    &mut lookup_buf,
                                );
                                if let Ok(sent) = wire.to_relay(&lookup_buf, rdv_addr).await {
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                }
                            }
                        }

                        if delta.full_snapshot {
                            if let Some(gw_pid) = explicit_exit_gateway_id {
                                snapshot_keep_ids.insert(gw_pid);
                            }
                            known_peer_nodes.retain(|n| snapshot_keep_nodes.contains(n));
                            {
                                let mut p_guard = peers.write().expect("peers lock");
                                p_guard.retain(|p| snapshot_keep_ids.contains(&p.peer_id));
                                stats.active_peers.store(p_guard.len(), Ordering::Relaxed);
                            }
                            peer_runtime.write().expect("peer runtime lock").retain(|pid, rt| {
                                let keep = snapshot_keep_ids.contains(pid);
                                if !keep {
                                    removed_nodes.extend(rt.full_node_id);
                                }
                                keep
                            });
                            routing_table
                                .write()
                                .expect("routing table lock")
                                .retain_peers(&snapshot_keep_ids);
                        }

                        for pk_hex in &delta.remove_peers {
                            if let Ok(pk) = hex_decode_32(pk_hex) {
                                let node = yip_membership::node_id(&pk);
                                let mut pid = [0u8; 8];
                                pid.copy_from_slice(&node[..8]);
                                known_peer_nodes.retain(|n| *n != node);
                                removed_nodes.insert(node);
                                {
                                    let mut p_guard = peers.write().expect("peers lock");
                                    p_guard.retain(|p| p.peer_id != pid);
                                    stats.active_peers.store(p_guard.len(), Ordering::Relaxed);
                                }
                                peer_runtime.write().expect("peer runtime lock").remove(&pid);
                                routing_table
                                    .write()
                                    .expect("routing table lock")
                                    .remove_peer(pid);
                            }
                        }
                    }
                    Some(target_pid_opt) = rekey_rx.recv() => {
                        // Trigger fresh PQNoise IK + ML-KEM-768 key rotation while keeping
                        // existing wire_session active until HandshakeResp completes (#63).
                        let now = Instant::now();
                        let rekey_sends = {
                            let mut out = Vec::new();
                            let p_guard = peers.read().expect("peers lock");
                            let mut rt_guard = peer_runtime.write().expect("peer runtime lock");
                            for peer in p_guard.iter() {
                                if let Some(target) = target_pid_opt {
                                    if peer.peer_id != target {
                                        continue;
                                    }
                                }
                                if let Some(rt) = rt_guard.get_mut(&peer.peer_id) {
                                    // Broadcast rekey_all() only rotates peers with an active session.
                                    if target_pid_opt.is_none() && rt.wire_session.is_none() {
                                        continue;
                                    }
                                    let relay_dst = rt.full_node_id;
                                    if let Some(dgs) = begin_handshake(
                                        rt,
                                        &local_private.0,
                                        &own_cert_bytes,
                                        &mut hs_msg_id,
                                        peer.endpoint,
                                        relay_dst,
                                    ) {
                                        out.push((
                                            dgs,
                                            peer.endpoint,
                                            relay_dst,
                                            rt.seen_relays.clone(),
                                        ));
                                    }
                                }
                            }
                            out
                        };
                        for (dgs, ep, relay_dst, seen_relays) in rekey_sends {
                            let chosen_relay = relay_set.select_relay_for_peer(&seen_relays, true, now);
                            for dg in dgs {
                                let send_res = match (relay_dst, chosen_relay) {
                                    (Some(dst), Some(rdv_addr)) if ep.port() == 0 => {
                                        let mut relay_buf = Vec::with_capacity(36 + dg.len());
                                        rendezvous::encode(
                                            &RendezvousMessage::RelaySend {
                                                src: local_node_id,
                                                dst,
                                                payload: dg,
                                            },
                                            &mut relay_buf,
                                        );
                                        wire.to_relay(&relay_buf, rdv_addr).await
                                    }
                                    _ if ep.port() != 0 => wire.to_peer(&dg, ep, None).await,
                                    _ => continue,
                                };
                                if let Ok(sent) = send_res {
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                    Some(new_nodes) = lookup_rx.recv() => {
                        for node in new_nodes {
                            if node == local_node_id {
                                continue;
                            }
                            if !known_peer_nodes.contains(&node) {
                                known_peer_nodes.push(node);
                            }
                            let mut lookup_buf = Vec::with_capacity(24);
                            rendezvous::encode(
                                &RendezvousMessage::Lookup { node },
                                &mut lookup_buf,
                            );
                            for rdv_addr in relay_set.all_addrs() {
                                if let Ok(sent) = wire.to_relay(&lookup_buf, rdv_addr).await {
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                    Some(new_channel) = channel_rx.recv() => {
                        channel = new_channel;
                    }
                    Some(()) = network_rx.recv() => {
                        // Several reports of one change count once.
                        while network_rx.try_recv().is_ok() {}
                        // The old socket can stay tied to the network that went
                        // away. Without a new one, go on with the old.
                        let fresh = rebind_addr
                            .as_deref()
                            .and_then(|a| bind_protected_udp(a, &protector).ok())
                            .and_then(|s| tokio::net::UdpSocket::from_std(s).ok());
                        if let Some(socket) = fresh {
                            let addr = socket.local_addr().ok();
                            wire.is_v6 = addr.is_some_and(|a| a.is_ipv6());
                            *bound_addr.write().expect("local address lock") = addr;
                            wire.sock = Arc::new(socket);
                        }
                        relay_set.network_changed(Instant::now());
                        resolve_relays(relay_set.wanted(), &relays_tx);
                        // Peers learn the new address from a packet under the
                        // running session, relays from a registration. Send
                        // both now instead of at the next interval.
                        for rt in peer_runtime.write().expect("peer runtime lock").values_mut() {
                            rt.owes_answer |= rt.wire_session.is_some();
                        }
                        probe_interval.reset_immediately();
                        keepalive_interval.reset_immediately();
                    }
                    Some(found) = relays_rx.recv() => {
                        if relay_set.refresh(found) {
                            for entry in peer_runtime.write().expect("peer runtime lock").values_mut() {
                                entry.seen_relays.retain(|a| relay_set.contains_addr(*a));
                            }
                            keepalive_interval.reset_immediately();
                        }
                    }
                    read_res = channel.read_packet(&mut tun_buf) => {
                        match read_res {
                            Ok(0) => {
                                tokio::time::sleep(tokio::time::Duration::from_millis(5)).await;
                            }
                            Ok(n) => {
                                let plaintext = &tun_buf[..n];
                                // Enforce real CIDR split-tunnel include/exclude policy (#88).
                                if !split_policy.should_tunnel_packet(plaintext) {
                                    continue;
                                }
                                let target = {
                                    let mut p_guard = peers.write().expect("peers lock");
                                    let chosen = peer_for_packet(
                                        plaintext,
                                        &p_guard,
                                        &peer_runtime.read().expect("peer runtime lock"),
                                        &routing_table.read().expect("routing table lock"),
                                        signed_identity.is_some(),
                                    );
                                    chosen.map(|idx| {
                                        let peer = &mut p_guard[idx];
                                        peer.send_counter += 1;
                                        let nonce = peer.send_counter;
                                        (
                                            peer.endpoint,
                                            peer.traffic_secret,
                                            peer.epoch,
                                            nonce,
                                            peer.peer_id,
                                        )
                                    })
                                };

                                if let Some((endpoint, secret, epoch, nonce, peer_id)) = target {
                                    let outbound_frames: Vec<Vec<u8>> = {
                                        let mut rt_guard =
                                            peer_runtime.write().expect("peer runtime lock");
                                        if let Some(rt) = rt_guard.get_mut(&peer_id) {
                                            if let Some(ref mut ws) = rt.wire_session {
                                                let sealed = if rt.yipd_framing {
                                                    rt.owes_answer = false;
                                                    rt.unanswered_since
                                                        .get_or_insert_with(Instant::now);
                                                    ws.seal_yipd_data(plaintext)
                                                } else {
                                                    ws.seal_frame(plaintext)
                                                };
                                                sealed.map(|f| vec![f]).unwrap_or_default()
                                            } else if rt.remote_static_pub.is_some()
                                                && rt.remote_pq_ek.is_some()
                                            {
                                                if rt.pending_handshake.is_none() {
                                                    let relay_dst = rt.full_node_id;
                                                    begin_handshake(
                                                        rt,
                                                        &local_private.0,
                                                        &own_cert_bytes,
                                                        &mut hs_msg_id,
                                                        endpoint,
                                                        relay_dst,
                                                    )
                                                    .unwrap_or_default()
                                                } else {
                                                    Vec::new()
                                                }
                                            } else if secret != [0u8; 32] {
                                                let sender_id = if local_sender_id != [0u8; 8] {
                                                    local_sender_id
                                                } else {
                                                    peer_id
                                                };
                                                let header = PacketHeader {
                                                    packet_type: PACKET_TYPE_DATA,
                                                    flags: 0,
                                                    epoch,
                                                    nonce,
                                                    sender_id,
                                                    payload_len: n as u16,
                                                };
                                                vec![encode_packet(&secret, &header, plaintext)]
                                            } else {
                                                // Fail closed (#74): never transmit without an established session.
                                                Vec::new()
                                            }
                                        } else if secret != [0u8; 32] {
                                            let sender_id = if local_sender_id != [0u8; 8] {
                                                local_sender_id
                                            } else {
                                                peer_id
                                            };
                                            let header = PacketHeader {
                                                packet_type: PACKET_TYPE_DATA,
                                                flags: 0,
                                                epoch,
                                                nonce,
                                                sender_id,
                                                payload_len: n as u16,
                                            };
                                            vec![encode_packet(&secret, &header, plaintext)]
                                        } else {
                                            Vec::new()
                                        }
                                    };

                                    if outbound_frames.is_empty() {
                                        continue;
                                    }

                                    let (relay_dst, peer_seen_relays) = if endpoint.port() == 0 {
                                        let rt_guard =
                                            peer_runtime.read().expect("peer runtime lock");
                                        if let Some(rt) = rt_guard.get(&peer_id) {
                                            (rt.full_node_id, rt.seen_relays.clone())
                                        } else {
                                            (None, Vec::new())
                                        }
                                    } else {
                                        (None, Vec::new())
                                    };

                                    let now = Instant::now();
                                    let carrying_traffic = last_traffic_at
                                        .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(15));
                                    let chosen_relay = relay_set.select_relay_for_peer(
                                        &peer_seen_relays,
                                        carrying_traffic,
                                        now,
                                    );
                                    for wire_frame in outbound_frames {
                                        let send_result = match (relay_dst, chosen_relay) {
                                            (Some(dst), Some(rdv_addr)) => {
                                                let mut relay_buf =
                                                    Vec::with_capacity(36 + wire_frame.len());
                                                rendezvous::encode(
                                                    &RendezvousMessage::RelaySend {
                                                        src: local_node_id,
                                                        dst,
                                                        payload: wire_frame,
                                                    },
                                                    &mut relay_buf,
                                                );
                                                wire.to_relay(&relay_buf, rdv_addr).await
                                            }
                                            _ => wire.to_peer(&wire_frame, endpoint, None).await,
                                        };
                                        if let Ok(sent) = send_result {
                                            last_traffic_at = Some(now);
                                            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                            stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                            Err(_) => {
                                tokio::time::sleep(tokio::time::Duration::from_millis(5)).await;
                            }
                        }
                    }
                    recv_res = wire.sock.recv_from(&mut udp_buf) => {
                        match recv_res {
                            Ok((len, raw_src_addr)) => {
                                let src_addr = unmap_v4_mapped(raw_src_addr);
                                if relay_set.contains_addr(src_addr) {
                                    let opened = wire.obf.unwrap_relay(&udp_buf[..len]);
                                    if let Some(rdv_msg) =
                                        opened.and_then(|msg| rendezvous::decode(&msg))
                                    {
                                        relay_set.record_reply(src_addr, Instant::now());
                                        stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                                        stats.rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
                                        match rdv_msg {
                                            RendezvousMessage::PeerInfo {
                                                node,
                                                reflexive,
                                                record,
                                            } => {
                                                if node == local_node_id {
                                                    continue;
                                                }
                                                // Fail-closed (#83): a signed identity MUST have non-empty ca_pubkeys
                                                // and a verified peer record — never trust peers when ca_public is empty.
                                                // Without a CA, only a node that was asked about.
                                                let trusted = if let Some(ref id) = signed_identity {
                                                    if id.ca_pubkeys.is_empty() {
                                                        false
                                                    } else {
                                                        let now_secs = std::time::SystemTime::now()
                                                            .duration_since(std::time::UNIX_EPOCH)
                                                            .unwrap_or_default()
                                                            .as_secs();
                                                        record.as_ref().is_some_and(|rec| {
                                                            rendezvous::verify_peer_record(
                                                                rec,
                                                                &id.ca_pubkeys,
                                                                &id.cert.network_id,
                                                                now_secs,
                                                            )
                                                        })
                                                    }
                                                } else {
                                                    known_peer_nodes.contains(&node) || is_known(&node)
                                                };
                                                // The record must be that of the node asked about.
                                                let names_node = record.as_ref().is_none_or(|rec| {
                                                    yip_membership::node_id(&rec.cert.member_pubkey) == node
                                                });
                                                if !trusted || !names_node || removed_nodes.contains(&node) {
                                                    continue;
                                                }
                                                upsert_rendezvous_peer(
                                                    &peers,
                                                    &peer_runtime,
                                                    &stats,
                                                    node,
                                                    reflexive,
                                                );
                                                let mut pid = [0u8; 8];
                                                pid.copy_from_slice(&node[..8]);
                                                let mut rt = peer_runtime
                                                    .write()
                                                    .expect("peer runtime lock");
                                                let entry = rt.entry(pid).or_default();
                                                if !entry.seen_relays.contains(&src_addr) {
                                                    entry.seen_relays.push(src_addr);
                                                }
                                                if let Some(ref rec) = record {
                                                    entry.set_static_pub(rec.cert.member_pubkey);
                                                    if let Some(ek) = rec.cert.pq_encaps_key() {
                                                        entry.remote_pq_ek = Some(ek.to_vec());
                                                    }
                                                }
                                            }
                                            RendezvousMessage::PunchHint { node, reflexive } => {
                                                // In CA-backed meshes (#83), ignore unauthenticated
                                                // PunchHints for peers not already verified.
                                                let peer_known = is_known(&node);
                                                if !peer_known {
                                                    continue;
                                                }
                                                upsert_rendezvous_peer(
                                                    &peers,
                                                    &peer_runtime,
                                                    &stats,
                                                    node,
                                                    reflexive,
                                                );
                                                let mut pid = [0u8; 8];
                                                pid.copy_from_slice(&node[..8]);
                                                let mut rt = peer_runtime
                                                    .write()
                                                    .expect("peer runtime lock");
                                                let entry = rt.entry(pid).or_default();
                                                if !entry.seen_relays.contains(&src_addr) {
                                                    entry.seen_relays.push(src_addr);
                                                }
                                            }
                                            RendezvousMessage::RelayDeliver { src, payload } => {
                                                let asked = signed_identity.is_none() && known_peer_nodes.contains(&src);
                                                let peer_known = asked || is_known(&src);
                                                if !peer_known {
                                                    // A handshake from a member not known here yet: the
                                                    // relay has its record, and the sender tries again.
                                                    let now = Instant::now();
                                                    let starts = payload.first().is_some_and(|t| {
                                                        [
                                                            YipPacketType::HandshakeInit as u8,
                                                            YipPacketType::HandshakeFrag as u8,
                                                        ]
                                                        .contains(t)
                                                    });
                                                    if signed_identity.is_some()
                                                        && starts
                                                        && src != local_node_id
                                                        && !removed_nodes.contains(&src)
                                                        && may_ask_about(&mut asked_senders, src_addr, src, now)
                                                    {
                                                        let mut buf = Vec::with_capacity(24);
                                                        rendezvous::encode(
                                                            &RendezvousMessage::Lookup { node: src },
                                                            &mut buf,
                                                        );
                                                        wire.count(wire.to_relay(&buf, src_addr).await);
                                                    }
                                                    continue;
                                                }
                                                let unspecified: SocketAddr =
                                                    SocketAddr::from(([0, 0, 0, 0], 0));
                                                upsert_rendezvous_peer(
                                                    &peers,
                                                    &peer_runtime,
                                                    &stats,
                                                    src,
                                                    unspecified,
                                                );
                                                let mut pid = [0u8; 8];
                                                pid.copy_from_slice(&src[..8]);
                                                {
                                                    let mut rt = peer_runtime
                                                        .write()
                                                        .expect("peer runtime lock");
                                                    let entry = rt.entry(pid).or_default();
                                                    if !entry.seen_relays.contains(&src_addr) {
                                                        entry.seen_relays.push(src_addr);
                                                    }
                                                }
                                                match handle_inbound_handshake_datagram(
                                                    &payload,
                                                    None,
                                                    Some(src),
                                                    local,
                                                    &local_public,
                                                    &mac1_key,
                                                    &own_cert_bytes,
                                                    &signed_identity,
                                                    &removed_nodes,
                                                    &boot_floor_ts,
                                                    &peers,
                                                    &peer_runtime,
                                                    &stats,
                                                    &mut hs_reassembler,
                                                    &mut hs_msg_id,
                                                ) {
                                                    Ok(Some(resp_dgs)) => {
                                                        for dg in resp_dgs {
                                                            let mut relay_buf =
                                                                Vec::with_capacity(dg.len() + 32);
                                                            rendezvous::encode(
                                                                &RendezvousMessage::RelaySend {
                                                                    src: local_node_id,
                                                                    dst: src,
                                                                    payload: dg,
                                                                },
                                                                &mut relay_buf,
                                                            );
                                                            if let Ok(sent) = wire.to_relay(&relay_buf, src_addr)
                                                            .await
                                                            {
                                                                stats
                                                                    .tx_packets
                                                                    .fetch_add(1, Ordering::Relaxed);
                                                                stats.tx_bytes.fetch_add(
                                                                    sent as u64,
                                                                    Ordering::Relaxed,
                                                                );
                                                            }
                                                        }
                                                    }
                                                    Ok(None) => {}
                                                    Err(()) => {
                                                        let inbound = process_inbound_peer_datagram(
                                                            &payload,
                                                            None,
                                                            &peers,
                                                            &peer_runtime,
                                                            &stats,
                                                        );
                                                        if let Some(dg) = inbound.reply {
                                                            let buf = relay_wrapped(local_node_id, src, dg);
                                                            wire.count(wire.to_relay(&buf, src_addr).await);
                                                        }
                                                        if let Some((peer, plaintext)) = inbound.packet {
                                                            if may_deliver(peer, &plaintext) {
                                                                let _ = channel.write_packet(&plaintext).await;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            RendezvousMessage::RegChallenge {
                                                relay_id,
                                                transport,
                                                nonce,
                                            } => {
                                                // Only from a relay that was asked, and once.
                                                let asked = challenged_relays
                                                    .remove(&src_addr)
                                                    .is_some_and(|(at, _)| at.elapsed() < REG_CHALLENGE_WAIT);
                                                let Some(id) = signed_identity.as_ref().filter(|_| asked) else {
                                                    continue;
                                                };
                                                if transport != rendezvous::REG_TRANSPORT_UDP {
                                                    continue;
                                                }
                                                let now_ms = std::time::SystemTime::now()
                                                    .duration_since(std::time::UNIX_EPOCH)
                                                    .unwrap_or_default()
                                                    .as_millis() as u64;
                                                rdv_seq = now_ms.max(rdv_seq.saturating_add(1));
                                                let msg = rendezvous::build_register_signed(
                                                    id,
                                                    local_endpoint.into_iter().collect(),
                                                    rdv_seq,
                                                    &relay_id,
                                                    &nonce,
                                                );
                                                let mut buf = Vec::with_capacity(512);
                                                rendezvous::encode(&msg, &mut buf);
                                                wire.count(wire.to_relay(&buf, src_addr).await);
                                            }
                                            _ => {}
                                        }
                                        continue;
                                    }
                                }

                                let Some((dg, session)) =
                                    wire.open_from_peer(src_addr, &udp_buf[..len])
                                else {
                                    continue;
                                };
                                match handle_inbound_handshake_datagram(
                                    &dg,
                                    Some(src_addr),
                                    None,
                                    local,
                                    &local_public,
                                    &mac1_key,
                                    &own_cert_bytes,
                                    &signed_identity,
                                    &removed_nodes,
                                    &boot_floor_ts,
                                    &peers,
                                    &peer_runtime,
                                    &stats,
                                    &mut hs_reassembler,
                                    &mut hs_msg_id,
                                ) {
                                    Ok(Some(resp_dgs)) => {
                                        for dg in resp_dgs {
                                            if let Ok(sent) =
                                                wire.to_peer(&dg, src_addr, None).await
                                            {
                                                stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                                stats
                                                    .tx_bytes
                                                    .fetch_add(sent as u64, Ordering::Relaxed);
                                            }
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(()) => {
                                        let inbound = process_inbound_peer_datagram(
                                            &dg,
                                            Some(src_addr),
                                            &peers,
                                            &peer_runtime,
                                            &stats,
                                        );
                                        let answers = inbound
                                            .reply
                                            .map(|dg| (dg, src_addr))
                                            .into_iter()
                                            .chain(inbound.challenges);
                                        for (dg, dst) in answers {
                                            wire.count(wire.to_peer(&dg, dst, session).await);
                                        }
                                        if let Some((peer, plaintext)) = inbound.packet {
                                            if may_deliver(peer, &plaintext) {
                                                let _ = channel.write_packet(&plaintext).await;
                                            }
                                        }
                                    }
                                }
                            }
                            Err(_) => {
                                tokio::time::sleep(tokio::time::Duration::from_millis(5)).await;
                            }
                        }
                    }
                    _ = keepalive_interval.tick() => {
                        if relay_set.lookup_due(Instant::now()) {
                            resolve_relays(relay_set.wanted(), &relays_tx);
                        }
                        if config.keepalive_interval_secs > 0 {
                            // An idle peer hears from us too, as from yipd: an
                            // empty packet goes out with the next probe.
                            for rt in peer_runtime.write().expect("peer runtime lock").values_mut() {
                                rt.owes_answer |= rt.wire_session.is_some();
                            }
                        }
                        if !relay_set.is_empty() {
                            let mut reg_buf = Vec::with_capacity(256);
                            rendezvous::encode(&build_reg_msg(&mut rdv_seq), &mut reg_buf);
                            let probe_liveness = relay_set.slots().len() > 1;
                            let mut self_lookup = Vec::with_capacity(24);
                            if probe_liveness {
                                rendezvous::encode(
                                    &RendezvousMessage::Lookup {
                                        node: local_node_id,
                                    },
                                    &mut self_lookup,
                                );
                            }
                            let now = Instant::now();
                            for rdv_addr in relay_set.all_addrs() {
                                if signed_identity.is_some() {
                                    challenged_relays.insert(rdv_addr, (now, 1));
                                }
                                if let Ok(sent) = wire.to_relay(&reg_buf, rdv_addr).await {
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                }
                                if probe_liveness {
                                    if let Ok(sent) =
                                        wire.to_relay(&self_lookup, rdv_addr).await
                                    {
                                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                        stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                        relay_set.mark_probe_sent(rdv_addr, now);
                                    }
                                }
                                for &peer_node in &known_peer_nodes {
                                    let mut lookup_buf = Vec::with_capacity(24);
                                    rendezvous::encode(
                                        &RendezvousMessage::Lookup { node: peer_node },
                                        &mut lookup_buf,
                                    );
                                    if let Ok(sent) =
                                        wire.to_relay(&lookup_buf, rdv_addr).await
                                    {
                                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                        stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                        if config.keepalive_interval_secs > 0 {
                            let keepalive_frames = {
                                let mut frames = Vec::new();
                                let mut p_guard = peers.write().expect("peers lock");
                                let rt_guard = peer_runtime.read().expect("peer runtime lock");
                                for peer in p_guard.iter_mut() {
                                    // Never emit legacy PACKET_TYPE_DECOY (0x05 == HandshakeFrag)
                                    // for peers with zeroed keys, port 0, or real PQNoise sessions.
                                    let has_ws = rt_guard
                                        .get(&peer.peer_id)
                                        .is_some_and(|r| r.wire_session.is_some());
                                    if peer.traffic_secret == [0u8; 32]
                                        || peer.endpoint.port() == 0
                                        || has_ws
                                    {
                                        continue;
                                    }
                                    peer.send_counter += 1;
                                    let nonce = peer.send_counter;
                                    let header = PacketHeader {
                                        packet_type: PACKET_TYPE_DECOY,
                                        flags: 0,
                                        epoch: peer.epoch,
                                        nonce,
                                        sender_id: local_sender_id,
                                        payload_len: 0,
                                    };
                                    let wire_frame = encode_packet(&peer.traffic_secret, &header, &[]);
                                    frames.push((wire_frame, peer.endpoint));
                                }
                                frames
                            };

                            for (wire_frame, endpoint) in keepalive_frames {
                                let _ = wire.to_peer(&wire_frame, endpoint, None).await;
                            }
                        }
                    }
                }
            }
        });

        MobileTunnelHandle {
            shutdown_tx,
            lookup_tx,
            netmap_tx,
            channel_tx,
            network_tx,
            rekey_tx,
            local_node_id,
            local_public,
            local_pq_ek,
            stats: self.stats,
            peers: self.peers,
            peer_runtime: self.peer_runtime,
            routing_table: self.routing_table,
            local_addr,
            state_machine,
            ctrl_sync,
            ctrl_fwd_handle: Arc::new(Mutex::new(ctrl_fwd_handle)),
            join_handle: Arc::new(Mutex::new(Some(join_handle))),
        }
    }
}

/// Control handle for querying metrics and gracefully terminating an active mobile tunnel.
#[derive(Clone)]
pub struct MobileTunnelHandle {
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    lookup_tx: tokio::sync::mpsc::UnboundedSender<Vec<NodeId>>,
    netmap_tx: tokio::sync::mpsc::UnboundedSender<NetmapDelta>,
    channel_tx: tokio::sync::mpsc::UnboundedSender<Box<dyn PacketChannel>>,
    network_tx: tokio::sync::mpsc::UnboundedSender<()>,
    rekey_tx: tokio::sync::mpsc::UnboundedSender<Option<[u8; 8]>>,
    local_node_id: NodeId,
    local_public: [u8; 32],
    local_pq_ek: Vec<u8>,
    stats: Arc<MobileStatsInner>,
    peers: Arc<RwLock<Vec<MobilePeer>>>,
    local_addr: Arc<RwLock<Option<SocketAddr>>>,
    peer_runtime: Arc<RwLock<HashMap<[u8; 8], PeerRuntimeState>>>,
    routing_table: Arc<RwLock<NetmapRoutingTable>>,
    state_machine: TunnelStateMachine,
    ctrl_sync: Option<Arc<CtrlSyncClient>>,
    ctrl_fwd_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    join_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

fn decode_hex_vec(raw: &str) -> Result<Vec<u8>, String> {
    let clean = raw.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_bytes().as_chunks::<2>().0 {
        let hi = (chunk[0] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())? as u8;
        let lo = (chunk[1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn decode_node_id_hex(hex_str: &str) -> Option<NodeId> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let idx = i * 2;
        *slot = u8::from_str_radix(&trimmed[idx..idx + 2], 16).ok()?;
    }
    Some(out)
}

impl MobileTunnelHandle {
    /// Moves the running tunnel to a new network interface. Sessions and peers
    /// stay as they are.
    pub fn replace_channel(&self, channel: Box<dyn PacketChannel>) -> bool {
        self.channel_tx.send(channel).is_ok()
    }

    /// Tells the tunnel that the device is on another network, or woke up. It
    /// opens a new socket, looks its relays up again and contacts them and its
    /// peers at once. Sessions stay.
    pub fn network_changed(&self) {
        let _ = self.network_tx.send(());
    }

    /// Applies a `yip-ctrl` [`NetmapDelta`] live to this tunnel (updating relay pairs
    /// and mesh peers without restarting the tunnel).
    pub fn apply_netmap_delta(&self, delta: NetmapDelta) {
        let _ = self.netmap_tx.send(delta);
    }

    /// Queues rendezvous `Lookup` requests for the given peer node IDs.
    pub fn lookup_peers(&self, node_ids: Vec<NodeId>) {
        if !node_ids.is_empty() {
            let _ = self.lookup_tx.send(node_ids);
        }
    }

    /// Parses 32-character hex node IDs and queues rendezvous `Lookup` requests.
    pub fn lookup_peers_hex(&self, hex_ids: &[String]) -> usize {
        let parsed: Vec<NodeId> = hex_ids
            .iter()
            .filter_map(|s| decode_node_id_hex(s))
            .collect();
        let count = parsed.len();
        self.lookup_peers(parsed);
        count
    }
    /// Signals the tunnel engine to shut down all async processing loops.
    pub fn stop(&self) {
        if let Some(ref c) = self.ctrl_sync {
            c.stop();
        }
        if let Ok(mut guard) = self.ctrl_fwd_handle.lock() {
            if let Some(h) = guard.take() {
                h.abort();
            }
        }
        let _ = self.shutdown_tx.send(true);
        self.state_machine.disconnect();
        if let Ok(guard) = self.join_handle.lock() {
            if let Some(ref handle) = *guard {
                handle.abort();
            }
        }
    }

    /// Returns the current shared tunnel lifecycle state.
    pub fn state(&self) -> TunnelState {
        self.state_machine.state()
    }

    /// Subscribes a callback to shared tunnel state transitions.
    pub fn subscribe_state(&self, cb: StateCallback) {
        self.state_machine.subscribe(cb);
    }

    /// Returns this node's static X25519 public key.
    pub fn local_public_key(&self) -> [u8; 32] {
        self.local_public
    }

    /// Returns this node's ML-KEM-768 encapsulation public key for PQNoise IK handshakes.
    pub fn local_pq_ek(&self) -> &[u8] {
        &self.local_pq_ek
    }

    /// Triggers an immediate forward-secrecy PQNoise IK + ML-KEM-768 rekey with `peer_id` (#63).
    pub fn rekey_peer(&self, peer_id: [u8; 8]) {
        let _ = self.rekey_tx.send(Some(peer_id));
    }

    /// Triggers an immediate forward-secrecy PQNoise IK + ML-KEM-768 rekey with all peers (#63).
    pub fn rekey_all(&self) {
        let _ = self.rekey_tx.send(None);
    }

    /// Returns `(session_generation, conn_tag)` for a peer with an active `YipWireSession` (#63).
    pub fn peer_session_info(&self, peer_id: [u8; 8]) -> Option<(u64, u64)> {
        let rt_guard = self.peer_runtime.read().ok()?;
        let rt = rt_guard.get(&peer_id)?;
        let ws = rt.wire_session.as_ref()?;
        Some((rt.session_generation, ws.conn_tag))
    }

    /// Attaches a negotiated `YipWireSession` (PQNoise + `yip-wire`) to a peer.
    pub fn attach_wire_session(&self, peer_id: [u8; 8], session: YipWireSession) {
        let mut rt_guard = self.peer_runtime.write().expect("peer runtime lock");
        let entry = rt_guard.entry(peer_id).or_default();
        if let Some(srtt_ms) = session.rtt.srtt_ms() {
            entry.rtt_ms = Some(srtt_ms as f64);
        }
        entry.wire_session = Some(session);
        entry.last_handshake_secs = Some(now_epoch_secs());
        entry.pq_state = "PQNoise_IKpsk2 + ML-KEM-768".to_string();
    }

    /// Queries current tunnel performance and security metrics snapshot.
    pub fn stats(&self) -> MobileStats {
        let now_secs = now_epoch_secs();
        // Locked in this order everywhere: peers, then runtime state.
        let peers_guard = self.peers.read();
        let rt_guard = self.peer_runtime.read().ok();
        let peers_summary: Vec<MobilePeerSummary> = peers_guard
            .as_ref()
            .map(|peers| {
                peers
                    .iter()
                    .map(|p| {
                        let mut id_hex = String::with_capacity(16);
                        for b in p.peer_id {
                            id_hex.push_str(&format!("{b:02x}"));
                        }
                        let alias_len = 6.min(id_hex.len());
                        let rt = rt_guard.as_ref().and_then(|m| m.get(&p.peer_id));
                        let handshake_seen = rt.and_then(|r| r.last_handshake_secs).is_some();
                        let handshake_secs_ago = rt
                            .and_then(|r| r.last_handshake_secs)
                            .map(|ts| now_secs.saturating_sub(ts))
                            .unwrap_or(0);
                        let rtt_ms = rt.and_then(|r| r.rtt_ms);
                        let pq_kyber_state = rt
                            .map(|r| r.pq_state.clone())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| PQ_STATE_UNKNOWN.to_string());
                        let controller_name = rt
                            .and_then(|r| r.peer_name.clone())
                            .filter(|s| !s.is_empty());
                        let name_unverified = controller_name.is_some();
                        let alias = controller_name
                            .unwrap_or_else(|| format!("peer-{}", &id_hex[..alias_len]));
                        MobilePeerSummary {
                            id: id_hex.clone(),
                            endpoint: p.endpoint.to_string(),
                            rtt_ms,
                            handshake_secs_ago,
                            pq_kyber_state,
                            alias,
                            name_unverified,
                            handshake_seen,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut peer_routes: Vec<String> = rt_guard
            .iter()
            .flat_map(|m| m.values())
            .filter_map(|rt| rt.overlay_addr)
            .map(|addr| format!("{addr}/128"))
            .collect();
        peer_routes.sort_unstable();

        let (self_ipv4, self_ipv6, routes_v4, routes_v6) = self
            .routing_table
            .read()
            .map(|tbl| {
                (
                    tbl.self_ipv4.clone(),
                    tbl.self_ipv6.clone(),
                    tbl.all_routes_v4(),
                    tbl.all_routes_v6(),
                )
            })
            .unwrap_or_default();

        MobileStats {
            rx_bytes: self.stats.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.stats.tx_bytes.load(Ordering::Relaxed),
            rx_packets: self.stats.rx_packets.load(Ordering::Relaxed),
            tx_packets: self.stats.tx_packets.load(Ordering::Relaxed),
            replay_drops: self.stats.replay_drops.load(Ordering::Relaxed),
            active_peers: self.stats.active_peers.load(Ordering::Relaxed),
            local_node_id: encode_hex(&self.local_node_id),
            peers: peers_summary,
            self_ipv4,
            self_ipv6,
            routes_v4,
            routes_v6,
            peer_routes,
        }
    }

    /// Returns true if the tunnel event loop has not received a stop signal.
    pub fn is_running(&self) -> bool {
        !*self.shutdown_tx.borrow()
    }

    /// Returns the local socket address if bound.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        *self.local_addr.read().expect("local address lock")
    }

    /// Returns a copy of the current active peer list.
    pub fn peers(&self) -> Vec<MobilePeer> {
        self.peers.read().expect("peers read lock").clone()
    }

    /// Looks up the current remote endpoint socket address for a given peer ID.
    pub fn peer_endpoint(&self, peer_id: &[u8; 8]) -> Option<SocketAddr> {
        self.peers
            .read()
            .expect("peers read lock")
            .iter()
            .find(|p| &p.peer_id == peer_id)
            .map(|p| p.endpoint)
    }
}

#[cfg(test)]
mod rendezvous_helper_tests {
    use super::*;

    #[test]
    fn resolve_rendezvous_endpoint_handles_literals_names_and_garbage() {
        assert_eq!(resolve_rendezvous_endpoint(""), None);
        assert_eq!(resolve_rendezvous_endpoint("   "), None);
        assert_eq!(
            resolve_rendezvous_endpoint(" 203.0.113.7:4444 "),
            Some("203.0.113.7:4444".parse().unwrap())
        );
        assert_eq!(
            resolve_rendezvous_endpoint("[fd00::1]:4444"),
            Some("[fd00::1]:4444".parse().unwrap())
        );
        let local = resolve_rendezvous_endpoint("localhost:4444").expect("localhost resolves");
        assert_eq!(local.port(), 4444);
        assert!(local.ip().is_loopback());
        assert_eq!(resolve_rendezvous_endpoint("no port here"), None);
    }

    #[test]
    fn exit_node_mode_accepts_aliases_only() {
        for mode in [
            "ExitNode",
            "exit",
            "VPN",
            "fullexitnode",
            "full",
            "exit_node",
            " exit-node ",
        ] {
            assert!(is_exit_node_mode(mode), "{mode} should be exit mode");
        }
        for mode in ["mesh", "MeshOnly", "SplitTunnel", ""] {
            assert!(!is_exit_node_mode(mode), "{mode} should not be exit mode");
        }
    }

    #[test]
    fn mesh_overlay_detection_needs_ipv6_to_fd_prefix() {
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[24] = 0xfd;
        assert!(is_mesh_overlay_packet(&v6));
        v6[24] = 0x20;
        assert!(!is_mesh_overlay_packet(&v6));
        assert!(!is_mesh_overlay_packet(&[]));
        assert!(!is_mesh_overlay_packet(&[0x60; 39]));
        let mut v4 = vec![0u8; 40];
        v4[0] = 0x45;
        v4[24] = 0xfd;
        assert!(!is_mesh_overlay_packet(&v4));
    }

    #[test]
    fn each_relay_is_asked_about_a_few_unknown_senders_at_a_time() {
        let (a, b) = (
            "192.0.2.1:1".parse().unwrap(),
            "192.0.2.2:1".parse().unwrap(),
        );
        let mut asked = HashMap::new();
        let t = Instant::now();
        for i in 0..MAX_ASKED_SENDERS as u8 {
            assert!(may_ask_about(&mut asked, a, [i; 16], t));
            assert!(!may_ask_about(&mut asked, a, [i; 16], t));
        }
        assert!(!may_ask_about(&mut asked, a, [99; 16], t));
        assert!(may_ask_about(&mut asked, b, [0; 16], t), "another relay");
        assert!(!may_ask_about(
            &mut asked,
            a,
            [0; 16],
            t + ASK_AGAIN_AFTER / 2
        ));
        assert!(may_ask_about(&mut asked, a, [0; 16], t + ASK_AGAIN_AFTER));
    }

    #[test]
    fn a_lone_peer_gets_a_family_without_routes() {
        let peers = [MobilePeer::new([1; 8], VIA_RELAY, [0; 32])];
        let mut v4 = vec![0u8; 20];
        v4[0] = 0x45;
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        let none = NetmapRoutingTable::new();
        let sent =
            |pkt: &[u8], has_ca| peer_for_packet(pkt, &peers, &HashMap::new(), &none, has_ca);
        assert_eq!(sent(&v4, true), Some(0));
        assert_eq!(sent(&v6, true), None);
        assert_eq!(sent(&v6, false), Some(0));
        let two = [
            peers[0].clone(),
            MobilePeer::new([2; 8], VIA_RELAY, [0; 32]),
        ];
        assert_eq!(
            peer_for_packet(&v4, &two, &HashMap::new(), &none, false),
            None
        );
    }

    #[test]
    fn node_id_hex_round_trips_and_rejects_bad_input() {
        let id: NodeId = [
            0x00, 0x01, 0x0a, 0xff, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0,
            0xb0, 0xc0,
        ];
        let hex = encode_hex(&id);
        assert_eq!(hex, "00010aff102030405060708090a0b0c0");
        assert_eq!(decode_node_id_hex(&hex), Some(id));
        assert_eq!(decode_node_id_hex(&format!("  {hex}\n")), Some(id));
        assert_eq!(decode_node_id_hex(&hex.to_uppercase()), Some(id));
        assert_eq!(decode_node_id_hex(&hex[..30]), None);
        assert_eq!(decode_node_id_hex("zz010aff102030405060708090a0b0c0"), None);
        assert_eq!(encode_hex(&[]), "");
    }
}
