#![deny(unsafe_code)]

//! `yip-ctrl` on-device enrollment and resumable chunked-NDJSON netmap sync (#75, #89).
//!
//! Private keys are always generated on the device (`DeviceKeys::generate`) and
//! never carried in QR codes or invitation URLs. `CtrlEnrollRequest` transmits
//! only public keys plus the operator-issued enrollment ticket.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use tokio::sync::mpsc;
use yip_proto::ctrl::{
    ctrl_request_signing_bytes, format_yip_sig_header, CtrlEnrollRequest, CtrlEnrollResponse,
    CtrlHeartbeat, NetmapDelta,
};

const MIN_RECONNECT_MS: u64 = 1_000;
const MAX_RECONNECT_MS: u64 = 30_000;
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const SYNC_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum HTTP response body or single NDJSON frame accepted from `yip-ctrl` (16 MiB).
const MAX_CTRL_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Fresh cryptographic identity generated on-device before enrolling with `yip-ctrl`.
#[derive(Clone)]
pub struct DeviceKeys {
    pub local_private: [u8; 32],
    pub local_public: [u8; 32],
    pub pq_public_key: Vec<u8>,
    pub sign_private: [u8; 32],
    pub sign_public: [u8; 32],
}

impl std::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKeys")
            .field("local_public", &hex_encode(&self.local_public))
            .field("sign_public", &hex_encode(&self.sign_public))
            .field("pq_public_len", &self.pq_public_key.len())
            .finish()
    }
}

impl DeviceKeys {
    /// Generates a brand-new X25519, ML-KEM-768, and Ed25519 identity using OS CSPRNG.
    pub fn generate() -> Result<Self, String> {
        let kp = yip_crypto::generate_keypair();
        let (pq_ek, _) =
            yip_crypto::derive_pq_keypair(&kp.private, yip_crypto::PqKemAlgorithm::MlKem768);
        let mut sign_private = [0u8; 32];
        getrandom::fill(&mut sign_private).map_err(|e| format!("os rng failed: {e}"))?;
        let signing = SigningKey::from_bytes(&sign_private);
        Ok(Self {
            local_private: kp.private,
            local_public: kp.public,
            pq_public_key: pq_ek.as_bytes().to_vec(),
            sign_private,
            sign_public: signing.verifying_key().to_bytes(),
        })
    }

    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.sign_private)
    }
}

/// Result of enrolling a device with `yip-ctrl`.
#[derive(Debug, Clone)]
pub struct CtrlEnrollment {
    pub control_url: String,
    pub response: CtrlEnrollResponse,
    pub keys: DeviceKeys,
}

/// Parsed controller HTTP endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtrlEndpoint {
    pub host_port: String,
    pub host_header: String,
    pub base_path: String,
}

/// Parses a controller URL (`http://host:port[/prefix]` or bare `host:port`).
pub fn parse_ctrl_url(raw: &str) -> Result<CtrlEndpoint, String> {
    let trimmed = raw.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        return Err(
            "https:// direct TLS requires a local TLS terminator or http:// upstream; \
             use http://host:port"
                .into(),
        );
    } else {
        trimmed
    };
    let rest = rest.trim_end_matches('/');
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err(format!("invalid control URL '{raw}': missing host"));
    }
    let host_port =
        if authority.contains(':') && (!authority.starts_with('[') || authority.contains("]:")) {
            authority.to_string()
        } else {
            format!("{authority}:80")
        };
    Ok(CtrlEndpoint {
        host_port,
        host_header: authority.to_string(),
        base_path,
    })
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub(crate) fn hex_decode_32(raw: &str) -> Result<[u8; 32], String> {
    let clean = raw.trim();
    if clean.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", clean.len()));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in clean.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (chunk[0] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())? as u8;
        let lo = (chunk[1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())? as u8;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random_nonce_hex() -> String {
    let mut buf = [0u8; 8];
    let _ = getrandom::fill(&mut buf);
    hex_encode(&buf)
}

fn sign_auth(node_id: &str, sk: &SigningKey, method: &str, target: &str, body: &[u8]) -> String {
    let ts = now_unix();
    let nonce = random_nonce_hex();
    let msg = ctrl_request_signing_bytes(method, target, ts, &nonce, body);
    let sig = sk.sign(&msg).to_bytes();
    format_yip_sig_header(node_id, ts, &nonce, &sig)
}

fn http_request(
    ep: &CtrlEndpoint,
    method: &str,
    path_and_query: &str,
    auth: Option<&str>,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let mut stream =
        TcpStream::connect(&ep.host_port).map_err(|e| format!("connect {}: {e}", ep.host_port))?;
    let _ = stream.set_read_timeout(Some(HTTP_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));
    let full_target = format!("{}{}", ep.base_path, path_and_query);

    let mut req = format!(
        "{method} {full_target} HTTP/1.1\r\n\
         Host: {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        ep.host_header,
        body.len()
    );
    if let Some(a) = auth {
        req.push_str(&format!("Authorization: {a}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write request: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("read status: {e}"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed HTTP status line: {status_line}"))?
        .parse()
        .map_err(|_| format!("invalid HTTP status code: {status_line}"))?;

    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("read header: {e}"))?;
        if n == 0 || line.trim_end_matches(['\r', '\n']).is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    if content_len > MAX_CTRL_BODY_BYTES {
        return Err(format!(
            "controller response body too large ({content_len} > {MAX_CTRL_BODY_BYTES})"
        ));
    }
    let mut resp_body = vec![0u8; content_len];
    if content_len > 0 {
        reader
            .read_exact(&mut resp_body)
            .map_err(|e| format!("read body: {e}"))?;
    }
    Ok((status, resp_body))
}

fn send_heartbeat(
    ep: &CtrlEndpoint,
    mesh_id: &str,
    node_id: &str,
    sign_key: &SigningKey,
    advertised_endpoint: Option<&str>,
) {
    let hb_path = format!("/v1/meshes/{mesh_id}/heartbeat");
    let hb_full = format!("{}{}", ep.base_path, hb_path);
    let hb_body = serde_json::to_vec(&CtrlHeartbeat {
        endpoint: advertised_endpoint.map(ToOwned::to_owned),
        listen_port: None,
    })
    .unwrap_or_default();
    let hb_auth = sign_auth(node_id, sign_key, "POST", &hb_full, &hb_body);
    let _ = http_request(ep, "POST", &hb_path, Some(&hb_auth), &hb_body);
}

/// Enrolls this device with `yip-ctrl` using freshly generated on-device keys.
///
/// Only public keys and the enrollment ticket leave the device; private keys
/// stay local in `CtrlEnrollment::keys`.
pub fn enroll_with_controller(
    control_url: &str,
    ticket: &str,
    device_name: Option<String>,
    endpoint: Option<String>,
) -> Result<CtrlEnrollment, String> {
    let keys = DeviceKeys::generate()?;
    enroll_with_keys(control_url, ticket, keys, device_name, endpoint)
}

/// Enrolls with `yip-ctrl` using caller-provided `DeviceKeys`.
pub fn enroll_with_keys(
    control_url: &str,
    ticket: &str,
    keys: DeviceKeys,
    device_name: Option<String>,
    endpoint: Option<String>,
) -> Result<CtrlEnrollment, String> {
    let ep = parse_ctrl_url(control_url)?;
    let req = CtrlEnrollRequest {
        ticket: ticket.trim().to_string(),
        public_key: hex_encode(&keys.local_public),
        sign_pubkey: hex_encode(&keys.sign_public),
        pq_public_key: Some(hex_encode(&keys.pq_public_key)),
        endpoint,
        name: device_name,
        listen_port: None,
    };
    let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    let (status, resp_bytes) = http_request(&ep, "POST", "/v1/enroll", None, &body)?;
    if status != 200 {
        return Err(format!(
            "controller enroll failed (HTTP {status}): {}",
            String::from_utf8_lossy(&resp_bytes)
        ));
    }
    let response: CtrlEnrollResponse =
        serde_json::from_slice(&resp_bytes).map_err(|e| format!("decode enroll response: {e}"))?;
    Ok(CtrlEnrollment {
        control_url: control_url.trim().to_string(),
        response,
        keys,
    })
}

/// Reads HTTP/1.1 chunked NDJSON frames from `reader`, buffering across chunk
/// boundaries so reverse proxies that split or coalesce chunks never break JSON
/// decoding.
pub(crate) fn read_chunked_ndjson<R: BufRead, F>(
    reader: &mut R,
    stop: &AtomicBool,
    mut on_delta: F,
) -> Result<(), String>
where
    F: FnMut(NetmapDelta) -> bool,
{
    let mut line_buf: Vec<u8> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| format!("read chunk size: {e}"))?;
        if n == 0 {
            return Err("sync stream closed by server".into());
        }
        let size_str = size_line.trim().split(';').next().unwrap_or("").trim();
        if size_str.is_empty() {
            continue;
        }
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|e| format!("invalid chunk size '{size_str}': {e}"))?;
        if chunk_len == 0 {
            if line_buf.iter().any(|b| !b.is_ascii_whitespace()) {
                let delta: NetmapDelta = serde_json::from_slice(&line_buf)
                    .map_err(|e| format!("decode trailing NetmapDelta: {e}"))?;
                let _ = on_delta(delta);
            }
            return Ok(());
        }
        if chunk_len > MAX_CTRL_BODY_BYTES
            || line_buf.len().saturating_add(chunk_len) > MAX_CTRL_BODY_BYTES
        {
            return Err(format!(
                "sync chunk/frame exceeds {MAX_CTRL_BODY_BYTES} byte limit"
            ));
        }
        let start = line_buf.len();
        line_buf.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut line_buf[start..])
            .map_err(|e| format!("read chunk body: {e}"))?;
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);

        while let Some(nl) = line_buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = line_buf.drain(..=nl).collect();
            if !line.iter().any(|b| !b.is_ascii_whitespace()) {
                continue;
            }
            let delta: NetmapDelta =
                serde_json::from_slice(&line).map_err(|e| format!("decode NetmapDelta: {e}"))?;
            if !on_delta(delta) {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Handle to the background resumable `yip-ctrl` sync thread.
pub struct CtrlSyncClient {
    last_rev: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

impl std::fmt::Debug for CtrlSyncClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtrlSyncClient")
            .field("last_rev", &self.last_rev.load(Ordering::Relaxed))
            .finish()
    }
}

impl Drop for CtrlSyncClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl CtrlSyncClient {
    /// Spawns a background resumable sync thread and returns the client handle
    /// plus an async receiver delivering [`NetmapDelta`] updates.
    pub fn start(
        control_url: String,
        mesh_id: String,
        node_id: String,
        sign_key: SigningKey,
        initial_rev: u64,
        advertised_endpoint: Option<String>,
    ) -> Result<(Self, mpsc::UnboundedReceiver<NetmapDelta>), String> {
        let ep = parse_ctrl_url(&control_url)?;
        let (tx, rx) = mpsc::unbounded_channel();
        let last_rev = Arc::new(AtomicU64::new(initial_rev));
        let stop = Arc::new(AtomicBool::new(false));
        let rev_bg = Arc::clone(&last_rev);
        let stop_bg = Arc::clone(&stop);

        std::thread::Builder::new()
            .name("yip-core-ctrl-sync".into())
            .spawn(move || {
                sync_loop(
                    ep,
                    mesh_id,
                    node_id,
                    sign_key,
                    advertised_endpoint,
                    rev_bg,
                    stop_bg,
                    tx,
                );
            })
            .map_err(|e| format!("spawn yip-core-ctrl-sync thread: {e}"))?;

        Ok((Self { last_rev, stop }, rx))
    }

    pub fn last_rev(&self) -> u64 {
        self.last_rev.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
fn sync_loop(
    ep: CtrlEndpoint,
    mesh_id: String,
    node_id: String,
    sign_key: SigningKey,
    advertised_endpoint: Option<String>,
    last_rev: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<NetmapDelta>,
) {
    let mut backoff_ms = MIN_RECONNECT_MS;
    while !stop.load(Ordering::Relaxed) {
        send_heartbeat(
            &ep,
            &mesh_id,
            &node_id,
            &sign_key,
            advertised_endpoint.as_deref(),
        );

        let since = last_rev.load(Ordering::Relaxed);
        match stream_sync_once(
            &ep,
            &mesh_id,
            &node_id,
            &sign_key,
            advertised_endpoint.as_deref(),
            since,
            &last_rev,
            &stop,
            &tx,
        ) {
            Ok(()) => {
                backoff_ms = MIN_RECONNECT_MS;
            }
            Err(_) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let sleep_step = Duration::from_millis(100);
                let mut slept = 0u64;
                while slept < backoff_ms && !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(sleep_step);
                    slept += 100;
                }
                backoff_ms = (backoff_ms * 2).min(MAX_RECONNECT_MS);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_sync_once(
    ep: &CtrlEndpoint,
    mesh_id: &str,
    node_id: &str,
    sign_key: &SigningKey,
    advertised_endpoint: Option<&str>,
    since_rev: u64,
    last_rev: &Arc<AtomicU64>,
    stop: &Arc<AtomicBool>,
    tx: &mpsc::UnboundedSender<NetmapDelta>,
) -> Result<(), String> {
    let mut stream =
        TcpStream::connect(&ep.host_port).map_err(|e| format!("connect {}: {e}", ep.host_port))?;
    let _ = stream.set_read_timeout(Some(SYNC_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));

    let path = format!("/v1/meshes/{mesh_id}/sync?since={since_rev}");
    let full_target = format!("{}{}", ep.base_path, path);
    let auth = sign_auth(node_id, sign_key, "GET", &full_target, b"");
    let req = format!(
        "GET {full_target} HTTP/1.1\r\n\
         Host: {}\r\n\
         Authorization: {auth}\r\n\r\n",
        ep.host_header
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write sync request: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("read sync status: {e}"))?;
    if !status_line.contains(" 200 ") {
        return Err(format!("sync HTTP error: {}", status_line.trim()));
    }
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("read sync header: {e}"))?;
        if n == 0 || line.trim_end_matches(['\r', '\n']).is_empty() {
            break;
        }
    }

    read_chunked_ndjson(&mut reader, stop, |delta| {
        if delta.rev > last_rev.load(Ordering::Relaxed) {
            last_rev.store(delta.rev, Ordering::Relaxed);
        }
        if delta.keepalive {
            send_heartbeat(ep, mesh_id, node_id, sign_key, advertised_endpoint);
            return true;
        }
        tx.send(delta).is_ok()
    })
}
