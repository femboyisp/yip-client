#![deny(unsafe_code)]

//! `yip-ctrl` on-device enrollment and resumable chunked-NDJSON netmap sync (#75, #89).
//!
//! Private keys are always generated on the device (`DeviceKeys::generate`) and
//! never carried in QR codes or invitation URLs. `CtrlEnrollRequest` transmits
//! only public keys plus the operator-issued enrollment ticket.
//!
//! Note: direct `https://` TLS is not yet implemented in this lightweight client
//! (tracked as a follow-up before production mobile controller enrollment).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use tokio::sync::mpsc;
use yip_proto::ctrl::{
    ctrl_request_signing_bytes, format_yip_sig_header, CtrlEnrollRequest, CtrlEnrollResponse,
    CtrlHeartbeat, NetmapDelta,
};

const MIN_RECONNECT_MS: u64 = 1_000;
const MAX_RECONNECT_MS: u64 = 30_000;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const SYNC_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum bytes accepted in a single HTTP status/header/chunk-size line (8 KiB).
const MAX_LINE_BYTES: usize = 8 * 1024;
/// Maximum HTTP response headers accepted per response.
const MAX_HEADERS: usize = 64;
/// Maximum HTTP response body or single NDJSON frame accepted from `yip-ctrl` (16 MiB).
const MAX_CTRL_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Fresh cryptographic identity generated on-device before enrolling with `yip-ctrl`.
#[derive(Clone)]
pub struct DeviceKeys {
    pub local_private: [u8; 32],
    /// ML-KEM seed behind `pq_public_key`, as yipd's `local_pq_seed`.
    pub local_pq_seed: [u8; 64],
    pub local_public: [u8; 32],
    pub pq_public_key: Vec<u8>,
    pub sign_private: [u8; 32],
    pub sign_public: [u8; 32],
}

impl Drop for DeviceKeys {
    fn drop(&mut self) {
        self.local_private.fill(0);
        self.local_pq_seed.fill(0);
        self.sign_private.fill(0);
    }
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
        let pq_seed = yip_crypto::generate_pq_seed();
        let (pq_ek, _) = yip_crypto::generate_pq_keypair_from_seed_for_algo(
            yip_crypto::PqKemAlgorithm::MlKem768,
            &pq_seed,
        );
        let mut sign_private = [0u8; 32];
        getrandom::fill(&mut sign_private).map_err(|e| format!("os rng failed: {e}"))?;
        let signing = SigningKey::from_bytes(&sign_private);
        Ok(Self {
            local_private: kp.private,
            local_pq_seed: *pq_seed,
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

fn validate_http_token(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return Err(format!(
            "invalid {label}: contains control/whitespace chars"
        ));
    }
    Ok(())
}

/// Parses a controller URL (`http://host:port[/prefix]` or bare `host:port`).
pub fn parse_ctrl_url(raw: &str) -> Result<CtrlEndpoint, String> {
    let trimmed = raw.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!(
            "invalid control URL '{raw}': contains control/whitespace characters"
        ));
    }
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        return Err(
            "https:// direct TLS is not yet supported by yip-core ctrl client; \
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

fn random_nonce_hex() -> Result<String, String> {
    let mut buf = [0u8; 8];
    getrandom::fill(&mut buf).map_err(|e| format!("os rng failed: {e}"))?;
    Ok(hex_encode(&buf))
}

fn sign_auth(
    node_id: &str,
    sk: &SigningKey,
    method: &str,
    target: &str,
    body: &[u8],
) -> Result<String, String> {
    let ts = now_unix();
    let nonce = random_nonce_hex()?;
    let msg = ctrl_request_signing_bytes(method, target, ts, &nonce, body);
    let sig = sk.sign(&msg).to_bytes();
    Ok(format_yip_sig_header(node_id, ts, &nonce, &sig))
}

/// Reads a single `\n`-terminated line without allocating more than `max_bytes + 1` bytes.
pub(crate) fn read_line_limited<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String, String> {
    let mut line = String::new();
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_line(&mut line)
        .map_err(|e| format!("read line: {e}"))?;
    if n > max_bytes {
        return Err(format!("HTTP line exceeds {max_bytes} byte limit"));
    }
    Ok(line)
}

fn connect_with_timeout(host_port: &str) -> Result<TcpStream, String> {
    let addrs: Vec<_> = host_port
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host_port}: {e}"))?
        .collect();
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "connect {host_port}: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no addresses".into())
    ))
}

fn http_request(
    ep: &CtrlEndpoint,
    method: &str,
    path_and_query: &str,
    auth: Option<&str>,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let mut stream = connect_with_timeout(&ep.host_port)?;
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
    let status_line = read_line_limited(&mut reader, MAX_LINE_BYTES)?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed HTTP status line: {status_line}"))?
        .parse()
        .map_err(|_| format!("invalid HTTP status code: {status_line}"))?;

    let mut content_len: Option<usize> = None;
    for _ in 0..=MAX_HEADERS {
        let line = read_line_limited(&mut reader, MAX_LINE_BYTES)?;
        if line.is_empty() || line.trim_end_matches(['\r', '\n']).is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().ok();
            }
        }
    }
    let resp_body = if let Some(len) = content_len {
        if len > MAX_CTRL_BODY_BYTES {
            return Err(format!(
                "controller response body too large ({len} > {MAX_CTRL_BODY_BYTES})"
            ));
        }
        let mut buf = vec![0u8; len];
        if len > 0 {
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("read body: {e}"))?;
        }
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take((MAX_CTRL_BODY_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("read body: {e}"))?;
        if buf.len() > MAX_CTRL_BODY_BYTES {
            return Err(format!(
                "controller response body exceeds {MAX_CTRL_BODY_BYTES} byte limit"
            ));
        }
        buf
    };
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
    if let Ok(hb_auth) = sign_auth(node_id, sign_key, "POST", &hb_full, &hb_body) {
        let _ = http_request(ep, "POST", &hb_path, Some(&hb_auth), &hb_body);
    }
}

/// Enrolls this device with `yip-ctrl` using freshly generated on-device keys.
///
/// Only public keys and the enrollment ticket leave the device; private keys
/// stay local in `CtrlEnrollment::keys`. Optional `yip-ca` cert issuance is
/// left to the caller using `response.ca_addr` and `response.bootstrap_token_hex`.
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
        let size_line = read_line_limited(reader, MAX_LINE_BYTES)?;
        if size_line.is_empty() {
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
    active_stream: Arc<Mutex<Option<TcpStream>>>,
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
        self.stop();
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
        validate_http_token("mesh_id", &mesh_id)?;
        validate_http_token("node_id", &node_id)?;
        let (tx, rx) = mpsc::unbounded_channel();
        let last_rev = Arc::new(AtomicU64::new(initial_rev));
        let stop = Arc::new(AtomicBool::new(false));
        let active_stream = Arc::new(Mutex::new(None));
        let rev_bg = Arc::clone(&last_rev);
        let stop_bg = Arc::clone(&stop);
        let stream_bg = Arc::clone(&active_stream);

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
                    stream_bg,
                    tx,
                );
            })
            .map_err(|e| format!("spawn yip-core-ctrl-sync thread: {e}"))?;

        Ok((
            Self {
                last_rev,
                stop,
                active_stream,
            },
            rx,
        ))
    }

    pub fn last_rev(&self) -> u64 {
        self.last_rev.load(Ordering::Relaxed)
    }

    /// Signals shutdown and unblocks any in-flight TCP read immediately.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Ok(mut guard) = self.active_stream.lock() {
            if let Some(stream) = guard.take() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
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
    active_stream: Arc<Mutex<Option<TcpStream>>>,
    tx: mpsc::UnboundedSender<NetmapDelta>,
) {
    let mut backoff_ms = MIN_RECONNECT_MS;
    while !stop.load(Ordering::Relaxed) && !tx.is_closed() {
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
            &active_stream,
            &tx,
        ) {
            Ok(()) => {
                backoff_ms = MIN_RECONNECT_MS;
            }
            Err(_) => {
                if stop.load(Ordering::Relaxed) || tx.is_closed() {
                    break;
                }
                let sleep_step = Duration::from_millis(100);
                let mut slept = 0u64;
                while slept < backoff_ms && !stop.load(Ordering::Relaxed) && !tx.is_closed() {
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
    active_stream: &Arc<Mutex<Option<TcpStream>>>,
    tx: &mpsc::UnboundedSender<NetmapDelta>,
) -> Result<(), String> {
    let mut stream = connect_with_timeout(&ep.host_port)?;
    let _ = stream.set_read_timeout(Some(SYNC_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));
    if let Ok(cloned) = stream.try_clone() {
        if let Ok(mut guard) = active_stream.lock() {
            *guard = Some(cloned);
        }
    }

    let path = format!("/v1/meshes/{mesh_id}/sync?since={since_rev}");
    let full_target = format!("{}{}", ep.base_path, path);
    let auth = sign_auth(node_id, sign_key, "GET", &full_target, b"")?;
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
    let status_line = read_line_limited(&mut reader, MAX_LINE_BYTES)?;
    if !status_line.contains(" 200 ") {
        return Err(format!("sync HTTP error: {}", status_line.trim()));
    }
    for _ in 0..=MAX_HEADERS {
        let line = read_line_limited(&mut reader, MAX_LINE_BYTES)?;
        if line.is_empty() || line.trim_end_matches(['\r', '\n']).is_empty() {
            break;
        }
    }

    let res = read_chunked_ndjson(&mut reader, stop, |delta| {
        if delta.rev > last_rev.load(Ordering::Relaxed) {
            last_rev.store(delta.rev, Ordering::Relaxed);
        }
        if delta.keepalive {
            send_heartbeat(ep, mesh_id, node_id, sign_key, advertised_endpoint);
            return !tx.is_closed();
        }
        tx.send(delta).is_ok()
    });
    if let Ok(mut guard) = active_stream.lock() {
        guard.take();
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn hex_decode_32_validates_length_and_chars() {
        let ok = hex_decode_32(&"ab".repeat(32)).unwrap();
        assert_eq!(ok, [0xab; 32]);
        assert!(hex_decode_32("abcd").is_err());
        assert!(hex_decode_32(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn read_line_limited_enforces_bound() {
        let mut ok_cur = Cursor::new(b"hello\n".to_vec());
        assert_eq!(read_line_limited(&mut ok_cur, 16).unwrap(), "hello\n");

        let mut big_cur = Cursor::new(vec![b'A'; 32]);
        assert!(read_line_limited(&mut big_cur, 16).is_err());
    }

    #[test]
    fn read_chunked_ndjson_handles_errors_trailing_and_keepalive() {
        let stop = AtomicBool::new(false);
        // EOF without terminal 0 chunk -> Err
        let mut eof_cur = Cursor::new(Vec::<u8>::new());
        assert!(read_chunked_ndjson(&mut eof_cur, &stop, |_| true).is_err());

        // Bad hex chunk size -> Err
        let mut bad_hex = Cursor::new(b"nothex\r\n".to_vec());
        assert!(read_chunked_ndjson(&mut bad_hex, &stop, |_| true).is_err());

        // Oversized chunk -> Err
        let mut huge = Cursor::new(b"2000000\r\n".to_vec());
        assert!(read_chunked_ndjson(&mut huge, &stop, |_| true).is_err());

        // Trailing delta without newline before 0\r\n\r\n
        let d = NetmapDelta {
            dns: None,
            rev: 7,
            full_snapshot: false,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: Vec::new(),
            remove_peers: Vec::new(),
            keepalive: false,
            relays: None,
        };
        let json = serde_json::to_string(&d).unwrap();
        let wire = format!("{:x}\r\n{}\r\n0\r\n\r\n", json.len(), json);
        let mut trailing_cur = Cursor::new(wire.into_bytes());
        let mut seen = Vec::new();
        read_chunked_ndjson(&mut trailing_cur, &stop, |delta| {
            seen.push(delta.rev);
            true
        })
        .unwrap();
        assert_eq!(seen, vec![7]);

        // Blank line + callback returning false stops cleanly
        let wire2 = format!("{:x}\r\n\n{}\n\r\n0\r\n\r\n", json.len() + 2, json);
        let mut stop_cur = Cursor::new(wire2.into_bytes());
        let mut count = 0;
        read_chunked_ndjson(&mut stop_cur, &stop, |_| {
            count += 1;
            false
        })
        .unwrap();
        assert_eq!(count, 1);
    }
}
