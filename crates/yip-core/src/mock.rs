use crate::errors::YipError;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::task::JoinHandle;

/// Type alias matching interface specification
pub type MockYipdHandle = MockYipd;

/// In-process UNIX socket server simulating the yipd daemon control protocol.
pub struct MockYipd {
    socket_path: PathBuf,
    is_connected: Arc<AtomicBool>,
    split_refusal: Arc<std::sync::atomic::AtomicU8>,
    holds: Holds,
    handle: JoinHandle<()>,
}

/// Commands whose replies are held, with their gates.
type Holds = Arc<std::sync::Mutex<Vec<(String, Arc<ReplyGate>)>>>;

/// Holds the replies to one command until [`ReplyGate::release`] (see
/// [`MockYipd::hold`]).
#[derive(Debug)]
pub struct ReplyGate {
    arrived: tokio::sync::Notify,
    open: tokio::sync::watch::Sender<bool>,
}

impl ReplyGate {
    /// Waits until a request for the held command has arrived.
    pub async fn arrived(&self) {
        self.arrived.notified().await;
    }

    /// Lets every held reply (and every later one) go out.
    pub fn release(&self) {
        self.open.send_replace(true);
    }

    // Only the Unix-socket server (`bind`) holds replies.
    #[cfg(unix)]
    async fn wait(&self) {
        self.arrived.notify_one();
        let mut rx = self.open.subscribe();
        let _ = rx.wait_for(|open| *open).await;
    }
}

/// Which `set_split_tunnel` requests the mock refuses (see
/// [`MockYipd::set_split_refusal`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitRefusal {
    /// Accept everything yipd would accept.
    None = 0,
    /// Refuse configs with the split tunnel enabled; accept "disabled".
    Enabled = 1,
    /// Refuse every `set_split_tunnel`.
    All = 2,
}

impl MockYipd {
    /// Bind the mock daemon to the specified UNIX domain socket path.
    #[cfg(not(unix))]
    pub async fn bind(path: &Path) -> Result<Self, YipError> {
        let _ = path;
        Err(YipError::Ipc(
            "MockYipd UNIX socket binding is only supported on Unix platforms".to_string(),
        ))
    }

    /// Bind the mock daemon to the specified UNIX domain socket path.
    #[cfg(unix)]
    pub async fn bind(path: &Path) -> Result<Self, YipError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        let is_connected = Arc::new(AtomicBool::new(true));
        let conn_flag = Arc::clone(&is_connected);
        let split_refusal = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let refusal_flag = Arc::clone(&split_refusal);
        let holds: Holds = Arc::default();
        let holds_shared = Arc::clone(&holds);
        let split_state = Arc::new(Mutex::new((
            false,
            "exclude".to_string(),
            Vec::<String>::new(),
            Vec::<String>::new(),
            Vec::<String>::new(),
        )));

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let conn = Arc::clone(&conn_flag);
                let split_shared = Arc::clone(&split_state);
                let refusal = Arc::clone(&refusal_flag);
                let holds = Arc::clone(&holds_shared);
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.split();
                    let mut lines = BufReader::new(reader).lines();
                    let mut negotiated_version: Option<u32> = None;
                    while let Ok(Some(line)) = lines.next_line().await {
                        let parsed: serde_json::Value = match serde_json::from_str(&line) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        let cmd = parsed["cmd"].as_str().unwrap_or("");
                        let gate = holds.lock().ok().and_then(|h| {
                            h.iter().find(|(c, _)| c == cmd).map(|(_, g)| Arc::clone(g))
                        });
                        if let Some(gate) = gate {
                            gate.wait().await;
                        }
                        let mut follow_up_frame: Option<serde_json::Value> = None;
                        let response = match cmd {
                            "hello" => {
                                let min_v = parsed["min_version"].as_u64().unwrap_or(0) as u32;
                                let max_v = parsed["max_version"].as_u64().unwrap_or(0) as u32;
                                let client_range = yip_proto::control::VersionRange {
                                    min_version: min_v,
                                    max_version: max_v,
                                };
                                if let Some(v) = yip_proto::control::VersionRange::SUPPORTED
                                    .negotiate(client_range)
                                {
                                    negotiated_version = Some(v);
                                    serde_json::json!({
                                        "ok": true,
                                        "protocol_version": v,
                                        "supported": yip_proto::control::VersionRange::SUPPORTED
                                    })
                                } else {
                                    serde_json::json!({
                                        "ok": false,
                                        "code": "unsupported_version",
                                        "error": "no control protocol version in common",
                                        "supported": yip_proto::control::VersionRange::SUPPORTED
                                    })
                                }
                            }
                            "subscribe" => {
                                if negotiated_version.unwrap_or(0) < 1 {
                                    serde_json::json!({
                                        "ok": false,
                                        "code": "unsupported_version",
                                        "error": "`subscribe` needs protocol version 1: send `hello` first"
                                    })
                                } else {
                                    let interval_ms =
                                        parsed["interval_ms"].as_u64().unwrap_or(1000);
                                    let include_peers = parsed["peers"].as_bool().unwrap_or(true);
                                    let frame = yip_proto::control::TelemetryFrame {
                                        seq: 0,
                                        snapshot: yip_proto::metrics::TelemetrySnapshot::default(),
                                        peers: if include_peers {
                                            Some(Vec::new())
                                        } else {
                                            None
                                        },
                                    };
                                    follow_up_frame = Some(serde_json::json!({
                                        "ok": true,
                                        "telemetry": frame
                                    }));
                                    serde_json::json!({
                                        "ok": true,
                                        "message": format!("subscribed: a telemetry frame every {interval_ms} ms")
                                    })
                                }
                            }
                            "unsubscribe" => serde_json::json!({
                                "ok": true,
                                "message": "unsubscribed"
                            }),
                            "status" => serde_json::json!({
                                "status": "ok",
                                "ok": true,
                                "version": env!("CARGO_PKG_VERSION"),
                                "peers_count": 2,
                                "uptime_secs": 0,
                                "connected": conn.load(Ordering::SeqCst),
                                "overlay_ip": if conn.load(Ordering::SeqCst) { Some("fd00:yip:4f9a::2a") } else { None },
                                "node_addr": "fd00:yip:4f9a::2a",
                                "device": "yip0",
                                "network_id": "e4f892a0b1c2d3e4",
                                "active_kem": "ML-KEM-768 (FIPS 203)"
                            }),
                            "list_peers" => serde_json::json!({
                                "status": "ok",
                                "ok": true,
                                "peers": [
                                    { "name": "core-relay-us-east", "ip": "fd00:yip:4f9a::1", "rtt_ms": 6.2, "rx_bytes": 18400000, "tx_bytes": 4200000, "direct": true, "state": "established", "kem_algo": "ML-KEM-768", "pqc_hybrid": true },
                                    { "name": "home-nas", "ip": "fd00:yip:4f9a::12", "rtt_ms": 3.1, "rx_bytes": 5800000, "tx_bytes": 1200000, "direct": true, "state": "established", "kem_algo": "ML-KEM-768", "pqc_hybrid": true }
                                ]
                            }),
                            "get_split_tunnel" => {
                                let st = split_shared.lock().unwrap();
                                serde_json::json!({
                                    "ok": true,
                                    "enabled": st.0,
                                    "mode": st.1,
                                    "cidrs": st.2,
                                    "domains": st.3,
                                    "apps": st.4,
                                    "bypassed_packets": 0u64,
                                    "bypassed_bytes": 0u64,
                                    "overlay_packets": 0u64,
                                    "overlay_bytes": 0u64
                                })
                            }
                            // Like yipd: an app given as a path names a file,
                            // which only root and yipd's own user may do.
                            "set_split_tunnel"
                                if parsed["apps"].as_array().is_some_and(|a| {
                                    a.iter().any(|v| {
                                        v.as_str()
                                            .is_some_and(|s| s.contains('/') || s.contains('\\'))
                                    })
                                }) =>
                            {
                                serde_json::json!({
                                    "ok": false,
                                    "code": "permission_denied",
                                    "error": "split-tunnel `apps` are application names, not paths"
                                })
                            }
                            "set_split_tunnel"
                                if match refusal.load(Ordering::SeqCst) {
                                    1 => parsed["enabled"].as_bool() != Some(false),
                                    2 => true,
                                    _ => false,
                                } =>
                            {
                                serde_json::json!({
                                    "ok": false,
                                    "code": "internal",
                                    "error": "mock yipd refused set_split_tunnel"
                                })
                            }
                            "set_split_tunnel" => {
                                let mut st = split_shared.lock().unwrap();
                                if let Some(en) = parsed["enabled"].as_bool() {
                                    st.0 = en;
                                }
                                if let Some(m) = parsed["mode"].as_str() {
                                    st.1 = m.to_string();
                                }
                                if let Some(arr) = parsed["cidrs"].as_array() {
                                    st.2 = arr
                                        .iter()
                                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                                        .collect();
                                }
                                if let Some(arr) = parsed["domains"].as_array() {
                                    st.3 = arr
                                        .iter()
                                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                                        .collect();
                                }
                                if let Some(arr) = parsed["apps"].as_array() {
                                    st.4 = arr
                                        .iter()
                                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                                        .collect();
                                }
                                serde_json::json!({ "ok": true, "message": "split tunnel updated" })
                            }
                            "reload" => {
                                if negotiated_version.unwrap_or(0) >= 1
                                    && parsed.get("path").is_some()
                                {
                                    serde_json::json!({
                                        "ok": false,
                                        "code": "field_not_allowed",
                                        "error": "`reload.path` is not allowed in protocol version 1"
                                    })
                                } else {
                                    serde_json::json!({
                                        "ok": true,
                                        "message": "Configuration reloaded"
                                    })
                                }
                            }
                            "handshake" => serde_json::json!({
                                "status": "ok",
                                "negotiated_kem": "ML-KEM-768",
                                "session_fingerprint": "8b9a1c2d...4e5f",
                                "security_bits": 320,
                                "message": "Hybrid post-quantum handshake completed"
                            }),
                            "get_crypto_status" => {
                                let peer_filter = parsed.get("peer").and_then(|p| p.as_str());
                                let mock_sessions = vec![
                                    serde_json::json!({
                                        "peer": "7a8b9c0d1e2f3a4b",
                                        "node_addr": "fd00:yip:4f9a::1",
                                        "endpoint": "198.51.100.10:443",
                                        "session_state": "Established",
                                        "cipher_suite": "ML-KEM-768+X25519-ChaCha20Poly1305",
                                        "current_epoch": 4,
                                        "current_epoch_age_secs": 185,
                                        "next_epoch": 5,
                                        "previous_epoch": 3,
                                        "rekey_in_flight": false,
                                        "send_counter": 14209,
                                        "replay_floor": 14100,
                                        "replay_latest": 14209,
                                        "last_accepted_init_tai64n": null
                                    }),
                                    serde_json::json!({
                                        "peer": "4b3c2d1e0f9a8b7c",
                                        "node_addr": "fd00:yip:4f9a::12",
                                        "endpoint": "203.0.113.45:443",
                                        "session_state": "Established",
                                        "cipher_suite": "ML-KEM-768+X25519-ChaCha20Poly1305",
                                        "current_epoch": 2,
                                        "current_epoch_age_secs": 42,
                                        "next_epoch": null,
                                        "previous_epoch": 1,
                                        "rekey_in_flight": false,
                                        "send_counter": 3840,
                                        "replay_floor": 3800,
                                        "replay_latest": 3840,
                                        "last_accepted_init_tai64n": null
                                    }),
                                ];

                                let filtered: Vec<serde_json::Value> =
                                    if let Some(target) = peer_filter {
                                        mock_sessions
                                            .into_iter()
                                            .filter(|s| s["peer"] == target)
                                            .collect()
                                    } else {
                                        mock_sessions
                                    };

                                serde_json::json!({
                                    "status": "ok",
                                    "ok": true,
                                    "sessions": filtered
                                })
                            }
                            "cert_status" => serde_json::json!({
                                "ok": true,
                                "not_before": 1_700_000_000u64,
                                "not_after": 1_700_086_400u64,
                                "ttl_remaining_secs": 43_200u64,
                                "renewal_threshold_secs": 60_480u64,
                                "is_threshold_ca": false,
                                "renewal_in_progress": false,
                                "renewals": 0u64,
                                "last_renewal_error": null,
                                "cert_save_error": null
                            }),
                            "cert_renew" => serde_json::json!({
                                "ok": true,
                                "renewed": false,
                                "message": "certificate renewal started",
                                "new_not_after": null
                            }),
                            "trigger_rekey" => {
                                let peer =
                                    parsed.get("peer").and_then(|p| p.as_str()).unwrap_or("");
                                if peer.is_empty() {
                                    serde_json::json!({ "status": "error", "ok": false, "error": "missing peer parameter" })
                                } else {
                                    serde_json::json!({
                                        "status": "ok",
                                        "ok": true,
                                        "message": format!("Forward-secrecy rekey initiated for peer {peer}")
                                    })
                                }
                            }
                            _ => {
                                serde_json::json!({
                                    "ok": false,
                                    "code": "unknown_command",
                                    "error": format!("unknown command: {cmd}")
                                })
                            }
                        };
                        let out = format!("{response}\n");
                        if writer.write_all(out.as_bytes()).await.is_err() {
                            break;
                        }
                        if let Some(frame) = follow_up_frame {
                            let frame_out = format!("{frame}\n");
                            if writer.write_all(frame_out.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        });

        Ok(Self {
            socket_path: path.to_path_buf(),
            is_connected,
            split_refusal,
            holds,
            handle,
        })
    }

    /// Path to the bound UNIX socket.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Whether the daemon is currently in a connected state.
    pub fn is_connected(&self) -> bool {
        self.is_connected.load(Ordering::SeqCst)
    }

    /// Manually mutate the mock's connection status.
    pub fn set_connected(&self, connected: bool) {
        self.is_connected.store(connected, Ordering::SeqCst);
    }

    /// Holds every reply to `cmd` (`"status"`, `"get_split_tunnel"`, ...)
    /// until the returned gate is released, to test what happens while a
    /// request is in flight.
    pub fn hold(&self, cmd: &str) -> Arc<ReplyGate> {
        let gate = Arc::new(ReplyGate {
            arrived: tokio::sync::Notify::new(),
            open: tokio::sync::watch::channel(false).0,
        });
        if let Ok(mut h) = self.holds.lock() {
            h.retain(|(c, _)| c != cmd);
            h.push((cmd.to_string(), Arc::clone(&gate)));
        }
        gate
    }

    /// Make `set_split_tunnel` fail, to test how a refused push is handled.
    pub fn set_split_refusal(&self, refusal: SplitRefusal) {
        self.split_refusal.store(refusal as u8, Ordering::SeqCst);
    }
}

/// Helper function to start a `MockYipd` instance at `socket_path`.
pub async fn start_mock_yipd(socket_path: PathBuf) -> Result<MockYipdHandle, YipError> {
    MockYipd::bind(&socket_path).await
}

impl Drop for MockYipd {
    fn drop(&mut self) {
        self.handle.abort();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}
