use crate::errors::YipError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
#[cfg(windows)]
use tokio::net::windows::named_pipe::ClientOptions;
#[cfg(unix)]
use tokio::net::UnixStream;

pub const DEFAULT_RUN_SOCKET: &str = "/run/yipd/yip.sock";
pub const DEFAULT_TMP_SOCKET: &str = "/tmp/yipd.sock";
pub const DEFAULT_WINDOWS_PIPE: &str = r"\\.\pipe\yipd";

/// Daemon connection and network status.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct DaemonStatus {
    pub connected: bool,
    pub overlay_ip: Option<String>,
    pub network_id: Option<String>,
    #[serde(default = "default_status_kem")]
    pub active_kem: Option<String>,
    #[serde(default)]
    pub crypto_workers: usize,
}

impl Default for DaemonStatus {
    fn default() -> Self {
        Self {
            connected: false,
            overlay_ip: None,
            network_id: None,
            active_kem: default_status_kem(),
            crypto_workers: 0,
        }
    }
}

/// yipd did not report a KEM: do not claim one.
fn default_status_kem() -> Option<String> {
    None
}

fn deserialize_null_f64<'de, D>(deserializer: D) -> Result<f64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<f64>::deserialize(deserializer)?;
    Ok(opt.unwrap_or(0.0))
}

/// Mesh peer routing and transfer information.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct PeerInfo {
    #[serde(alias = "alias", default = "default_peer_name")]
    pub name: String,
    #[serde(alias = "node_addr", default)]
    pub ip: String,
    #[serde(default, deserialize_with = "deserialize_null_f64")]
    pub rtt_ms: f64,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default = "default_true")]
    pub direct: bool,
    #[serde(default = "default_kem_algo")]
    pub kem_algo: String,
    #[serde(default = "default_false")]
    pub pqc_hybrid: bool,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
}

impl Default for PeerInfo {
    fn default() -> Self {
        Self {
            name: default_peer_name(),
            ip: String::new(),
            rtt_ms: 0.0,
            rx_bytes: 0,
            tx_bytes: 0,
            direct: true,
            kem_algo: default_kem_algo(),
            pqc_hybrid: false,
            endpoint: None,
            state: None,
        }
    }
}

fn default_peer_name() -> String {
    "peer".to_string()
}

/// yipd did not report the peer's KEM: show it as unknown, not as ML-KEM.
fn default_kem_algo() -> String {
    "unknown".to_string()
}

fn default_true() -> bool {
    true
}

fn default_false() -> bool {
    false
}

/// Detailed forward-secrecy epoch and anti-replay status for a peer session.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PeerCryptoStatus {
    pub peer: String,
    #[serde(default)]
    pub node_addr: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    pub session_state: String,
    pub cipher_suite: String,
    #[serde(default)]
    pub current_epoch: Option<u64>,
    #[serde(default)]
    pub current_epoch_age_secs: Option<u64>,
    #[serde(default)]
    pub next_epoch: Option<u64>,
    #[serde(default)]
    pub previous_epoch: Option<u64>,
    #[serde(default)]
    pub rekey_in_flight: bool,
    #[serde(default)]
    pub send_counter: Option<u64>,
    #[serde(default)]
    pub replay_floor: Option<u64>,
    #[serde(default)]
    pub replay_latest: Option<u64>,
    #[serde(default)]
    pub last_accepted_init_tai64n: Option<String>,
    #[serde(default)]
    pub crypto_workers: Option<usize>,
}

/// The node certificate as yipd reports it (`cert_status`).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct DaemonCertStatus {
    pub not_before: u64,
    pub not_after: u64,
    pub ttl_remaining_secs: u64,
    pub renewal_threshold_secs: u64,
    #[serde(default)]
    pub is_threshold_ca: bool,
    #[serde(default)]
    pub renewal_in_progress: bool,
    #[serde(default)]
    pub renewals: u64,
    #[serde(default)]
    pub last_renewal_error: Option<String>,
    #[serde(default)]
    pub cert_save_error: Option<String>,
}

/// yipd's answer to `cert_renew`: the renewal runs in the background and is
/// followed through `cert_status`.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct DaemonCertRenew {
    #[serde(default)]
    pub renewed: bool,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub new_not_after: Option<u64>,
}

/// Async IPC client for communicating with the `yipd` daemon over a UNIX domain socket.
#[derive(Debug, Clone)]
pub struct IpcClient {
    socket_path: PathBuf,
}

impl Default for IpcClient {
    fn default() -> Self {
        Self::new(Self::default_socket_path())
    }
}

impl IpcClient {
    /// Resolves the default UNIX domain socket path for yipd.
    /// Checks:
    /// 1. YIP_SOCKET / YIPD_SOCKET env vars
    /// 2. /run/yipd/yip.sock
    /// 3. /tmp/yipd.sock
    /// 4. ~/.yip/yipd.sock
    pub fn default_socket_path() -> PathBuf {
        if let Ok(p) = std::env::var("YIP_SOCKET").or_else(|_| std::env::var("YIPD_SOCKET")) {
            return PathBuf::from(p);
        }
        let run_path = Path::new(DEFAULT_RUN_SOCKET);
        if run_path.exists() {
            return run_path.to_path_buf();
        }
        let tmp_path = Path::new(DEFAULT_TMP_SOCKET);
        if tmp_path.exists() {
            return tmp_path.to_path_buf();
        }
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".to_string());
        let user_path = PathBuf::from(format!("{home}/.yip/yipd.sock"));
        if user_path.exists() {
            return user_path;
        }
        run_path.to_path_buf()
    }

    /// Create a new `IpcClient` targeting the given UNIX socket path.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    /// Returns the socket path this client connects to.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Send a JSON command payload and await the single-line JSON response.
    pub async fn send_query(&self, cmd: &serde_json::Value) -> Result<serde_json::Value, YipError> {
        #[cfg(unix)]
        {
            let stream = UnixStream::connect(&self.socket_path)
                .await
                .map_err(|e| YipError::Ipc(format!("Failed to connect to yipd: {e}")))?;
            let (reader, writer) = stream.into_split();
            Self::send_query_io(reader, writer, cmd).await
        }
        #[cfg(windows)]
        {
            const ERROR_PIPE_BUSY: i32 = 231;
            let mut attempts = 0u8;
            let pipe = loop {
                match ClientOptions::new().open(&self.socket_path) {
                    Ok(client) => break client,
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 5 => {
                        attempts += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    }
                    Err(e) => {
                        return Err(YipError::Ipc(format!(
                            "Failed to connect to yipd named pipe {}: {e}",
                            self.socket_path.display()
                        )));
                    }
                }
            };
            let (reader, writer) = tokio::io::split(pipe);
            Self::send_query_io(reader, writer, cmd).await
        }
    }

    async fn send_query_io<R, W>(
        reader: R,
        mut writer: W,
        cmd: &serde_json::Value,
    ) -> Result<serde_json::Value, YipError>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let payload = format!("{}\n", cmd);
        writer
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| YipError::Ipc(format!("Failed to write query to yipd: {e}")))?;

        let mut lines = BufReader::new(reader).lines();
        if let Some(line) = lines
            .next_line()
            .await
            .map_err(|e| YipError::Ipc(format!("Failed to read response from yipd: {e}")))?
        {
            let res: serde_json::Value = serde_json::from_str(&line)
                .map_err(|e| YipError::Ipc(format!("Invalid response JSON: {e}")))?;
            if res.get("status").and_then(|s| s.as_str()) == Some("error") {
                let msg = res
                    .get("message")
                    .or_else(|| res.get("error"))
                    .and_then(|m| m.as_str())
                    .unwrap_or("unknown error");
                return Err(YipError::Ipc(msg.to_string()));
            }
            if res.get("ok").and_then(|b| b.as_bool()) == Some(false) {
                let msg = res
                    .get("error")
                    .and_then(|m| m.as_str())
                    .or_else(|| res.get("message").and_then(|m| m.as_str()))
                    .unwrap_or("daemon error");
                return Err(YipError::Ipc(msg.to_string()));
            }
            Ok(res)
        } else {
            Err(YipError::Ipc("Empty response from yipd".to_string()))
        }
    }

    /// Query the current status of the daemon.
    pub async fn status(&self) -> Result<DaemonStatus, YipError> {
        let res = self
            .send_query(&serde_json::json!({ "cmd": "status" }))
            .await?;
        let is_connected = if let Some(c) = res.get("connected").and_then(|v| v.as_bool()) {
            c
        } else {
            // yipd schema returns ok: true, node_addr, device, uptime_secs
            res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
                && (res.get("node_addr").is_some() || res.get("device").is_some())
        };
        let overlay_ip = res
            .get("overlay_ip")
            .or_else(|| res.get("node_addr"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let network_id = res
            .get("network_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let crypto_workers = res
            .get("crypto_workers")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(0);
        Ok(DaemonStatus {
            connected: is_connected,
            overlay_ip,
            network_id,
            active_kem: res["active_kem"].as_str().map(|s| s.to_string()),
            crypto_workers,
        })
    }

    /// Ask yipd for the node certificate's validity and renewal state.
    pub async fn cert_status(&self) -> Result<DaemonCertStatus, YipError> {
        let res = self
            .send_query(&serde_json::json!({ "cmd": "cert_status" }))
            .await?;
        serde_json::from_value(res)
            .map_err(|e| YipError::Ipc(format!("Invalid cert_status response: {e}")))
    }

    /// Ask yipd to renew the node certificate with its CA. yipd may refuse
    /// (e.g. the caller lacks the admin grant); the error says why.
    pub async fn cert_renew(&self) -> Result<DaemonCertRenew, YipError> {
        let res = self
            .send_query(&serde_json::json!({ "cmd": "cert_renew" }))
            .await?;
        serde_json::from_value(res)
            .map_err(|e| YipError::Ipc(format!("Invalid cert_renew response: {e}")))
    }

    /// Configure parallel cryptographic worker threads on the daemon.
    pub async fn set_crypto_workers(&self, workers: usize) -> Result<(), YipError> {
        let _ = self
            .send_query(
                &serde_json::json!({ "cmd": "set_crypto_workers", "crypto_workers": workers }),
            )
            .await?;
        Ok(())
    }

    /// Request the daemon to connect to the network using the given profile ID.
    pub async fn connect_network(&self, profile_id: &str) -> Result<(), YipError> {
        let _ = self
            .send_query(&serde_json::json!({ "cmd": "connect", "profile": profile_id }))
            .await?;
        Ok(())
    }

    /// Request the daemon to disconnect from the active network.
    pub async fn disconnect(&self) -> Result<(), YipError> {
        let _ = self
            .send_query(&serde_json::json!({ "cmd": "disconnect" }))
            .await?;
        Ok(())
    }

    /// Query active mesh peers and their metrics.
    pub async fn list_peers(&self) -> Result<Vec<PeerInfo>, YipError> {
        let res = match self
            .send_query(&serde_json::json!({ "cmd": "list_peers" }))
            .await
        {
            Ok(r) => r,
            Err(_) => {
                self.send_query(&serde_json::json!({ "cmd": "peers" }))
                    .await?
            }
        };
        let peers_val = res
            .get("peers")
            .ok_or_else(|| YipError::Ipc("Missing 'peers' field in response".to_string()))?;

        let arr = peers_val.as_array().ok_or_else(|| {
            YipError::Ipc("Failed to parse peers from yipd response: expected array".to_string())
        })?;

        let mut peers = Vec::with_capacity(arr.len());
        for item in arr {
            let mut peer: PeerInfo = serde_json::from_value(item.clone()).map_err(|e| {
                YipError::Ipc(format!("Failed to parse peers from yipd response: {e}"))
            })?;
            if peer.name == "peer" || peer.name.is_empty() {
                if let Some(pk_arr) = item.get("public_key").and_then(|v| v.as_array()) {
                    let bytes: Vec<u8> = pk_arr
                        .iter()
                        .filter_map(|b| b.as_u64().map(|x| x as u8))
                        .collect();
                    if bytes.len() == 32 {
                        peer.name =
                            format!("peer-{}", &crate::certificate::hex_encode(&bytes)[..8]);
                    }
                } else if let Some(pk_str) = item.get("public_key").and_then(|v| v.as_str()) {
                    peer.name = format!("peer-{}", &pk_str[..pk_str.len().min(8)]);
                }
            }
            if peer.endpoint.is_none() {
                if let Some(ep) = item.get("endpoint").and_then(|v| v.as_str()) {
                    peer.endpoint = Some(ep.to_string());
                }
            }
            if let Some(direct_val) = item.get("direct").and_then(|v| v.as_bool()) {
                peer.direct = direct_val;
            } else {
                let is_relay = item.get("relay").and_then(|v| v.as_bool()).unwrap_or(false)
                    || item
                        .get("transport")
                        .and_then(|v| v.as_str())
                        .map(|t| t.to_lowercase().contains("relay"))
                        .unwrap_or(false);
                peer.direct = peer.endpoint.is_some() && !is_relay;
            }
            peers.push(peer);
        }
        Ok(peers)
    }

    /// Query active cryptographic session parameters for all peers or a target peer.
    pub async fn get_crypto_status(
        &self,
        peer: Option<&str>,
    ) -> Result<Vec<PeerCryptoStatus>, YipError> {
        let mut payload = serde_json::json!({ "cmd": "get_crypto_status" });
        if let Some(p) = peer {
            payload["peer"] = serde_json::Value::String(p.to_string());
        }
        let res = self.send_query(&payload).await?;
        let sessions_val = res
            .get("sessions")
            .cloned()
            .unwrap_or(serde_json::Value::Array(Vec::new()));
        let sessions: Vec<PeerCryptoStatus> = serde_json::from_value(sessions_val)
            .map_err(|e| YipError::Ipc(format!("Failed to parse crypto status: {e}")))?;
        Ok(sessions)
    }

    /// Request the daemon to trigger an immediate forward-secrecy epoch rekey with a peer.
    pub async fn trigger_rekey(&self, peer: &str) -> Result<String, YipError> {
        let res = self
            .send_query(&serde_json::json!({ "cmd": "trigger_rekey", "peer": peer }))
            .await?;
        let msg = res
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("Rekey initiated");
        Ok(msg.to_string())
    }
}
