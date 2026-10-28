use crate::errors::YipError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// Daemon connection and network status.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct DaemonStatus {
    pub connected: bool,
    pub overlay_ip: Option<String>,
    pub network_id: Option<String>,
    #[serde(default = "default_status_kem")]
    pub active_kem: Option<String>,
}

fn default_status_kem() -> Option<String> {
    Some("ML-KEM-768 (FIPS 203)".to_string())
}

/// Mesh peer routing and transfer information.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct PeerInfo {
    pub name: String,
    pub ip: String,
    pub rtt_ms: f64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub direct: bool,
    #[serde(default = "default_kem_algo")]
    pub kem_algo: String,
    #[serde(default = "default_true")]
    pub pqc_hybrid: bool,
}

fn default_kem_algo() -> String {
    "ML-KEM-768".to_string()
}

fn default_true() -> bool {
    true
}

/// Async IPC client for communicating with the `yipd` daemon over a UNIX domain socket.
#[derive(Debug, Clone)]
pub struct IpcClient {
    socket_path: PathBuf,
}

impl IpcClient {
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
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| YipError::Ipc(format!("Failed to connect to yipd: {e}")))?;
        let (reader, mut writer) = stream.into_split();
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
                    .and_then(|m| m.as_str())
                    .unwrap_or("unknown error");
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
        Ok(DaemonStatus {
            connected: res["connected"].as_bool().unwrap_or(false),
            overlay_ip: res["overlay_ip"].as_str().map(|s| s.to_string()),
            network_id: res["network_id"].as_str().map(|s| s.to_string()),
            active_kem: res["active_kem"]
                .as_str()
                .map(|s| s.to_string())
                .or_else(default_status_kem),
        })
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
        let res = self
            .send_query(&serde_json::json!({ "cmd": "peers" }))
            .await?;
        let peers: Vec<PeerInfo> = serde_json::from_value(res["peers"].clone())
            .map_err(|e| YipError::Ipc(format!("Failed to parse peers: {e}")))?;
        Ok(peers)
    }
}
