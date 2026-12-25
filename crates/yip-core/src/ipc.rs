//! JSON-level `yipd` control client used by the desktop app's commands.
//!
//! New code should use the typed client in [`crate::control`]; this one
//! keeps the app's existing calls working and shares its transport rules
//! and error texts ([`crate::control::ControlError`]): a refused command
//! says which role it needs, and a socket the user may not open says to
//! join the `yip` group.

use crate::errors::YipError;
use crate::profile::{SplitMode, SplitTunnelConfig};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
pub use yip_proto::control::TelemetryFrame;
use yip_proto::control::{VersionRange, MIN_PROTOCOL_VERSION, PROTOCOL_VERSION};

use crate::control::{ControlCmd, ControlError, ControlTier, DaemonTrust};
pub use crate::control::{DEFAULT_SOCKET as DEFAULT_RUN_SOCKET, DEFAULT_WINDOWS_PIPE};

/// The [`YipError`] for a refusal line from `yipd` answering `cmd`: the
/// typed [`ControlError`] text for permission, version and load refusals
/// (so the user learns what to do), `yipd`'s own words otherwise.
fn refusal_error(res: &serde_json::Value, cmd: &serde_json::Value) -> YipError {
    let tier = serde_json::from_value::<ControlCmd>(cmd.clone())
        .map(|c| c.tier())
        .unwrap_or(ControlTier::Read);
    match ControlError::from_refusal(res, tier) {
        ControlError::Failed { .. }
            if res.get("error").or_else(|| res.get("message")).is_none() =>
        {
            YipError::Ipc("daemon error".to_string())
        }
        ControlError::Failed { message, .. } => YipError::Ipc(message),
        typed => typed.into(),
    }
}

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

/// Mesh peer routing and transfer information.
///
/// yipd reports a peer's names as separate fields, any of them absent:
/// - `alias`: the operator's own alias for the peer (v0.2.1 sends it when
///   set);
/// - `name`: yipd's resolved DNS name for the peer (yip #508), unique on
///   the node. For an aliased peer it is normally the alias as a DNS label;
/// - `name_source`: where that resolved name came from (`local_alias`,
///   `ca_pinned`, `controller_cert`, `gossip_hint`, `controller_name`,
///   `fallback`);
/// - `controller_name`: the name the network's controller gave the peer
///   (yip #596).
///
/// They are read separately (see [`RawPeerInfo`]). `name` here is the
/// label to show, worked out by [`PeerInfo::relabel`]. Unknown fields are
/// ignored. yipd's `name_collision` flag is not read: any member can
/// trigger it, so it says nothing about trust.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(from = "RawPeerInfo")]
pub struct PeerInfo {
    /// The label shown for the peer: the alias, else yipd's resolved name,
    /// else the controller's name, else a name from the public key.
    pub name: String,
    /// A stable id for the peer: its public key (or node id) in hex, empty
    /// when unknown. Keys lists and graphs, since `ip` can repeat (every
    /// relayed mobile peer reads "relayed").
    #[serde(default)]
    pub id: String,
    pub ip: String,
    /// `None` until yipd has measured it. yipd reports whole
    /// milliseconds, so `Some(0.0)` is a real reading below 1 ms.
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    /// `None` (NO DATA) when nothing counted this peer's bytes, e.g. a
    /// mobile peer when the tunnel's counters cover several peers.
    #[serde(default)]
    pub rx_bytes: Option<u64>,
    /// As `rx_bytes`.
    #[serde(default)]
    pub tx_bytes: Option<u64>,
    /// The path to a connected peer: direct, or through a relay. Says
    /// nothing about a peer that is not connected (see
    /// [`PeerInfo::is_connected`]).
    #[serde(default = "default_true")]
    pub direct: bool,
    #[serde(default = "default_kem_algo")]
    pub kem_algo: String,
    #[serde(default = "default_false")]
    pub pqc_hybrid: bool,
    #[serde(default)]
    pub endpoint: Option<String>,
    /// yipd's session state: `idle`, `handshaking` or `established`. The
    /// mobile engine's peers read `established` once a handshake completed.
    /// `None` when nothing reported it (the peer then counts as not
    /// connected).
    #[serde(default)]
    pub state: Option<String>,
    /// The alias the operator set for this peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// yipd's resolved DNS name for this peer (yipd's `name`, yip #508).
    /// Always written, even as `null`: that marks this app's own format,
    /// whose `name` is the label, not yipd's resolved name.
    #[serde(default)]
    pub resolved_name: Option<String>,
    /// Where yipd's resolved name came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_source: Option<String>,
    /// The name the network's controller gave this peer (yip #596).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_name: Option<String>,
    /// The shown name is a claim nobody vouched for: a gossip hint, a
    /// controller's suggestion, or a resolved name of unknown origin.
    /// Worked out by [`PeerInfo::relabel`].
    #[serde(default)]
    pub name_unverified: bool,
    /// yipd's resolved name when it says more than the shown name, that is
    /// when it is not just the alias in DNS-label form. Worked out by
    /// [`PeerInfo::relabel`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_name_shown: Option<String>,
}

/// A peer as yipd (or this app's own serialisation) writes it: every name
/// field on its own, so a peer with both `name` and `alias` parses.
#[derive(Deserialize)]
struct RawPeerInfo {
    #[serde(default)]
    name: Option<String>,
    /// This app's own format.
    #[serde(default)]
    id: Option<String>,
    /// yipd: 32 bytes as an array, or a string.
    #[serde(default)]
    public_key: Option<serde_json::Value>,
    #[serde(default)]
    alias: Option<String>,
    /// `Some(..)` when the key is present (this app's own format).
    #[serde(default, deserialize_with = "present")]
    resolved_name: Option<Option<String>>,
    #[serde(default)]
    name_source: Option<String>,
    #[serde(default)]
    controller_name: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    node_addr: Option<String>,
    #[serde(default)]
    rtt_ms: Option<f64>,
    #[serde(default)]
    rx_bytes: Option<u64>,
    #[serde(default)]
    tx_bytes: Option<u64>,
    #[serde(default = "default_true")]
    direct: bool,
    #[serde(default = "default_kem_algo")]
    kem_algo: String,
    #[serde(default = "default_false")]
    pqc_hybrid: bool,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

/// A measured RTT for display: "<1 ms" below one millisecond (yipd and the
/// mobile engine count whole milliseconds, so 0 is a real reading).
pub fn format_rtt(rtt_ms: f64) -> String {
    if rtt_ms < 1.0 {
        "<1 ms".to_string()
    } else {
        format!("{rtt_ms:.1} ms")
    }
}

/// A field that may be `null`: `Some(None)` when present as `null`, and
/// `None` (the default) when absent.
fn present<'de, D>(d: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(d).map(Some)
}

fn non_empty(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Name sources yipd only takes from something signed or from the
/// operator: a name from any other source (or none given) is a claim.
const VOUCHED_NAME_SOURCES: [&str; 3] = ["local_alias", "ca_pinned", "controller_cert"];

impl From<RawPeerInfo> for PeerInfo {
    fn from(raw: RawPeerInfo) -> Self {
        // yipd's `name` is its resolved name. This app's own format writes
        // `resolved_name` (maybe null), and its `name` is only the label.
        let (resolved_name, own_label) = match raw.resolved_name {
            Some(own) => (non_empty(own), non_empty(raw.name)),
            None => (non_empty(raw.name), None),
        };
        let id = non_empty(raw.id)
            .or_else(|| raw.public_key.as_ref().and_then(public_key_hex))
            .unwrap_or_default();
        let mut peer = Self {
            name: own_label.unwrap_or_else(default_peer_name),
            id,
            ip: non_empty(raw.ip)
                .or_else(|| non_empty(raw.node_addr))
                .unwrap_or_default(),
            rtt_ms: raw.rtt_ms,
            rx_bytes: raw.rx_bytes,
            tx_bytes: raw.tx_bytes,
            direct: raw.direct,
            kem_algo: raw.kem_algo,
            pqc_hybrid: raw.pqc_hybrid,
            endpoint: raw.endpoint,
            state: raw.state,
            alias: non_empty(raw.alias),
            resolved_name,
            name_source: non_empty(raw.name_source),
            controller_name: non_empty(raw.controller_name),
            name_unverified: false,
            resolved_name_shown: None,
        };
        peer.relabel();
        peer
    }
}

/// A public key as yipd sends it (an array of bytes or a string), in hex.
fn public_key_hex(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Array(items) => {
            let bytes: Option<Vec<u8>> = items
                .iter()
                .map(|b| b.as_u64().and_then(|x| u8::try_from(x).ok()))
                .collect();
            bytes
                .filter(|b| !b.is_empty())
                .map(|b| crate::certificate::hex_encode(&b))
        }
        serde_json::Value::String(s) => non_empty(Some(s.clone())),
        _ => None,
    }
}

impl PeerInfo {
    /// The key to tell peers apart: the id, else the address.
    pub fn key(&self) -> &str {
        if self.id.is_empty() {
            &self.ip
        } else {
            &self.id
        }
    }

    /// Whether yipd reported any name for this peer.
    pub fn has_reported_name(&self) -> bool {
        self.alias.is_some() || self.resolved_name.is_some() || self.controller_name.is_some()
    }

    /// Take the names (not the figures) from `other`, the same peer read
    /// from `list_peers`, and work out the label again.
    pub fn take_names_from(&mut self, other: &PeerInfo) {
        self.alias = other.alias.clone();
        self.resolved_name = other.resolved_name.clone();
        self.name_source = other.name_source.clone();
        self.controller_name = other.controller_name.clone();
        if !self.has_reported_name() {
            self.name = other.name.clone();
        }
        self.relabel();
    }

    /// Whether the peer has an established session: yipd's `state` is
    /// `established` (any case). A peer that is idle or still handshaking,
    /// or whose state nobody reported, is not connected: it is neither
    /// online nor direct nor relayed, whatever its endpoint says.
    pub fn is_connected(&self) -> bool {
        self.state
            .as_deref()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("established"))
    }

    /// Whether yipd's resolved name comes from a source that vouches for it
    /// (the operator's alias, a CA-pinned name or the controller's
    /// certificate), not a name the peer chose itself.
    pub fn resolved_name_vouched(&self) -> bool {
        self.name_source
            .as_deref()
            .is_some_and(|s| VOUCHED_NAME_SOURCES.contains(&s))
    }

    /// Work out the label from the name fields. `name` becomes, in order:
    /// the operator's alias (verified); yipd's resolved name (unverified
    /// unless its source vouches for it, see
    /// [`PeerInfo::resolved_name_vouched`]); the controller's name
    /// (unverified); else `name` is left as it is (a name from the public
    /// key) and is not marked. `resolved_name_shown` is yipd's resolved name
    /// when it differs from the new label (ignoring case), else `None`.
    pub fn relabel(&mut self) {
        let resolved_vouched = self.resolved_name_vouched();
        let (name, unverified) = if let Some(alias) = &self.alias {
            (alias.clone(), false)
        } else if let Some(resolved) = &self.resolved_name {
            (resolved.clone(), !resolved_vouched)
        } else if let Some(ctrl) = &self.controller_name {
            (ctrl.clone(), true)
        } else {
            (self.name.clone(), false)
        };
        self.resolved_name_shown = self
            .resolved_name
            .clone()
            .filter(|r| !r.eq_ignore_ascii_case(&name));
        self.name = name;
        self.name_unverified = unverified;
    }
}

impl Default for PeerInfo {
    fn default() -> Self {
        Self {
            name: default_peer_name(),
            id: String::new(),
            ip: String::new(),
            rtt_ms: None,
            rx_bytes: None,
            tx_bytes: None,
            direct: true,
            kem_algo: default_kem_algo(),
            pqc_hybrid: false,
            endpoint: None,
            state: None,
            alias: None,
            resolved_name: None,
            name_source: None,
            controller_name: None,
            name_unverified: false,
            resolved_name_shown: None,
        }
    }
}

/// The name shown for a peer that reported no name: `peer-` and the first
/// four bytes of its public key in hex. The same in the peer list and the
/// telemetry stream, so the name does not change between them.
pub fn key_peer_name(public_key: &[u8]) -> String {
    let hex = crate::certificate::hex_encode(&public_key[..public_key.len().min(4)]);
    format!("peer-{hex}")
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

/// Split-tunnel policy and counters reported by `yipd` (`get_split_tunnel`).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct DaemonSplitTunnelStatus {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub bypassed_packets: u64,
    #[serde(default)]
    pub bypassed_bytes: u64,
    #[serde(default)]
    pub overlay_packets: u64,
    #[serde(default)]
    pub overlay_bytes: u64,
}

/// An active `yipd` v1 telemetry subscription (`subscribe`).
pub struct TelemetrySubscription {
    lines: tokio::io::Lines<BufReader<Box<dyn AsyncRead + Unpin + Send>>>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
}

impl std::fmt::Debug for TelemetrySubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelemetrySubscription").finish()
    }
}

impl TelemetrySubscription {
    /// Read the next [`TelemetryFrame`] pushed by `yipd`. Returns `Ok(None)` on EOF.
    pub async fn next_frame(&mut self) -> Result<Option<TelemetryFrame>, YipError> {
        Ok(self
            .next_frame_with_fec_rate()
            .await?
            .map(|(frame, _)| frame))
    }

    /// [`Self::next_frame`], with `recovery_rate_ratio` as yipd sent it:
    /// `None` when it was `null` or missing (no FEC data), see
    /// [`telemetry_frame_from_json`].
    pub async fn next_frame_with_fec_rate(
        &mut self,
    ) -> Result<Option<(TelemetryFrame, Option<f64>)>, YipError> {
        // A hung yipd sends nothing: the subscription then counts as ended.
        while let Some(line) = tokio::time::timeout(FRAME_TIMEOUT, self.lines.next_line())
            .await
            .map_err(|_| {
                YipError::Ipc(format!(
                    "yipd sent no telemetry frame for {} s",
                    FRAME_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| YipError::Ipc(format!("Failed to read telemetry frame: {e}")))?
        {
            let val: serde_json::Value = serde_json::from_str(&line)
                .map_err(|e| YipError::Ipc(format!("Invalid telemetry JSON: {e}")))?;
            if val.get("ok").and_then(|b| b.as_bool()) == Some(false) {
                let msg = val
                    .get("error")
                    .and_then(|m| m.as_str())
                    .unwrap_or("daemon error");
                return Err(YipError::Ipc(msg.to_string()));
            }
            if let Some(telem) = val.get("telemetry") {
                return telemetry_frame_from_json(telem.clone()).map(Some);
            }
        }
        Ok(None)
    }

    /// Ask `yipd` to stop streaming telemetry frames on this connection.
    pub async fn unsubscribe(mut self) -> Result<(), YipError> {
        let payload = format!("{}\n", serde_json::json!({ "cmd": "unsubscribe" }));
        self.writer
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| YipError::Ipc(format!("Failed to write unsubscribe: {e}")))?;
        self.writer
            .flush()
            .await
            .map_err(|e| YipError::Ipc(format!("Failed to flush unsubscribe: {e}")))?;
        Ok(())
    }
}

/// Parse a `telemetry` object from yipd's stream. `recovery_rate_ratio`
/// may be a number, `null` or missing: newer yipd sends `null` when nothing
/// was lost (yip #579), older yipd sends 1.0. The ratio is returned as sent,
/// `None` for the last two; the frame holds 0.0 then.
pub fn telemetry_frame_from_json(
    mut telem: serde_json::Value,
) -> Result<(TelemetryFrame, Option<f64>), YipError> {
    let rate = telem
        .pointer("/snapshot/fec/recovery_rate_ratio")
        .and_then(|v| v.as_f64());
    if rate.is_none() {
        if let Some(fec) = telem
            .pointer_mut("/snapshot/fec")
            .and_then(|f| f.as_object_mut())
        {
            fec.insert("recovery_rate_ratio".into(), serde_json::json!(0.0));
        }
    }
    let frame: TelemetryFrame = serde_json::from_value(telem)
        .map_err(|e| YipError::Ipc(format!("Invalid telemetry frame: {e}")))?;
    Ok((frame, rate))
}

/// Async IPC client for communicating with the `yipd` daemon over a UNIX domain socket.
#[derive(Debug, Clone)]
pub struct IpcClient {
    socket_path: PathBuf,
    trust: DaemonTrust,
    /// Limit for one request, from connecting to the reply, so a hung yipd
    /// cannot block a caller (and a lock it holds) for ever.
    timeout: std::time::Duration,
}

/// What is known about a failed IPC request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcOutcome {
    /// yipd answered and refused (`ok: false`), with its error code if any.
    Refused { code: Option<String> },
    /// Nothing reached yipd: it could not be reached, or `hello` failed.
    NotSent,
    /// No answer within the time limit: yipd may or may not have acted.
    TimedOut,
    /// The request may have reached yipd, but no valid answer came back
    /// (a dropped connection, an invalid reply): the outcome is not known.
    Unknown,
}

/// A failed IPC request, with what is known about its outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcFailure {
    pub outcome: IpcOutcome,
    pub error: YipError,
}

impl IpcFailure {
    fn unknown(msg: String) -> Self {
        Self {
            outcome: IpcOutcome::Unknown,
            error: YipError::Ipc(msg),
        }
    }

    fn not_sent(error: YipError) -> Self {
        Self {
            outcome: IpcOutcome::NotSent,
            error,
        }
    }

    fn refused(code: Option<String>, msg: String) -> Self {
        Self {
            outcome: IpcOutcome::Refused { code },
            error: YipError::Ipc(msg),
        }
    }

    /// yipd refused the request as a command it does not know: asking
    /// again will not help.
    pub fn is_unknown_command(&self) -> bool {
        match &self.outcome {
            IpcOutcome::Refused { code } => {
                let msg = self.error.to_string().to_ascii_lowercase();
                code.as_deref() == Some("unknown_command")
                    || msg.contains("unknown command")
                    || msg.contains("unknown variant")
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for IpcFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

/// Default limit for one IPC request.
pub const IPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Limit for `cert_renew`, which waits for yipd to reach its CA.
pub const CERT_RENEW_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// A subscription that sends no frame for this long is treated as ended.
pub const FRAME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

async fn within<T>(
    limit: std::time::Duration,
    what: &str,
    fut: impl std::future::Future<Output = Result<T, YipError>>,
) -> Result<T, YipError> {
    tokio::time::timeout(limit, fut).await.unwrap_or_else(|_| {
        Err(YipError::Ipc(format!(
            "yipd did not answer {what} within {} ms",
            limit.as_millis()
        )))
    })
}

impl Default for IpcClient {
    fn default() -> Self {
        Self::new(Self::default_socket_path())
    }
}

impl IpcClient {
    /// The default control socket: [`ControlClient::default_path`](crate::control::ControlClient::default_path).
    pub fn default_socket_path() -> PathBuf {
        crate::control::ControlClient::default_path()
    }

    /// Create a new `IpcClient` targeting the given UNIX socket path.
    /// Like [`ControlClient::new`](crate::control::ControlClient::new), it
    /// trusts [`DaemonTrust::default`] to serve the socket.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            trust: DaemonTrust::default(),
            timeout: IPC_TIMEOUT,
        }
    }

    /// Trust these uids, not the default ones, to serve the socket.
    pub fn with_trust(mut self, trust: DaemonTrust) -> Self {
        self.trust = trust;
        self
    }

    /// The same client with another limit per request.
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Returns the socket path this client connects to.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// A typed [`ControlClient`](crate::control::ControlClient) for the same
    /// socket, with the same trust settings.
    pub fn control_client(&self) -> crate::control::ControlClient {
        crate::control::ControlClient::new(&self.socket_path).with_trust(self.trust.clone())
    }

    async fn connect_io(
        &self,
    ) -> Result<
        (
            Box<dyn AsyncRead + Unpin + Send>,
            Box<dyn AsyncWrite + Unpin + Send>,
        ),
        YipError,
    > {
        Ok(crate::control::open(&self.socket_path, &self.trust).await?)
    }

    /// Negotiate control protocol v1 (`hello`) on an already-open stream.
    ///
    /// Returns `Ok(Some(version))` when `yipd` supports versioned control,
    /// `Ok(None)` when talking to a pre-v1 daemon that replies `unknown_command`,
    /// or `Err` on version mismatch / transport / parse error.
    async fn negotiate_hello_io<R, W>(
        lines: &mut tokio::io::Lines<BufReader<R>>,
        writer: &mut W,
    ) -> Result<Option<u32>, YipError>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let hello = serde_json::json!({
            "cmd": "hello",
            "min_version": MIN_PROTOCOL_VERSION,
            "max_version": PROTOCOL_VERSION,
        });
        let payload = format!("{hello}\n");
        if let Err(e) = writer.write_all(payload.as_bytes()).await {
            // yipd writes its refusal to a caller with no role on accept and
            // closes: the write can fail while the reason waits to be read.
            if let Ok(Some(line)) = lines.next_line().await {
                if let Ok(res) = serde_json::from_str::<serde_json::Value>(&line) {
                    if res.get("ok").and_then(|b| b.as_bool()) == Some(false) {
                        return Err(refusal_error(&res, &hello));
                    }
                }
            }
            return Err(YipError::Ipc(format!("Failed to write hello to yipd: {e}")));
        }

        let Some(line) = lines
            .next_line()
            .await
            .map_err(|e| YipError::Ipc(format!("Failed to read response from yipd: {e}")))?
        else {
            return Err(YipError::Ipc("Empty response from yipd".to_string()));
        };

        let res: serde_json::Value = serde_json::from_str(&line)
            .map_err(|e| YipError::Ipc(format!("Invalid response JSON: {e}")))?;

        if res.get("ok").and_then(|b| b.as_bool()) == Some(true) {
            let version = res
                .get("protocol_version")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
                .unwrap_or(PROTOCOL_VERSION);
            return Ok(Some(version));
        }

        let code = res.get("code").and_then(|c| c.as_str());
        let err_msg = res
            .get("error")
            .or_else(|| res.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("unknown error");

        // Pre-v1 daemons do not recognize `hello`: either they reply with
        // `code: "unknown_command"` or (prior to femboyisp/yip#409) serde's
        // `invalid JSON command: unknown variant `hello`, expected one of ...`.
        let lower_err = err_msg.to_ascii_lowercase();
        if code == Some("unknown_command")
            || lower_err.contains("unknown command")
            || (code.is_none() && lower_err.contains("unknown variant `hello`"))
        {
            return Ok(None);
        }

        if code.is_some() {
            return Err(refusal_error(&res, &hello));
        }
        Err(YipError::Ipc(err_msg.to_string()))
    }

    async fn write_and_read_one<R, W>(
        lines: &mut tokio::io::Lines<BufReader<R>>,
        writer: &mut W,
        cmd: &serde_json::Value,
    ) -> Result<serde_json::Value, YipError>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        Self::write_and_read_one_detailed(lines, writer, cmd)
            .await
            .map_err(|f| f.error)
    }

    /// [`Self::write_and_read_one`], telling a refusal by yipd from a
    /// transport failure whose outcome is not known.
    async fn write_and_read_one_detailed<R, W>(
        lines: &mut tokio::io::Lines<BufReader<R>>,
        writer: &mut W,
        cmd: &serde_json::Value,
    ) -> Result<serde_json::Value, IpcFailure>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let payload = format!("{cmd}\n");
        writer
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| IpcFailure::unknown(format!("Failed to write query to yipd: {e}")))?;

        let Some(line) = lines
            .next_line()
            .await
            .map_err(|e| IpcFailure::unknown(format!("Failed to read response from yipd: {e}")))?
        else {
            return Err(IpcFailure::unknown("Empty response from yipd".to_string()));
        };
        let res: serde_json::Value = serde_json::from_str(&line)
            .map_err(|e| IpcFailure::unknown(format!("Invalid response JSON: {e}")))?;
        let code = res
            .get("code")
            .and_then(|c| c.as_str())
            .map(|c| c.to_string());
        if res.get("status").and_then(|s| s.as_str()) == Some("error") {
            let msg = res
                .get("message")
                .or_else(|| res.get("error"))
                .and_then(|m| m.as_str())
                .unwrap_or("unknown error");
            return Err(IpcFailure::refused(code, msg.to_string()));
        }
        if res.get("ok").and_then(|b| b.as_bool()) == Some(false) {
            // The typed text for permission, version and load refusals.
            return Err(IpcFailure {
                outcome: IpcOutcome::Refused { code },
                error: refusal_error(&res, cmd),
            });
        }
        Ok(res)
    }

    /// Negotiates protocol v1 with `yipd` (`hello`) and returns the agreed version.
    pub async fn hello(&self) -> Result<u32, YipError> {
        within(self.timeout, "hello", self.hello_inner()).await
    }

    async fn hello_inner(&self) -> Result<u32, YipError> {
        let (reader, mut writer) = self.connect_io().await?;
        let mut lines = BufReader::new(reader).lines();
        match Self::negotiate_hello_io(&mut lines, &mut writer).await? {
            Some(v) => Ok(v),
            None => Err(YipError::Ipc(format!(
                "yipd does not support control protocol v{}..={}",
                VersionRange::SUPPORTED.min_version,
                VersionRange::SUPPORTED.max_version,
            ))),
        }
    }

    /// Send a JSON command payload (after negotiating `hello` v1) and await the
    /// single-line JSON response.
    pub async fn send_query(&self, cmd: &serde_json::Value) -> Result<serde_json::Value, YipError> {
        self.send_query_within(cmd, self.timeout).await
    }

    async fn send_query_within(
        &self,
        cmd: &serde_json::Value,
        limit: std::time::Duration,
    ) -> Result<serde_json::Value, YipError> {
        self.send_query_detailed_within(cmd, limit)
            .await
            .map_err(|f| f.error)
    }

    /// [`Self::send_query`], saying what is known about the outcome when
    /// it fails: refused by yipd, not sent, timed out, or unknown.
    pub async fn send_query_detailed(
        &self,
        cmd: &serde_json::Value,
    ) -> Result<serde_json::Value, IpcFailure> {
        self.send_query_detailed_within(cmd, self.timeout).await
    }

    async fn send_query_detailed_within(
        &self,
        cmd: &serde_json::Value,
        limit: std::time::Duration,
    ) -> Result<serde_json::Value, IpcFailure> {
        let what = cmd
            .get("cmd")
            .and_then(|c| c.as_str())
            .unwrap_or("a request")
            .to_string();
        match tokio::time::timeout(limit, self.send_query_inner(cmd)).await {
            Ok(result) => result,
            Err(_) => Err(IpcFailure {
                outcome: IpcOutcome::TimedOut,
                error: YipError::Ipc(format!(
                    "yipd did not answer {what} within {} ms",
                    limit.as_millis()
                )),
            }),
        }
    }

    async fn send_query_inner(
        &self,
        cmd: &serde_json::Value,
    ) -> Result<serde_json::Value, IpcFailure> {
        let (reader, mut writer) = self.connect_io().await.map_err(IpcFailure::not_sent)?;
        let mut lines = BufReader::new(reader).lines();
        if cmd.get("cmd").and_then(|c| c.as_str()) != Some("hello") {
            let _ = Self::negotiate_hello_io(&mut lines, &mut writer)
                .await
                .map_err(IpcFailure::not_sent)?;
        }
        Self::write_and_read_one_detailed(&mut lines, &mut writer, cmd).await
    }

    /// Open a persistent v1 telemetry subscription (`hello` + `subscribe`).
    pub async fn subscribe(
        &self,
        interval_ms: u64,
        peers: bool,
    ) -> Result<TelemetrySubscription, YipError> {
        within(
            self.timeout,
            "subscribe",
            self.subscribe_inner(interval_ms, peers),
        )
        .await
    }

    async fn subscribe_inner(
        &self,
        interval_ms: u64,
        peers: bool,
    ) -> Result<TelemetrySubscription, YipError> {
        let (reader, mut writer) = self.connect_io().await?;
        let mut lines = BufReader::new(reader).lines();
        match Self::negotiate_hello_io(&mut lines, &mut writer).await? {
            Some(v) if v >= 1 => {}
            _ => {
                return Err(YipError::Ipc(
                    "subscribe requires yipd control protocol version 1".to_string(),
                ));
            }
        }
        let cmd = serde_json::json!({
            "cmd": "subscribe",
            "interval_ms": interval_ms,
            "peers": peers,
        });
        let _ = Self::write_and_read_one(&mut lines, &mut writer, &cmd).await?;
        Ok(TelemetrySubscription { lines, writer })
    }

    /// [`Self::status`], but a refused socket is asked again up to
    /// `attempts` times first, `backoff` apart (doubling, at most
    /// `max_backoff`): yipd binds its socket `0600` and only then sets its
    /// group and mode, so a Connect pressed as yipd starts would otherwise
    /// report "permission denied" a moment before the background link
    /// connects. Only a failed request opens one more connection, to tell a
    /// refused socket apart from other failures.
    pub async fn status_with_permission_grace(
        &self,
        attempts: u32,
        mut backoff: std::time::Duration,
        max_backoff: std::time::Duration,
    ) -> Result<DaemonStatus, YipError> {
        let mut denied = 0;
        loop {
            let err = match self.status().await {
                Ok(status) => return Ok(status),
                Err(e) => e,
            };
            if denied >= attempts || !self.refuses_access().await {
                return Err(err);
            }
            denied += 1;
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(max_backoff);
        }
    }

    /// Whether opening yipd's socket is refused for lack of rights.
    async fn refuses_access(&self) -> bool {
        matches!(
            crate::control::open(&self.socket_path, &self.trust).await,
            Err(ControlError::PermissionDenied { .. })
        )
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
            .send_query_within(
                &serde_json::json!({ "cmd": "cert_renew" }),
                CERT_RENEW_TIMEOUT,
            )
            .await?;
        serde_json::from_value(res)
            .map_err(|e| YipError::Ipc(format!("Invalid cert_renew response: {e}")))
    }

    /// Query the daemon's active split-tunnel policy and counters (`get_split_tunnel`).
    pub async fn get_split_tunnel(&self) -> Result<DaemonSplitTunnelStatus, YipError> {
        self.get_split_tunnel_detailed().await.map_err(|f| f.error)
    }

    /// [`Self::get_split_tunnel`], saying why it failed.
    pub async fn get_split_tunnel_detailed(&self) -> Result<DaemonSplitTunnelStatus, IpcFailure> {
        let res = self
            .send_query_detailed(&serde_json::json!({ "cmd": "get_split_tunnel" }))
            .await?;
        serde_json::from_value(res)
            .map_err(|e| IpcFailure::unknown(format!("Invalid get_split_tunnel response: {e}")))
    }

    /// Apply a split-tunnel policy live on `yipd` (`set_split_tunnel`).
    pub async fn set_split_tunnel(&self, cfg: &SplitTunnelConfig) -> Result<(), YipError> {
        self.set_split_tunnel_detailed(cfg)
            .await
            .map_err(|f| f.error)
    }

    /// [`Self::set_split_tunnel`], saying whether yipd refused the rules or
    /// the outcome is not known (a timeout, a dropped connection).
    pub async fn set_split_tunnel_detailed(
        &self,
        cfg: &SplitTunnelConfig,
    ) -> Result<(), IpcFailure> {
        let mode = match cfg.mode {
            SplitMode::Exclude => "exclude",
            SplitMode::Include => "include",
        };
        let _ = self
            .send_query_detailed(&serde_json::json!({
                "cmd": "set_split_tunnel",
                "enabled": cfg.enabled,
                "mode": mode,
                "cidrs": cfg.cidrs,
                "domains": cfg.domains,
                "apps": cfg.apps,
            }))
            .await?;
        Ok(())
    }

    /// Ask `yipd` to reload its configuration from disk (`reload`, v1-compliant: no `path`).
    pub async fn reload(&self) -> Result<String, YipError> {
        let res = self
            .send_query(&serde_json::json!({ "cmd": "reload" }))
            .await?;
        Ok(res
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("Configuration reloaded")
            .to_string())
    }

    /// Query active mesh peers and their metrics (`list_peers`).
    pub async fn list_peers(&self) -> Result<Vec<PeerInfo>, YipError> {
        let res = self
            .send_query(&serde_json::json!({ "cmd": "list_peers" }))
            .await?;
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
            if !peer.has_reported_name() {
                if let Some(pk_arr) = item.get("public_key").and_then(|v| v.as_array()) {
                    let bytes: Vec<u8> = pk_arr
                        .iter()
                        .filter_map(|b| b.as_u64().map(|x| x as u8))
                        .collect();
                    if bytes.len() == 32 {
                        peer.name = key_peer_name(&bytes);
                    }
                } else if let Some(pk_str) = item.get("public_key").and_then(|v| v.as_str()) {
                    let short: String = pk_str.chars().take(8).collect();
                    peer.name = format!("peer-{short}");
                }
            }
            if peer.endpoint.is_none() {
                if let Some(ep) = item.get("endpoint").and_then(|v| v.as_str()) {
                    peer.endpoint = Some(ep.to_string());
                }
            }
            // `direct` describes the path to a connected peer only: a peer
            // without an endpoint and not relayed has not been reached, and
            // `state` (not `direct`) says so (see `PeerInfo::is_connected`).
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
