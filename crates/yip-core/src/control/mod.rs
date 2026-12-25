//! Typed client for `yipd`'s local control socket.
//!
//! On the desktop the tunnel runs in `yipd`; the app only talks to it over
//! the control socket. This module is that conversation, built on the
//! request and response types `yipd` itself uses
//! ([`yip_proto::control`], control protocol v1, femboyisp/yip#369):
//!
//! * [`ControlClient`] knows where the socket is and opens connections.
//! * [`ControlConnection`] is one negotiated connection (`hello` done) that
//!   carries typed [`ControlCmd`] requests and [`ControlResponse`] replies.
//! * [`TelemetryStream`] is a connection turned into a `subscribe` stream.
//! * [`ControlError`] says why something failed in terms a client can act
//!   on, with a [`Display`](std::fmt::Display) text fit to show the user.
//! * [`DaemonLink`] keeps a [`TunnelStateMachine`](crate::tunnel::TunnelStateMachine)
//!   in step with the daemon.
//!
//! # Wire format
//!
//! One JSON object per line each way. The first request on a connection is
//! `hello` with the version range this build speaks; `yipd` answers with the
//! version it picked, or an `unsupported_version` error that leaves the
//! connection open. A daemon that predates versioning answers `hello` with
//! `unknown_command`: the connection then runs at version 0, and
//! [`ControlConnection::subscribe`] is not available.
//!
//! # Who may do what
//!
//! On Linux `yipd` checks the caller's uid and groups (`SO_PEERCRED`) and
//! grants one of three roles ([`ControlTier`]). By default:
//!
//! | role      | held by                                    | covers |
//! |-----------|--------------------------------------------|--------|
//! | `read`    | group `yip` (`YIP_CONTROL_SOCKET_GROUP`)   | `status`, `list_peers`, `subscribe`, `cert_status`, `get_*` |
//! | `operate` | group `yip-operators`                      | `set_split_tunnel`, `set_fec_config`, `set_daita_config`, `get_crypto_status`, `ping_peer`, `trace_path` |
//! | `admin`   | root and the daemon's own user             | `add_peer`, `remove_peer`, `cert_renew`, `trigger_rekey`, `reload`, `create_ticket`, ... |
//!
//! `yipd` binds the socket `0660 root:yip`, so a user outside the `yip`
//! group cannot even open it: that is [`ControlError::PermissionDenied`].
//! A user who can open it but whose role is too low for a command gets
//! [`ControlError::Forbidden`] with the role that command needs. `hello` does
//! not report the caller's role; a refusal is the only way to learn it.
//!
//! # Example
//!
//! ```no_run
//! # async fn demo() -> Result<(), yip_core::control::ControlError> {
//! use yip_core::control::ControlClient;
//!
//! let client = ControlClient::new(ControlClient::default_path());
//! let status = client.status().await?;
//! println!("{} on {}", status.node_addr, status.device);
//!
//! let mut stream = client.subscribe(1000, true).await?;
//! while let Some(frame) = stream.next_frame().await? {
//!     println!("frame {}: {} bytes in", frame.seq, frame.snapshot.traffic.rx_bytes);
//! }
//! # Ok(())
//! # }
//! ```

mod link;
mod trust;
#[cfg(windows)]
mod winpipe;
#[cfg(windows)]
pub use winpipe::PIPE_CLIENT_ACCESS;

pub use link::{
    DaemonLink, LinkOptions, LinkUpdate, FIRST_PERMISSION_GRACE_ATTEMPTS, PERMISSION_GRACE_ATTEMPTS,
};
pub use trust::{
    DaemonTrust, PipeServer, ADMINISTRATORS_SID, DAEMON_SID_ENV, DAEMON_UID_ENV, LOCAL_SYSTEM_SID,
    YIPD_SERVICE_SID,
};

use std::path::{Path, PathBuf};

use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Lines};

pub use yip_proto::control::{
    ControlCmd, ControlResponse, ControlTier, ErrorCode, RelayStatus, TelemetryFrame, VersionRange,
    MAX_TELEMETRY_INTERVAL_MS, MIN_PROTOCOL_VERSION, MIN_TELEMETRY_INTERVAL_MS, PROTOCOL_VERSION,
};
pub use yip_proto::peer::PeerStats;

/// Where `yipd` binds its control socket on Linux and macOS: in its
/// root-owned runtime directory (`RuntimeDirectory=yipd`).
///
/// There is deliberately no fallback to `/tmp`: any local user can bind a
/// socket there and pose as `yipd`.
pub const DEFAULT_SOCKET: &str = "/run/yipd/yip.sock";
/// `yipd`'s named pipe on Windows.
pub const DEFAULT_WINDOWS_PIPE: &str = r"\\.\pipe\yipd";
/// The group whose members may open the socket and hold the read role.
pub const DEFAULT_CONTROL_GROUP: &str = "yip";
/// The group whose members hold the operate role.
pub const DEFAULT_OPERATOR_GROUP: &str = "yip-operators";

/// Why a control request failed.
///
/// [`Display`](std::fmt::Display) is written for the user: it says what to
/// do. Match on the variant to act on it in code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum ControlError {
    /// No control socket, or nothing listening on it: `yipd` is not running.
    #[error(
        "yipd is not running (no control socket at {path}). Start it, for example with `sudo systemctl start yipd`."
    )]
    NotRunning { path: String },

    /// The OS refused to open the socket (`EACCES`): the user is not in the
    /// group that owns it.
    #[error("{}", permission_denied_message(path))]
    PermissionDenied { path: String },

    /// `yipd` refused the command: the caller's role does not cover it.
    /// `needed` is the role the command needs.
    #[error("{}", forbidden_message(*needed, message))]
    Forbidden {
        needed: ControlTier,
        message: String,
    },

    /// No control protocol version in common.
    #[error(
        "This app speaks yipd control protocol {}..={}; {message}. Update yip or the app so they match.",
        MIN_PROTOCOL_VERSION,
        PROTOCOL_VERSION
    )]
    UnsupportedVersion {
        supported: Option<VersionRange>,
        message: String,
    },

    /// Too many control clients are connected.
    #[error("yipd has too many control clients connected; try again shortly.")]
    Busy,

    /// `yipd` is shutting down.
    #[error("yipd is shutting down.")]
    ShuttingDown,

    /// The command ran and did not succeed (unknown peer, bad value, ...).
    #[error("yipd: {message}")]
    Failed { code: ErrorCode, message: String },

    /// `yipd` sent something this client does not understand.
    #[error("Unexpected reply from yipd: {0}")]
    Protocol(String),

    /// The connection failed or dropped.
    #[error("Lost the connection to yipd: {0}")]
    Io(String),

    /// The socket is not provably `yipd`'s (wrong owner, world-writable
    /// directory, or served by another user), so the client refused it.
    #[error("{}", untrusted_message(path, reason))]
    Untrusted { path: String, reason: String },
}

fn permission_denied_message(path: &str) -> String {
    permission_denied_message_for(cfg!(windows), path)
}

/// The text for a refused socket (`windows`: yipd's named pipe).
fn permission_denied_message_for(windows: bool, path: &str) -> String {
    if windows {
        format!(
            "Permission denied opening yipd's control pipe {path}. yipd's pipe admits SYSTEM, elevated Administrators, yipd's service account and the members of yipd's control group (the local group `{DEFAULT_CONTROL_GROUP}`, or the one yipd's YIP_CONTROL_SOCKET_GROUP names). Ask an administrator to create that group if it is missing and add your account to it, then sign out and back in."
        )
    } else {
        format!(
            "Permission denied opening yipd's control socket {path}. Add your user to the `{DEFAULT_CONTROL_GROUP}` group (`sudo usermod -aG {DEFAULT_CONTROL_GROUP} $USER`), then log out and back in."
        )
    }
}

fn untrusted_message(path: &str, reason: &str) -> String {
    let fix = if cfg!(windows) {
        format!(
            "If yipd runs as another service account, set {}=<its SID>.",
            trust::DAEMON_SID_ENV
        )
    } else {
        format!(
            "If yipd runs as a non-root service user, set {}=<its uid>.",
            trust::DAEMON_UID_ENV
        )
    };
    format!(
        "Refusing the control socket {path}: {reason}. Another user may be impersonating yipd. {fix}"
    )
}

fn forbidden_message(needed: ControlTier, message: &str) -> String {
    let how = match needed {
        _ if cfg!(windows) => format!(
            "This needs yipd's {} role. Ask an administrator to list your user in yipd's `control_{}` setting.",
            needed.name(),
            needed.name()
        ),
        ControlTier::Read => format!(
            "yipd gives this user no control role. Add your user to the `{DEFAULT_CONTROL_GROUP}` group (`sudo usermod -aG {DEFAULT_CONTROL_GROUP} $USER`), then log out and back in."
        ),
        ControlTier::Operate => format!(
            "This needs yipd's operate role. Add your user to the `{DEFAULT_OPERATOR_GROUP}` group (`sudo usermod -aG {DEFAULT_OPERATOR_GROUP} $USER`), then log out and back in."
        ),
        ControlTier::Admin => "This needs yipd's admin role: run it as root or as yipd's own user, or list your user in yipd's `control_admin` setting.".to_string(),
    };
    if message.is_empty() {
        how
    } else {
        format!("{how} (yipd: {message})")
    }
}

impl ControlError {
    /// Whether trying again later may succeed without the user doing
    /// anything: the daemon is down, busy, restarting, or the link dropped.
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::NotRunning { .. } | Self::Busy | Self::ShuttingDown | Self::Io(_)
        )
    }

    /// Whether the user lacks the rights for what was asked: not in the
    /// socket's group, or a role too low for the command.
    pub fn is_permission(&self) -> bool {
        matches!(self, Self::PermissionDenied { .. } | Self::Forbidden { .. })
    }

    /// The role a refused command needs, for [`ControlError::Forbidden`].
    pub fn needed_role(&self) -> Option<ControlTier> {
        match self {
            Self::Forbidden { needed, .. } => Some(*needed),
            _ => None,
        }
    }

    pub(crate) fn from_connect(path: &Path, e: &std::io::Error) -> Self {
        let path = path.display().to_string();
        match e.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                Self::NotRunning { path }
            }
            std::io::ErrorKind::PermissionDenied => Self::PermissionDenied { path },
            _ => Self::Io(format!("cannot connect to {path}: {e}")),
        }
    }

    /// The error a refusal line (`{"ok": false, ...}`) stands for. `needed`
    /// is the tier of the command it answers.
    pub(crate) fn from_refusal(v: &serde_json::Value, needed: ControlTier) -> Self {
        let message = v
            .get("error")
            .or_else(|| v.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("unknown error")
            .to_string();
        let code: ErrorCode = v
            .get("code")
            .and_then(|c| serde_json::from_value(c.clone()).ok())
            .unwrap_or_default();
        match code {
            ErrorCode::Forbidden => Self::Forbidden { needed, message },
            ErrorCode::UnsupportedVersion => Self::UnsupportedVersion {
                supported: v
                    .get("supported")
                    .and_then(|s| serde_json::from_value(s.clone()).ok()),
                message,
            },
            ErrorCode::Busy => Self::Busy,
            ErrorCode::ShuttingDown => Self::ShuttingDown,
            code => Self::Failed { code, message },
        }
    }
}

impl From<ControlError> for crate::errors::YipError {
    fn from(e: ControlError) -> Self {
        crate::errors::YipError::Ipc(e.to_string())
    }
}

/// What `status` reports: the fields of [`ControlResponse::Status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeStatus {
    /// `yipd`'s version.
    pub version: String,
    /// This node's overlay IPv6 address.
    pub node_addr: String,
    /// The TUN device `yipd` runs.
    pub device: String,
    pub public_key: String,
    pub listen_port: u16,
    pub network_id: String,
    pub peers_count: usize,
    pub uptime_secs: u64,
    /// The overlay IPv4 address, when the network assigns one.
    pub mesh_ipv4: Option<String>,
    /// Rendezvous relays, primary first.
    pub relays: Vec<RelayStatus>,
    /// The pinned network-map key, with a controller.
    pub netmap_key: Option<String>,
}

type Reader = Lines<BufReader<Box<dyn AsyncRead + Unpin + Send>>>;
type Writer = Box<dyn AsyncWrite + Unpin + Send>;

/// Where `yipd`'s control socket is, and how to open it.
///
/// Every convenience method opens its own connection, so a `ControlClient`
/// is cheap to clone and share. Hold a [`ControlConnection`] to send several
/// requests over one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlClient {
    path: PathBuf,
    trust: DaemonTrust,
    reply_timeout: std::time::Duration,
}

/// How long a [`ControlClient`] waits for any one reply (`hello`,
/// `status`, ...) before giving up with [`ControlError::Io`].
pub const DEFAULT_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

impl Default for ControlClient {
    fn default() -> Self {
        Self::new(Self::default_path())
    }
}

impl ControlClient {
    /// A client for the socket (Windows: named pipe) at `path`, trusting
    /// the uids in [`DaemonTrust::default`] to serve it.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            trust: DaemonTrust::default(),
            reply_timeout: DEFAULT_REPLY_TIMEOUT,
        }
    }

    /// Wait at most `timeout` for each reply.
    pub fn with_reply_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.reply_timeout = timeout;
        self
    }

    /// Trust these uids, not the default ones, to serve the socket.
    pub fn with_trust(mut self, trust: DaemonTrust) -> Self {
        self.trust = trust;
        self
    }

    /// The socket to use when none is configured: `$YIP_SOCKET` (or
    /// `$YIPD_SOCKET`) if set, else [`DEFAULT_SOCKET`]; on Windows,
    /// [`DEFAULT_WINDOWS_PIPE`]. A path from the environment is checked
    /// like any other (see [`DaemonTrust`]).
    pub fn default_path() -> PathBuf {
        Self::default_path_from(
            std::env::var("YIP_SOCKET")
                .or_else(|_| std::env::var("YIPD_SOCKET"))
                .ok()
                .as_deref(),
        )
    }

    /// [`default_path`](Self::default_path) with the override given: the
    /// value of `$YIP_SOCKET` (or `$YIPD_SOCKET`), if any.
    pub fn default_path_from(env_override: Option<&str>) -> PathBuf {
        match env_override.filter(|p| !p.trim().is_empty()) {
            Some(p) => PathBuf::from(p),
            None if cfg!(windows) => PathBuf::from(DEFAULT_WINDOWS_PIPE),
            None => PathBuf::from(DEFAULT_SOCKET),
        }
    }

    /// The socket this client opens.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The uids this client trusts to serve the socket.
    pub fn trust(&self) -> &DaemonTrust {
        &self.trust
    }

    /// Open a connection and negotiate the protocol version (`hello`).
    pub async fn connect(&self) -> Result<ControlConnection, ControlError> {
        let (reader, writer) = open(&self.path, &self.trust).await?;
        let mut conn = ControlConnection {
            lines: BufReader::new(reader).lines(),
            writer,
            version: 0,
            reply_timeout: self.reply_timeout,
        };
        conn.version = conn.hello().await?;
        Ok(conn)
    }

    /// Send one command on a new connection and return the reply.
    pub async fn request(&self, cmd: &ControlCmd) -> Result<ControlResponse, ControlError> {
        self.connect().await?.request(cmd).await
    }

    /// `status`: the node's address, device, uptime and relays.
    pub async fn status(&self) -> Result<NodeStatus, ControlError> {
        self.connect().await?.status().await
    }

    /// `list_peers`: every peer's state and counters.
    pub async fn list_peers(&self) -> Result<Vec<PeerStats>, ControlError> {
        match self.request(&ControlCmd::ListPeers).await? {
            ControlResponse::ListPeers { peers, .. } => Ok(peers),
            other => Err(unexpected("list_peers", &other)),
        }
    }

    /// `subscribe`: a stream of telemetry frames every `interval_ms`
    /// (clamped to [`MIN_TELEMETRY_INTERVAL_MS`]..=[`MAX_TELEMETRY_INTERVAL_MS`]),
    /// with each peer's stats if `peers`.
    pub async fn subscribe(
        &self,
        interval_ms: u64,
        peers: bool,
    ) -> Result<TelemetryStream, ControlError> {
        self.connect().await?.subscribe(interval_ms, peers).await
    }
}

/// Open the control socket at `path`, after checking that `trust` admits
/// whoever owns and serves it. Shared with [`crate::ipc::IpcClient`].
pub(crate) async fn open(
    path: &Path,
    trust: &DaemonTrust,
) -> Result<(Box<dyn AsyncRead + Unpin + Send>, Writer), ControlError> {
    #[cfg(unix)]
    {
        trust.check_path(path)?;
        let stream = connect_peer(path, trust).await?;
        let (r, w) = stream.into_split();
        Ok((Box::new(r), Box::new(w)))
    }
    #[cfg(windows)]
    {
        const ERROR_PIPE_BUSY: i32 = 231;
        let mut attempts = 0u8;
        let pipe = loop {
            // Exactly the access yipd's DACL grants (see `winpipe`).
            match winpipe::open_pipe(path) {
                Ok(client) => break client,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 5 => {
                    attempts += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
                Err(e) => return Err(ControlError::from_connect(path, &e)),
            }
        };
        trust.check_pipe(path, &trust::pipe_server(&pipe))?;
        let (r, w) = tokio::io::split(pipe);
        Ok((Box::new(r), Box::new(w)))
    }
}

/// Connect to `path` and check the live peer credential of whoever
/// serves it (the step of [`open`] after the path checks).
#[cfg(unix)]
pub(crate) async fn connect_peer(
    path: &Path,
    trust: &DaemonTrust,
) -> Result<tokio::net::UnixStream, ControlError> {
    let stream = tokio::net::UnixStream::connect(path)
        .await
        .map_err(|e| ControlError::from_connect(path, &e))?;
    let peer = stream
        .peer_cred()
        .map(|c| c.uid())
        .map_err(|e| e.to_string());
    trust.check_peer(path, peer)?;
    Ok(stream)
}

fn unexpected(cmd: &str, got: &ControlResponse) -> ControlError {
    let json = serde_json::to_string(got).unwrap_or_default();
    let mut short: String = json.chars().take(160).collect();
    if short.len() < json.len() {
        short.push('…');
    }
    ControlError::Protocol(format!("`{cmd}` got {short}"))
}

/// One open, version-negotiated control connection.
pub struct ControlConnection {
    lines: Reader,
    writer: Writer,
    version: u32,
    reply_timeout: std::time::Duration,
}

impl std::fmt::Debug for ControlConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlConnection")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl ControlConnection {
    /// The negotiated control protocol version; 0 for a daemon that
    /// predates versioning.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Send `cmd` and return its reply. A refusal (`"ok": false`) comes
    /// back as the matching [`ControlError`].
    pub async fn request(&mut self, cmd: &ControlCmd) -> Result<ControlResponse, ControlError> {
        self.send(cmd).await?;
        let v = self.read_value().await?;
        if is_refusal(&v) {
            return Err(ControlError::from_refusal(&v, cmd.tier()));
        }
        serde_json::from_value(v).map_err(|e| ControlError::Protocol(e.to_string()))
    }

    /// `status` on this connection.
    pub async fn status(&mut self) -> Result<NodeStatus, ControlError> {
        match self.request(&ControlCmd::Status).await? {
            ControlResponse::Status {
                version,
                node_addr,
                device,
                public_key,
                listen_port,
                network_id,
                peers_count,
                uptime_secs,
                mesh_ipv4,
                relays,
                netmap_key,
                ..
            } => Ok(NodeStatus {
                version,
                node_addr,
                device,
                public_key,
                listen_port,
                network_id,
                peers_count,
                uptime_secs,
                mesh_ipv4,
                relays,
                netmap_key,
            }),
            other => Err(unexpected("status", &other)),
        }
    }

    /// Turn this connection into a telemetry stream (`subscribe`, protocol
    /// version 1).
    pub async fn subscribe(
        mut self,
        interval_ms: u64,
        peers: bool,
    ) -> Result<TelemetryStream, ControlError> {
        if self.version < 1 {
            return Err(ControlError::UnsupportedVersion {
                supported: None,
                message: "this yipd predates control protocol v1 and cannot stream telemetry"
                    .into(),
            });
        }
        let interval_ms = interval_ms.clamp(MIN_TELEMETRY_INTERVAL_MS, MAX_TELEMETRY_INTERVAL_MS);
        let cmd = ControlCmd::Subscribe { interval_ms, peers };
        self.send(&cmd).await?;
        // yipd answers with an ack (keep a frame, should one come first) or
        // a refusal.
        let v = self.read_value().await?;
        if is_refusal(&v) {
            return Err(ControlError::from_refusal(&v, cmd.tier()));
        }
        let mut stream = TelemetryStream {
            conn: self,
            pending: None,
        };
        stream.pending = stream_frame(v)?;
        Ok(stream)
    }

    async fn hello(&mut self) -> Result<u32, ControlError> {
        let cmd = ControlCmd::Hello {
            min_version: MIN_PROTOCOL_VERSION,
            max_version: PROTOCOL_VERSION,
        };
        if let Err(write_err) = self.send(&cmd).await {
            // yipd writes its refusal to a caller with no role on accept and
            // closes: the write can fail while the reason waits to be read.
            return match self.read_value().await {
                Ok(v) if is_refusal(&v) => Err(ControlError::from_refusal(&v, ControlTier::Read)),
                _ => Err(write_err),
            };
        }
        let v = self.read_value().await?;
        if is_refusal(&v) {
            let err = ControlError::from_refusal(&v, ControlTier::Read);
            let legacy = match &err {
                ControlError::Failed { code, message } => {
                    *code == ErrorCode::UnknownCommand
                        || message.contains("unknown variant `hello`")
                }
                _ => false,
            };
            return if legacy { Ok(0) } else { Err(err) };
        }
        match serde_json::from_value(v) {
            Ok(ControlResponse::Hello {
                protocol_version, ..
            }) => Ok(protocol_version),
            Ok(other) => Err(unexpected("hello", &other)),
            Err(e) => Err(ControlError::Protocol(e.to_string())),
        }
    }

    async fn send(&mut self, cmd: &ControlCmd) -> Result<(), ControlError> {
        let mut line =
            serde_json::to_vec(cmd).map_err(|e| ControlError::Protocol(e.to_string()))?;
        line.push(b'\n');
        self.writer
            .write_all(&line)
            .await
            .map_err(|e| ControlError::Io(e.to_string()))?;
        self.writer
            .flush()
            .await
            .map_err(|e| ControlError::Io(e.to_string()))
    }

    /// The next line from `yipd`, as JSON.
    async fn read_value(&mut self) -> Result<serde_json::Value, ControlError> {
        let line = tokio::time::timeout(self.reply_timeout, self.lines.next_line())
            .await
            .map_err(|_| {
                ControlError::Io(format!(
                    "yipd did not answer within {:?}",
                    self.reply_timeout
                ))
            })?
            .map_err(|e| ControlError::Io(e.to_string()))?
            .ok_or_else(|| ControlError::Io("yipd closed the connection".into()))?;
        serde_json::from_str(&line)
            .map_err(|e| ControlError::Protocol(format!("invalid JSON from yipd: {e}")))
    }
}

fn is_refusal(v: &serde_json::Value) -> bool {
    v.get("ok").and_then(serde_json::Value::as_bool) == Some(false)
}

/// A telemetry frame and its FEC `recovery_rate_ratio` as yipd sent it
/// (`None` when `null` or missing: nothing to recover, see
/// [`crate::ipc::telemetry_frame_from_json`]).
pub type StreamedFrame = (TelemetryFrame, Option<f64>);

/// The frame in a stream line, or `None` for a line that is not one (an
/// interleaved reply). yipd sends `recovery_rate_ratio: null` when nothing
/// was lost (yip #579), which the typed frame cannot hold: it is read
/// through [`crate::ipc::telemetry_frame_from_json`].
fn stream_frame(v: serde_json::Value) -> Result<Option<StreamedFrame>, ControlError> {
    let Some(telemetry) = v.get("telemetry") else {
        return Ok(None);
    };
    crate::ipc::telemetry_frame_from_json(telemetry.clone())
        .map(Some)
        .map_err(|e| ControlError::Protocol(format!("invalid telemetry frame: {e}")))
}

/// A `subscribe` stream: [`TelemetryFrame`]s at the requested interval.
#[derive(Debug)]
pub struct TelemetryStream {
    conn: ControlConnection,
    pending: Option<StreamedFrame>,
}

impl TelemetryStream {
    /// The next frame; `Ok(None)` once `yipd` closes the stream.
    pub async fn next_frame(&mut self) -> Result<Option<TelemetryFrame>, ControlError> {
        Ok(self
            .next_frame_with_fec_rate()
            .await?
            .map(|(frame, _)| frame))
    }

    /// [`next_frame`](Self::next_frame), with the FEC recovery ratio as
    /// yipd sent it.
    pub async fn next_frame_with_fec_rate(
        &mut self,
    ) -> Result<Option<StreamedFrame>, ControlError> {
        if let Some(f) = self.pending.take() {
            return Ok(Some(f));
        }
        loop {
            let line = match self.conn.lines.next_line().await {
                Ok(Some(line)) => line,
                Ok(None) => return Ok(None),
                Err(e) => return Err(ControlError::Io(e.to_string())),
            };
            let v: serde_json::Value = serde_json::from_str(&line)
                .map_err(|e| ControlError::Protocol(format!("invalid JSON from yipd: {e}")))?;
            if is_refusal(&v) {
                return Err(ControlError::from_refusal(&v, ControlTier::Read));
            }
            if let Some(frame) = stream_frame(v)? {
                return Ok(Some(frame));
            }
        }
    }

    /// [`next_frame`](Self::next_frame), giving up with
    /// [`ControlError::Io`] when no frame arrives within `idle`.
    pub async fn next_frame_within(
        &mut self,
        idle: std::time::Duration,
    ) -> Result<Option<StreamedFrame>, ControlError> {
        tokio::time::timeout(idle, self.next_frame_with_fec_rate())
            .await
            .map_err(|_| ControlError::Io(format!("no telemetry from yipd for {idle:?}")))?
    }

    /// Stop the stream (`unsubscribe`) and close the connection.
    pub async fn unsubscribe(mut self) -> Result<(), ControlError> {
        self.conn.send(&ControlCmd::Unsubscribe).await
    }
}

#[cfg(test)]
mod sid_tests;
#[cfg(all(test, unix))]
mod tests;
