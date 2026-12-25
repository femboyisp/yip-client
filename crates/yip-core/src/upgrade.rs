//! Safe `yipd` upgrades on Linux (#60).
//!
//! The coordinator stages the new daemon, swaps it in atomically, restarts the
//! service through the init system yip ships units for (systemd, OpenRC,
//! runit), and health-checks the result through the control socket: the
//! daemon must answer `status`, be the freshly started process, and have
//! re-established every peer that carried traffic shortly before the upgrade
//! (see [`RECENT_ACTIVITY`]). If that does not happen within the health
//! timeout ([`HEALTH_TIMEOUT`], [`PEER_HEALTH_TIMEOUT`]), the previous binary
//! (or package) is put back and the daemon restarted again.
//!
//! An upgrade across a wire-protocol break ([`WIRE_BREAKS`]: 0.2.x and 0.3
//! do not handshake with each other) is refused before anything changes,
//! unless the caller accepts that this node loses its peers until they are
//! upgraded too ([`UpgradePlan::accept_peer_loss`]).
//!
//! yipd has no drain RPC and no SIGTERM handler: "drain" is the init system's
//! stop. The kill switch (an nft table) is never flushed or touched by the
//! coordinator, so it stays armed while the daemon is down. DNS state that
//! lives on the tunnel link (systemd-resolved per-link servers and domains)
//! dies with the TUN device when yipd restarts, so [`ResolvedLinkGuard`]
//! snapshots it before and re-applies it after. Profiles and the yipd config
//! are guarded by [`FileGuard`]s.

use crate::errors::YipError;
use crate::ipc::IpcClient;
pub use crate::securefs::{
    check_dir_trusted, secure_replace, FileMeta, TrustedDir, TRUSTED_DIR_OWNER,
};
use crate::sysrun::{CmdOutput, CommandRunner};
use async_trait::async_trait;
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The acceptance bound for an upgrade (#60): stage, restart, healthy.
/// Holds for peers yipd reaches directly; see [`PEER_HEALTH_TIMEOUT`].
pub const UPGRADE_BUDGET: Duration = Duration::from_secs(5);

/// How long the restarted daemon has to become healthy when no peer has to
/// come back: running, the new process, the expected version, its control
/// socket answering.
pub const HEALTH_TIMEOUT: Duration = Duration::from_secs(4);

/// How long the restarted daemon has when recently active peers must come
/// back. From yipd (yip 78beba6): after the restart it handshakes again,
/// resending its Init every second (`HANDSHAKE_RETRY_MS`). A peer it cannot
/// reach on the known endpoint waits out the Direct window (`DIRECT_MS`,
/// 3 s) and the hole-punch window (`PUNCH_MS`, 5 s; both in `path.rs`)
/// before yipd goes through a relay, whose self-lookup takes 1.5-2 s
/// (`SELF_LOOKUP_TIMEOUT_*` in `relay_set.rs`). A NATed or relayed peer is
/// so 9-11 s from the restart at best, and 4 s would roll back every
/// upgrade of a node with one; 15 s leaves margin for a lost Init. A direct
/// peer is usually back in well under a second (the Linux E2E measures
/// 0.3 s), and the wait ends as soon as every required peer is back.
pub const PEER_HEALTH_TIMEOUT: Duration = Duration::from_secs(15);

/// A peer must come back after the restart only if yipd saw traffic with
/// it within this time before the upgrade.
///
/// yipd keeps a session "established" until the peer is removed, revoked
/// or its certificate expires, so a laptop switched off yesterday still
/// reads established, and requiring it would roll back every upgrade.
/// yipd's `last_activity_ms` moves with Data packets only, sent or received;
/// its idle keepalives (every 20-25 s, `IDLE_KEEPALIVE_MS` in yipd's
/// `dataplane.rs`) are Control packets and do not move it. So the field
/// cannot prove a quiet peer is online; it shows which sessions carried
/// traffic. 60 s is over twice the keepalive interval, the longest a live
/// session goes without any packet, and covers the usual application
/// keepalives (SSH, chat) of a peer in use. Peers quiet for longer are
/// listed in the report as not checked, not required.
pub const RECENT_ACTIVITY: Duration = Duration::from_secs(60);

/// Versions at which yipd stops handshaking with older nodes: an upgrade
/// (or downgrade) that crosses one cuts this node off from peers that are
/// not upgraded too. 0.3: 0.2.x and 0.3 do not handshake (yip #527 and the
/// handshake anti-replay changes).
pub const WIRE_BREAKS: &[(u64, u64)] = &[(0, 3)];

/// `0.3.0`, `0.3.0-1`, `v0.3.0-r1`, `1:0.2.1-1` as (major, minor, patch).
pub fn parse_semver(v: &str) -> Option<(u64, u64, u64)> {
    let v = v.trim();
    let v = v.rsplit_once(':').map_or(v, |(_, rest)| rest);
    let v = v.trim_start_matches('v');
    let mut it = v.split(|c: char| !c.is_ascii_digit()).take(3);
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    let patch = it.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

/// The wire-protocol break between `from` and `to`, if they straddle one:
/// the version as `"0.3"`.
pub fn wire_break(from: &str, to: &str) -> Option<String> {
    let (f, t) = (parse_semver(from)?, parse_semver(to)?);
    WIRE_BREAKS.iter().find_map(|&(maj, min)| {
        let below = |v: (u64, u64, u64)| (v.0, v.1) < (maj, min);
        (below(f) != below(t)).then(|| format!("{maj}.{min}"))
    })
}

/// What to tell the user before an upgrade across a wire-protocol break.
pub fn wire_break_notice(from: &str, to: &str, at: &str) -> String {
    format!(
        "yipd {from} -> {to} crosses {at}: nodes below {at} and nodes at {at} or later do not \
         handshake with each other. Upgrade the whole mesh together: once this node runs {to}, \
         every peer still on the other side of {at} is unreachable from it until that peer is \
         upgraded too. The health check then cannot require those peers."
    )
}

// ---------------------------------------------------------------------------
// Init systems
// ---------------------------------------------------------------------------

/// How `yipd` is supervised.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ServiceBackend {
    Systemd {
        unit: String,
    },
    OpenRc {
        service: String,
        init_script: PathBuf,
    },
    Runit {
        service_dir: PathBuf,
    },
}

impl ServiceBackend {
    pub fn systemd(unit: impl Into<String>) -> Self {
        Self::Systemd { unit: unit.into() }
    }

    pub fn openrc(service: impl Into<String>) -> Self {
        let service = service.into();
        let init_script = PathBuf::from("/etc/init.d").join(&service);
        Self::OpenRc {
            service,
            init_script,
        }
    }

    pub fn runit(service_dir: impl Into<PathBuf>) -> Self {
        Self::Runit {
            service_dir: service_dir.into(),
        }
    }

    /// Detect the init system supervising `service` on this host.
    pub fn detect(service: &str) -> Option<Self> {
        Self::detect_in(Path::new("/"), service)
    }

    /// [`Self::detect`] against a different filesystem root (tests).
    pub fn detect_in(root: &Path, service: &str) -> Option<Self> {
        let at = |p: &str| root.join(p.trim_start_matches('/'));
        if at("/run/systemd/system").is_dir() {
            return Some(Self::systemd(service));
        }
        if at("/run/openrc").is_dir() || at(&format!("/etc/init.d/{service}")).is_file() {
            return Some(Self::OpenRc {
                service: service.to_string(),
                init_script: at(&format!("/etc/init.d/{service}")),
            });
        }
        for dir in [
            "/var/service",
            "/etc/service",
            "/run/runit/service",
            "/service",
        ] {
            let d = at(dir).join(service);
            if d.join("run").is_file() {
                return Some(Self::runit(d));
            }
        }
        None
    }

    pub fn name(&self) -> String {
        match self {
            Self::Systemd { unit } => format!("systemd:{unit}"),
            Self::OpenRc { service, .. } => format!("openrc:{service}"),
            Self::Runit { service_dir } => format!("runit:{}", service_dir.display()),
        }
    }

    /// Stop the running daemon (the drain) and start it again. Returns once
    /// the init system has accepted the restart; health is checked separately.
    pub fn restart(&self, runner: &dyn CommandRunner) -> Result<(), YipError> {
        let out = match self {
            Self::Systemd { unit } => {
                // A crash-looping build (e.g. the one being rolled back) can
                // leave the unit failed or over its start limit.
                let _ = runner.run("systemctl", &["reset-failed", unit]);
                runner.run("systemctl", &["restart", unit])?
            }
            Self::OpenRc { service, .. } => runner.run("rc-service", &[service, "restart"])?,
            Self::Runit { service_dir } => {
                // `sv restart` blocks until the service looks up (7 s by
                // default) and fails on a crash-looping build, delaying the
                // rollback; the health check is the judge. Want it up, then
                // TERM it: runsv restarts it at once.
                let dir = service_dir.to_string_lossy();
                runner.run("sv", &["up", &dir])?.into_result("sv up")?;
                runner.run("sv", &["term", &dir])?
            }
        };
        out.into_result(&format!("restart {}", self.name()))
            .map(|_| ())
    }

    /// Whether the init system reports the service running.
    pub fn is_active(&self, runner: &dyn CommandRunner) -> bool {
        match self {
            Self::Systemd { unit } => runner
                .run("systemctl", &["is-active", "--quiet", unit])
                .is_ok_and(|o| o.success()),
            Self::OpenRc { service, .. } => runner
                .run("rc-service", &[service, "status"])
                .is_ok_and(|o| o.success()),
            Self::Runit { service_dir } => runner
                .run("sv", &["status", &service_dir.to_string_lossy()])
                .is_ok_and(|o| o.success() && o.stdout.starts_with("run:")),
        }
    }

    /// The supervised process's PID, when the init system reports one
    /// (systemd `MainPID`, runit `sv status`). A second signal, next to
    /// yipd's uptime, that the daemon really restarted.
    pub fn main_pid(&self, runner: &dyn CommandRunner) -> Option<u32> {
        match self {
            Self::Systemd { unit } => runner
                .run("systemctl", &["show", "-p", "MainPID", "--value", unit])
                .ok()
                .filter(|o| o.success())
                .and_then(|o| o.stdout.trim().parse().ok())
                .filter(|&p: &u32| p > 0),
            Self::Runit { service_dir } => runner
                .run("sv", &["status", &service_dir.to_string_lossy()])
                .ok()
                .and_then(|o| parse_runit_pid(&o.stdout)),
            Self::OpenRc { .. } => None,
        }
    }

    /// Human-readable service state for `doctor`.
    pub fn status_text(&self, runner: &dyn CommandRunner) -> String {
        let out = match self {
            Self::Systemd { unit } => {
                runner.run("systemctl", &["status", "--no-pager", "--lines=0", unit])
            }
            Self::OpenRc { service, .. } => runner.run("rc-service", &[service, "status"]),
            Self::Runit { service_dir } => {
                runner.run("sv", &["status", &service_dir.to_string_lossy()])
            }
        };
        match out {
            Ok(o) => format!("{}{}", o.stdout, o.stderr),
            Err(e) => format!("unavailable: {e}"),
        }
    }

    /// The daemon executable the service runs.
    pub fn daemon_binary(&self, runner: &dyn CommandRunner) -> Option<PathBuf> {
        match self {
            Self::Systemd { unit } => {
                let out = runner
                    .run("systemctl", &["show", "-p", "ExecStart", "--value", unit])
                    .ok()?;
                parse_systemd_exec_path(&out.stdout)
            }
            Self::OpenRc { init_script, .. } => {
                let text = std::fs::read_to_string(init_script).ok()?;
                text.lines().find_map(|l| {
                    let v = l.trim().strip_prefix("command=")?;
                    let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
                    (!v.is_empty()).then(|| PathBuf::from(v))
                })
            }
            Self::Runit { service_dir } => {
                let text = std::fs::read_to_string(service_dir.join("run")).ok()?;
                parse_runit_exec_path(&text)
            }
        }
    }

    /// The last `lines` lines of the daemon's log.
    pub fn logs(&self, runner: &dyn CommandRunner, lines: usize) -> Result<String, YipError> {
        let n = lines.to_string();
        match self {
            Self::Systemd { unit } => runner
                .run(
                    "journalctl",
                    &["-u", unit, "-n", &n, "--no-pager", "-o", "short-iso"],
                )?
                .into_result("journalctl")
                .map(|o| o.stdout),
            Self::Runit { service_dir } => {
                let name = service_dir
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "yipd".into());
                let candidates = [
                    PathBuf::from("/var/log").join(&name).join("current"),
                    service_dir.join("log/main/current"),
                ];
                tail_first_file(&candidates, lines)
            }
            Self::OpenRc { service, .. } => tail_first_file(
                &[
                    PathBuf::from(format!("/var/log/{service}.log")),
                    PathBuf::from(format!("/var/log/{service}/current")),
                ],
                lines,
            ),
        }
    }
}

fn tail_first_file(candidates: &[PathBuf], lines: usize) -> Result<String, YipError> {
    for c in candidates {
        if let Ok(text) = std::fs::read_to_string(c) {
            let all: Vec<&str> = text.lines().collect();
            let start = all.len().saturating_sub(lines);
            let mut s = all[start..].join("\n");
            s.push('\n');
            return Ok(s);
        }
    }
    Err(YipError::Io(format!(
        "no log file found (tried {})",
        candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )))
}

/// `sv status` prints `run: /etc/service/yipd: (pid 123) 5s`.
pub fn parse_runit_pid(s: &str) -> Option<u32> {
    let rest = s.split("(pid ").nth(1)?;
    rest.split(')').next()?.trim().parse().ok()
}

/// `systemctl show -p ExecStart --value` prints
/// `{ path=/usr/bin/yipd ; argv[]=/usr/bin/yipd /etc/yip/yipd.conf ; ... }`.
pub fn parse_systemd_exec_path(s: &str) -> Option<PathBuf> {
    let rest = s.split("path=").nth(1)?;
    let path = rest.split([' ', ';']).next()?.trim();
    (!path.is_empty()).then(|| PathBuf::from(path))
}

/// The program a runit `run` script `exec`s (`exec /usr/bin/yipd "$CONF"`).
pub fn parse_runit_exec_path(script: &str) -> Option<PathBuf> {
    script.lines().rev().find_map(|l| {
        let mut words = l.split_whitespace();
        if words.next()? != "exec" {
            return None;
        }
        // Skip wrappers such as `chpst -u yip` or `ip netns exec ns`.
        words
            .map(|w| w.trim_matches(|c| c == '"' || c == '\''))
            .find(|w| {
                w.starts_with('/') && w.rsplit('/').next().is_some_and(|f| f.starts_with("yipd"))
            })
            .map(PathBuf::from)
    })
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

/// One peer as the control socket reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerHealth {
    /// The peer's overlay address when known, else its name.
    pub key: String,
    pub node_addr: Option<String>,
    pub established: bool,
    /// How long ago yipd last saw traffic with it, when known (from
    /// `last_activity_ms` and the daemon's uptime). Sent traffic counts
    /// too, so this alone does not show the peer is there.
    pub idle_ms: Option<u64>,
    /// Its public key in hex, when reported.
    pub id: Option<String>,
    /// Packets yipd decrypted from it (`rx_packets`), when reported.
    pub rx_packets: Option<u64>,
}

impl PeerHealth {
    /// Carried traffic within [`RECENT_ACTIVITY`]. Unknown counts as
    /// recent, so a daemon that does not report it keeps the strict check.
    pub fn recently_active(&self) -> bool {
        self.idle_ms
            .is_none_or(|ms| u128::from(ms) <= RECENT_ACTIVITY.as_millis())
    }
}

/// What the daemon reported in one health probe.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct HealthSnapshot {
    pub ok: bool,
    pub version: Option<String>,
    pub uptime_secs: Option<u64>,
    pub peers: Vec<PeerHealth>,
}

impl HealthSnapshot {
    pub fn established(&self) -> BTreeSet<String> {
        self.peers
            .iter()
            .filter(|p| p.established)
            .map(|p| p.key.clone())
            .collect()
    }

    /// The peers that must come back: established and recently active.
    pub fn required(&self) -> BTreeSet<String> {
        self.peers
            .iter()
            .filter(|p| p.established && p.recently_active())
            .map(|p| p.key.clone())
            .collect()
    }

    /// Established but quiet: not required, listed as not checked.
    pub fn quiet(&self) -> BTreeSet<String> {
        self.peers
            .iter()
            .filter(|p| p.established && !p.recently_active())
            .map(|p| p.key.clone())
            .collect()
    }
}

/// The health check's view of the daemon, over its control socket.
#[async_trait]
pub trait DaemonProbe: Send + Sync {
    async fn snapshot(&self) -> Result<HealthSnapshot, YipError>;

    /// Prompt yipd to handshake with `peers` (builds that handshake lazily,
    /// on the first packet). The default does nothing.
    async fn nudge(&self, _peers: &[PeerHealth]) {}

    /// Send `peers` something they answer (an echo request, a datagram to
    /// a closed port), to see their `rx_packets` move. Defaults to
    /// [`DaemonProbe::nudge`].
    async fn ping(&self, peers: &[PeerHealth]) {
        self.nudge(peers).await
    }
}

#[async_trait]
impl DaemonProbe for IpcClient {
    async fn snapshot(&self) -> Result<HealthSnapshot, YipError> {
        let status = self
            .send_query(&serde_json::json!({ "cmd": "status" }))
            .await?;
        let ok = status.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
            || status
                .get("connected")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        let version = status
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let uptime_secs = status.get("uptime_secs").and_then(|v| v.as_u64());
        // The raw list: `last_activity_ms` (yipd's monotonic clock, ms since
        // it started) is not in [`crate::ipc::PeerInfo`].
        let res = self
            .send_query(&serde_json::json!({ "cmd": "list_peers" }))
            .await?;
        let items = res
            .get("peers")
            .and_then(|v| v.as_array())
            .ok_or_else(|| YipError::Ipc("list_peers: no 'peers' array".into()))?;
        let mut peers = Vec::with_capacity(items.len());
        for item in items {
            let p: crate::ipc::PeerInfo = serde_json::from_value(item.clone())
                .map_err(|e| YipError::Ipc(format!("list_peers: {e}")))?;
            let node_addr = (!p.ip.is_empty()).then(|| p.ip.clone());
            let idle_ms = match (
                item.get("last_activity_ms").and_then(|v| v.as_u64()),
                uptime_secs,
            ) {
                (Some(at), Some(up)) => Some(up.saturating_mul(1000).saturating_sub(at)),
                _ => None,
            };
            peers.push(PeerHealth {
                key: node_addr.clone().unwrap_or_else(|| p.name.clone()),
                node_addr,
                established: p.state.as_deref() == Some("established"),
                idle_ms,
                id: (!p.id.is_empty()).then(|| p.id.to_ascii_lowercase()),
                rx_packets: item.get("rx_packets").and_then(|v| v.as_u64()),
            });
        }
        Ok(HealthSnapshot {
            ok,
            version,
            uptime_secs,
            peers,
        })
    }

    async fn nudge(&self, peers: &[PeerHealth]) {
        // One empty datagram to the discard port over the tunnel: the same
        // thing the first application packet would do.
        let Ok(sock) = std::net::UdpSocket::bind("[::]:0") else {
            return;
        };
        for p in peers {
            if let Some(addr) = p
                .node_addr
                .as_deref()
                .and_then(|a| a.parse::<std::net::IpAddr>().ok())
            {
                let _ = sock.send_to(&[], std::net::SocketAddr::new(addr, 9));
            }
        }
    }

    async fn ping(&self, peers: &[PeerHealth]) {
        // The datagram to the discard port draws an ICMP "port unreachable"
        // from most hosts; an echo request covers the others. Either reply
        // is a packet yipd decrypts from the peer.
        self.nudge(peers).await;
        // Parse as an IP address before invoking `ping` (no DNS lookups, no
        // option injection) and bound concurrent subprocesses on large meshes.
        let ips: Vec<std::net::IpAddr> = peers
            .iter()
            .filter_map(|p| {
                p.node_addr
                    .as_deref()
                    .and_then(|a| a.parse::<std::net::IpAddr>().ok())
            })
            .collect();
        if ips.is_empty() {
            return;
        }
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
        for ip in ips {
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let addr = ip.to_string();
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(mut child) = tokio::process::Command::new("ping")
                    .args(["-n", "-c", "1", "-W", "1", "--", &addr])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                {
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                }
            });
        }
    }
}

/// Whether `now` shows the upgraded daemon up and back to the `baseline`
/// (its [`HealthSnapshot::required`] peers established again).
///
/// Fails closed: the daemon must prove it is the new process, by its
/// uptime (younger than the restart) or by the init system's PID changing
/// (`pid_changed`); with neither signal it is not healthy. When a version
/// is expected, the daemon must report it.
pub fn health_ok(
    now: &HealthSnapshot,
    baseline: Option<&HealthSnapshot>,
    expect_version: Option<&str>,
    since_restart: Duration,
    pid_changed: Option<bool>,
) -> Result<(), String> {
    if !now.ok {
        return Err("daemon did not report ok".into());
    }
    match (expect_version, now.version.as_deref()) {
        (Some(want), Some(got)) if want != got => {
            return Err(format!("daemon reports version {got}, expected {want}"))
        }
        (Some(want), None) => {
            return Err(format!(
                "daemon did not report its version (expected {want})"
            ))
        }
        _ => {}
    }
    if pid_changed == Some(false) {
        return Err("the service's main PID did not change: still the old process".into());
    }
    match now.uptime_secs {
        // The previous process would report its whole lifetime.
        Some(up) if up > since_restart.as_secs() + 1 => {
            return Err(format!(
                "daemon uptime {up}s predates the restart ({}s ago): still the old process",
                since_restart.as_secs()
            ))
        }
        Some(_) => {}
        None if pid_changed == Some(true) => {}
        None => {
            return Err(
                "daemon reported no uptime and the init system no PID: cannot tell it restarted"
                    .into(),
            )
        }
    }
    if let Some(base) = baseline {
        let missing: Vec<_> = base
            .required()
            .difference(&now.established())
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(format!("peers not re-established: {}", missing.join(", ")));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// State guards: VPN profiles, DNS, kill switch
// ---------------------------------------------------------------------------

/// What a guard did after the restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GuardAction {
    /// Nothing was captured, so nothing to check.
    Skipped,
    Unchanged,
    Restored,
    /// The new daemon set this state itself; it is left as the daemon set it.
    SetByDaemon,
    /// Changed during the upgrade in a directory not owned by root (a
    /// user's profiles, saved by the app meanwhile): nothing the upgrade
    /// wrote, so it is kept, not restored.
    ChangedKept,
    /// Could not be checked or restored (see the report's error).
    Failed,
}

/// State that must survive the upgrade unchanged.
pub trait StateGuard: Send + Sync {
    fn name(&self) -> String;
    /// Snapshot the state; `None` when there is nothing to guard.
    fn capture(&self) -> Result<Option<Vec<u8>>, YipError>;
    /// Check the state against `snapshot`, re-applying it if it changed.
    fn ensure(&self, snapshot: &[u8], deadline: Instant) -> Result<GuardAction, YipError>;
}

/// A file (profiles, yipd config) that must not change.
pub struct FileGuard {
    pub path: PathBuf,
    /// Who must own the file's directory for a restore to be written there.
    pub trusted_owner: u32,
}

impl FileGuard {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            trusted_owner: TRUSTED_DIR_OWNER,
        }
    }
}

impl StateGuard for FileGuard {
    fn name(&self) -> String {
        format!("file:{}", self.path.display())
    }

    fn capture(&self) -> Result<Option<Vec<u8>>, YipError> {
        match std::fs::read(&self.path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn ensure(&self, snapshot: &[u8], _deadline: Instant) -> Result<GuardAction, YipError> {
        if std::fs::read(&self.path).ok().as_deref() == Some(snapshot) {
            return Ok(GuardAction::Unchanged);
        }
        let (dir, name) = crate::securefs::split(&self.path)?;
        // A package or yipd writes only root-owned places. A change in any
        // other directory (profiles in a home directory, saved by the app
        // while the upgrade ran) is the user's: keep it. Restoring there
        // would also be refused, and roll back a good upgrade.
        if !owned_by(&dir, self.trusted_owner) {
            return Ok(GuardAction::ChangedKept);
        }
        let dir = TrustedDir::open(&dir, self.trusted_owner)?;
        let meta = dir.meta(&name).unwrap_or(FileMeta {
            mode: 0o600,
            owner: None,
        });
        dir.replace(&name, snapshot, meta)?;
        Ok(GuardAction::Restored)
    }
}

/// Whether `dir` is owned by `owner` (unknown counts as not).
fn owned_by(dir: &Path, owner: u32) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(dir).is_ok_and(|m| m.uid() == owner)
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, owner);
        true
    }
}

/// systemd-resolved per-link DNS on the tunnel interface (#54's split DNS).
pub struct ResolvedLinkGuard {
    pub link: String,
    pub runner: Arc<dyn CommandRunner>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ResolvedLinkState {
    dns: Vec<String>,
    domains: Vec<String>,
    default_route: Option<bool>,
}

/// `resolvectl dns yip0` prints `Link 5 (yip0): 10.0.0.53 fd00::53`.
fn parse_resolvectl_values(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| l.split_once("):").map(|(_, v)| v))
        .flat_map(|v| v.split_whitespace().map(str::to_string))
        .collect()
}

/// Whether this process shares init's (pid 1's) network namespace. True
/// where that cannot be read (not Linux, or /proc/1 hidden).
pub fn in_init_netns() -> bool {
    match (
        std::fs::read_link("/proc/self/ns/net"),
        std::fs::read_link("/proc/1/ns/net"),
    ) {
        (Ok(me), Ok(init)) => me == init,
        _ => true,
    }
}

impl ResolvedLinkGuard {
    fn read(&self) -> Result<ResolvedLinkState, YipError> {
        let dns = self
            .runner
            .run("resolvectl", &["dns", &self.link])?
            .into_result("resolvectl dns")?;
        let domains = self
            .runner
            .run("resolvectl", &["domain", &self.link])?
            .into_result("resolvectl domain")?;
        let default_route = self
            .runner
            .run("resolvectl", &["default-route", &self.link])
            .ok()
            .filter(|o| o.success())
            .and_then(|o| {
                parse_resolvectl_values(&o.stdout)
                    .first()
                    .map(|v| v == "yes")
            });
        Ok(ResolvedLinkState {
            dns: parse_resolvectl_values(&dns.stdout),
            domains: parse_resolvectl_values(&domains.stdout),
            default_route,
        })
    }

    fn apply(&self, s: &ResolvedLinkState) -> Result<(), YipError> {
        // Without values `resolvectl dns LINK` only prints; one empty
        // argument clears the list (resolvectl(1)).
        let values = |v: &[String]| -> Vec<String> {
            if v.is_empty() {
                vec![String::new()]
            } else {
                v.to_vec()
            }
        };
        let dns = values(&s.dns);
        let mut args = vec!["dns", self.link.as_str()];
        args.extend(dns.iter().map(String::as_str));
        self.runner
            .run("resolvectl", &args)?
            .into_result("resolvectl dns")?;
        let domains = values(&s.domains);
        let mut args = vec!["domain", self.link.as_str()];
        args.extend(domains.iter().map(String::as_str));
        self.runner
            .run("resolvectl", &args)?
            .into_result("resolvectl domain")?;
        if let Some(d) = s.default_route {
            let v = if d { "yes" } else { "no" };
            self.runner
                .run("resolvectl", &["default-route", &self.link, v])?
                .into_result("resolvectl default-route")?;
        }
        Ok(())
    }
}

impl StateGuard for ResolvedLinkGuard {
    fn name(&self) -> String {
        format!("resolved-link:{}", self.link)
    }

    fn capture(&self) -> Result<Option<Vec<u8>>, YipError> {
        // systemd-resolved manages the links of init's network namespace.
        // From another netns, `resolvectl dns yip0` would name this netns's
        // ifindex but resolved would read the host link with that index.
        if !in_init_netns() {
            return Ok(None);
        }
        // No link, or resolved not running: no per-link DNS to keep.
        let Ok(state) = self.read() else {
            return Ok(None);
        };
        if state.dns.is_empty() && state.domains.is_empty() {
            return Ok(None);
        }
        serde_json::to_vec(&state)
            .map(Some)
            .map_err(|e| YipError::Io(e.to_string()))
    }

    fn ensure(&self, snapshot: &[u8], deadline: Instant) -> Result<GuardAction, YipError> {
        let want: ResolvedLinkState =
            serde_json::from_slice(snapshot).map_err(|e| YipError::Io(e.to_string()))?;
        let current = self.read_stable(deadline)?;
        if current == want {
            return Ok(GuardAction::Unchanged);
        }
        // The new yipd may set the link's DNS itself (its own `dns=`
        // settings). Keep that when it protects at least as much as before:
        // overwriting it would fight the daemon, and failing would roll back
        // a good upgrade. What it lost is put back.
        if current.protects(&want) {
            return Ok(GuardAction::SetByDaemon);
        }
        let fixed = current.restore_missing(&want);
        self.apply(&fixed)?;
        let after = self.read_stable(deadline)?;
        if !after.protects(&want) {
            return Err(YipError::Io(format!(
                "re-applied DNS on {} but resolved reports {:?} / {:?} (default route {:?}), \
                 short of {:?} / {:?} (default route {:?})",
                self.link,
                after.dns,
                after.domains,
                after.default_route,
                want.dns,
                want.domains,
                want.default_route
            )));
        }
        Ok(GuardAction::Restored)
    }
}

impl ResolvedLinkState {
    /// Still as protective as `want`: DNS servers on the link when it had
    /// some, every routing domain it had (a domain missing here would be
    /// resolved outside the tunnel), and `default-route` still on when it
    /// was on.
    fn protects(&self, want: &ResolvedLinkState) -> bool {
        (want.dns.is_empty() || !self.dns.is_empty())
            && want.domains.iter().all(|d| self.domains.contains(d))
            && (want.default_route != Some(true) || self.default_route == Some(true))
    }

    /// `self` with what it lost from `want` put back: the old servers when
    /// it has none, the missing domains added, `default-route` back on. A
    /// link that came back blank (the daemon set nothing) gets `want`.
    fn restore_missing(&self, want: &ResolvedLinkState) -> ResolvedLinkState {
        if self.dns.is_empty() && self.domains.is_empty() {
            return want.clone();
        }
        let mut domains = self.domains.clone();
        for d in &want.domains {
            if !domains.contains(d) {
                domains.push(d.clone());
            }
        }
        ResolvedLinkState {
            dns: if self.dns.is_empty() {
                want.dns.clone()
            } else {
                self.dns.clone()
            },
            domains,
            default_route: match (want.default_route, self.default_route) {
                (Some(true), _) => Some(true),
                (_, now) => now,
            },
        }
    }
}

impl ResolvedLinkGuard {
    /// The link's state once two reads 100 ms apart agree: the restarted
    /// daemon recreates the link and may still be configuring it. Waits for
    /// the link until `deadline`.
    fn read_stable(&self, deadline: Instant) -> Result<ResolvedLinkState, YipError> {
        let mut last: Option<ResolvedLinkState> = None;
        loop {
            match self.read() {
                Ok(s) => {
                    if last.as_ref() == Some(&s) || Instant::now() >= deadline {
                        return Ok(s);
                    }
                    last = Some(s);
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) if Instant::now() >= deadline => {
                    return match last {
                        Some(s) => Ok(s),
                        None => Err(YipError::Io(format!(
                            "link {} did not come back: {e}",
                            self.link
                        ))),
                    };
                }
                Err(_) => std::thread::sleep(Duration::from_millis(25)),
            }
        }
    }
}

/// The kill-switch nft table: must still be loaded after the upgrade.
pub struct NftTableGuard {
    pub family: String,
    pub table: String,
    pub runner: Arc<dyn CommandRunner>,
}

impl NftTableGuard {
    /// From `"inet yip_killswitch"` (family and table) or `"yip_killswitch"` (inet).
    pub fn parse(spec: &str, runner: Arc<dyn CommandRunner>) -> Self {
        let mut it = spec.split_whitespace();
        let (family, table) = match (it.next(), it.next()) {
            (Some(f), Some(t)) => (f.to_string(), t.to_string()),
            (Some(t), None) => ("inet".to_string(), t.to_string()),
            _ => ("inet".to_string(), "yip_killswitch".to_string()),
        };
        Self {
            family,
            table,
            runner,
        }
    }

    fn list(&self) -> Result<Option<String>, YipError> {
        let out = self
            .runner
            .run("nft", &["list", "table", &self.family, &self.table])?;
        Ok(out.success().then_some(out.stdout))
    }
}

impl StateGuard for NftTableGuard {
    fn name(&self) -> String {
        format!("nft:{} {}", self.family, self.table)
    }

    fn capture(&self) -> Result<Option<Vec<u8>>, YipError> {
        Ok(self.list()?.map(String::into_bytes))
    }

    fn ensure(&self, snapshot: &[u8], _deadline: Instant) -> Result<GuardAction, YipError> {
        // Contents may legitimately change (endpoint sets follow roaming);
        // what must hold is that the table is still loaded.
        if self.list()?.is_some() {
            return Ok(GuardAction::Unchanged);
        }
        let rules = String::from_utf8_lossy(snapshot);
        self.runner
            .run_with_input("nft", &["-f", "-"], Some(&rules))?
            .into_result("nft -f")?;
        match self.list()? {
            Some(_) => Ok(GuardAction::Restored),
            None => Err(YipError::Io(format!("could not reload {}", self.name()))),
        }
    }
}

/// #109's `yip-netguard` state: the kill switch (an nft table only; it adds
/// no routes or policy rules) and its split DNS (including resolved's
/// per-link DNSSEC/DNSOverTLS settings). The per-link DNS dies with the TUN
/// device when yipd restarts, and the kill switch follows yipd's new cgroup
/// and routes; `restore` re-applies both from netguard's saved state.
pub struct NetguardGuard {
    pub helper: PathBuf,
    pub state_dir: PathBuf,
    pub runner: Arc<dyn CommandRunner>,
}

/// Where #109 installs the helper and keeps its state.
pub const NETGUARD_HELPER: &str = "/usr/bin/yip-netguard";
pub const NETGUARD_STATE_DIR: &str = "/var/lib/yip-netguard";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct NetguardState {
    killswitch: bool,
    dns: bool,
}

impl NetguardGuard {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            helper: PathBuf::from(NETGUARD_HELPER),
            state_dir: PathBuf::from(NETGUARD_STATE_DIR),
            runner,
        }
    }

    /// Whether netguard manages DNS (then a plain resolvectl re-apply would
    /// lose its settings, so [`ResolvedLinkGuard`] should not be used).
    pub fn manages_dns(&self) -> bool {
        self.state_dir.join("dns.json").is_file()
    }

    fn restore(&self, what: &str) -> Result<(), YipError> {
        let helper = self.helper.to_string_lossy();
        self.runner
            .run(&helper, &[what, "restore"])?
            .into_result(&format!("yip-netguard {what} restore"))
            .map(|_| ())
    }
}

impl StateGuard for NetguardGuard {
    fn name(&self) -> String {
        "yip-netguard".into()
    }

    fn capture(&self) -> Result<Option<Vec<u8>>, YipError> {
        let st = NetguardState {
            killswitch: self.state_dir.join("killswitch.json").is_file(),
            dns: self.manages_dns(),
        };
        if !(st.killswitch || st.dns) {
            return Ok(None);
        }
        if !self.helper.is_file() {
            return Err(YipError::Io(format!(
                "yip-netguard state in {} but no helper at {}",
                self.state_dir.display(),
                self.helper.display()
            )));
        }
        serde_json::to_vec(&st)
            .map(Some)
            .map_err(|e| YipError::Io(e.to_string()))
    }

    fn ensure(&self, snapshot: &[u8], _deadline: Instant) -> Result<GuardAction, YipError> {
        let st: NetguardState =
            serde_json::from_slice(snapshot).map_err(|e| YipError::Io(e.to_string()))?;
        if st.killswitch {
            self.restore("killswitch")?;
        }
        if st.dns {
            self.restore("dns")?;
        }
        Ok(GuardAction::Restored)
    }
}

// ---------------------------------------------------------------------------
// The coordinator
// ---------------------------------------------------------------------------

/// What to upgrade to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeSource {
    /// A new `yipd` executable, swapped over the service's binary.
    Binary(PathBuf),
    /// A `.deb`, `.rpm` or `.apk`, and the package to reinstall if it fails.
    /// Required: restoring only the binary would leave the new package's
    /// other files (units, helpers) in place, a partial rollback.
    Package { path: PathBuf, rollback: PathBuf },
}

/// One upgrade run.
pub struct UpgradePlan {
    pub backend: ServiceBackend,
    pub source: UpgradeSource,
    /// The daemon binary the service runs (see [`ServiceBackend::daemon_binary`]).
    pub target: PathBuf,
    /// How long the upgraded (or rolled-back) daemon has to become healthy.
    /// `None`: [`HEALTH_TIMEOUT`], or [`PEER_HEALTH_TIMEOUT`] when peers
    /// have to come back.
    pub health_timeout: Option<Duration>,
    /// Upgrade even though peers may not come back: across a wire-protocol
    /// break ([`wire_break`]) the upgrade is refused without it. With it the
    /// health check covers everything but the peers, and the peers that
    /// are not back are listed in the report.
    pub accept_peer_loss: bool,
    pub poll_interval: Duration,
    /// Send a datagram to each previously established peer while waiting.
    pub nudge: bool,
    pub guards: Vec<Box<dyn StateGuard>>,
    /// Who must own the daemon binary's directory ([`TRUSTED_DIR_OWNER`]).
    pub trusted_owner: u32,
    /// Which peers this node can reach again by itself, from yipd's config
    /// ([`Dialable::from_config`]). `None`: all of them.
    pub dialable: Option<Dialable>,
    /// Told what the run is about to do when it matters before anything
    /// changes (a wire-protocol break, a version it could not read).
    pub on_notice: Option<Notice>,
}

/// See [`UpgradePlan::on_notice`].
pub type Notice = Box<dyn Fn(&str) + Send + Sync>;

/// From yipd's config: the peers it lists without an `endpoint=` (they
/// dial in), and whether it can look peers up (`rendezvous=`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dialable {
    /// Public keys in lowercase hex.
    pub dial_in: BTreeSet<String>,
    pub lookup: bool,
}

impl Dialable {
    pub fn from_config(text: &str) -> Self {
        let conf = crate::yipd_conf::YipdConf::parse(text);
        let lookup = conf
            .value(&["rendezvous", "rendezvous_secondary"])
            .is_some();
        let mut dial_in = BTreeSet::new();
        for block in &conf.blocks {
            if block.name != "peer" {
                continue;
            }
            let mut key: Option<String> = None;
            let mut has_endpoint = false;
            for (k, v) in &block.entries {
                match k.as_str() {
                    "public_key" if !v.is_empty() => key = Some(v.to_ascii_lowercase()),
                    "endpoint" | "peer_endpoint" if !v.is_empty() => has_endpoint = true,
                    _ => {}
                }
            }
            if let Some(k) = key {
                if !has_endpoint {
                    dial_in.insert(k);
                }
            }
        }
        Self { dial_in, lookup }
    }
}

impl UpgradePlan {
    pub fn new(backend: ServiceBackend, source: UpgradeSource, target: PathBuf) -> Self {
        Self {
            backend,
            source,
            target,
            health_timeout: None,
            accept_peer_loss: false,
            poll_interval: Duration::from_millis(50),
            nudge: true,
            guards: Vec::new(),
            trusted_owner: TRUSTED_DIR_OWNER,
            dialable: None,
            on_notice: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum UpgradeOutcome {
    Upgraded,
    /// The service was stopped: the new version is installed and the
    /// service left stopped, as the user had it. Nothing to health-check.
    InstalledNotStarted,
    RolledBack {
        reason: String,
    },
    RollbackFailed {
        reason: String,
        rollback_error: String,
    },
    /// Refused before anything changed (a wire-protocol break without
    /// [`UpgradePlan::accept_peer_loss`]).
    Refused {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct PhaseTiming {
    pub phase: String,
    pub millis: u128,
}

#[derive(Debug, Clone, Serialize)]
pub struct GuardReport {
    pub guard: String,
    pub action: GuardAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What happened, and how long it took.
#[derive(Debug, Clone, Serialize)]
pub struct UpgradeReport {
    pub outcome: UpgradeOutcome,
    pub backend: String,
    pub target: PathBuf,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
    /// From the start of the run to the upgraded daemon healthy with its
    /// state restored (or to the end of the rollback).
    pub total_ms: u128,
    /// From the restart to healthy: how long the tunnel was down.
    pub downtime_ms: u128,
    pub phases: Vec<PhaseTiming>,
    pub guards: Vec<GuardReport>,
    /// Established and recently active before: they had to come back.
    pub peers_required: Vec<String>,
    /// Established but quiet before (see [`RECENT_ACTIVITY`]): not checked.
    pub peers_not_checked: Vec<String>,
    /// With [`UpgradePlan::accept_peer_loss`]: required peers that were not
    /// back when the daemon was otherwise healthy.
    pub peers_missing: Vec<String>,
    /// What the user should know: a wire-protocol break, peers not back.
    pub warnings: Vec<String>,
}

impl UpgradeReport {
    pub fn succeeded(&self) -> bool {
        matches!(
            self.outcome,
            UpgradeOutcome::Upgraded | UpgradeOutcome::InstalledNotStarted
        )
    }

    pub fn within_budget(&self) -> bool {
        self.succeeded() && self.total_ms < UPGRADE_BUDGET.as_millis()
    }
}

/// The backup of the previous daemon binary, kept after a successful upgrade.
pub fn backup_path(target: &Path) -> PathBuf {
    let mut name = target
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| "yipd".into());
    name.push(".yip-prev");
    target.with_file_name(name)
}

fn lock_name(target_name: &str) -> String {
    format!(".{target_name}.yip-upgrade.lock")
}

/// Install `data` as `name` in `dir`, executable, owned like the binary it
/// replaces.
fn install_bytes(dir: &TrustedDir, name: &str, data: &[u8]) -> Result<(), YipError> {
    let owner = dir.meta(name).and_then(|m| m.owner);
    dir.replace(name, data, FileMeta { mode: 0o755, owner })
        .map_err(|e| YipError::Io(format!("swapping in {name}: {e}")))
}

fn package_install(
    runner: &dyn CommandRunner,
    pkg: &Path,
    downgrade: bool,
) -> Result<(), YipError> {
    let p = pkg.to_string_lossy();
    let ext = pkg.extension().and_then(|e| e.to_str()).unwrap_or_default();
    // A package manager is never killed half-way (that would leave the
    // package half-installed while its scripts run): no time limit, and its
    // output is shown as it runs. The rollback starts only once it exited.
    let out = match ext {
        "deb" => runner.run_unbounded("dpkg", &["-i", &p])?,
        "rpm" if downgrade => {
            runner.run_unbounded("rpm", &["-U", "--oldpackage", "--force", &p])?
        }
        "rpm" => runner.run_unbounded("rpm", &["-U", "--force", &p])?,
        // apk checks the package's signature against the installed keys.
        "apk" => runner.run_unbounded("apk", &["add", &p])?,
        other => {
            return Err(YipError::Io(format!(
                "unknown package type '.{other}' (expected .deb, .rpm or .apk)"
            )))
        }
    };
    out.into_result(&format!("installing {}", pkg.display()))
        .map(|_| ())
}

/// `yipd --version` prints `yipd 0.3.0`.
fn parse_version(out: &str) -> Option<String> {
    let line = out.lines().next()?.trim();
    let v = line.strip_prefix("yipd").unwrap_or(line).trim();
    (!v.is_empty()).then(|| v.to_string())
}

/// The version a package file holds, read without installing it.
pub fn package_version(runner: &dyn CommandRunner, pkg: &Path) -> Option<String> {
    let p = pkg.to_string_lossy();
    let ext = pkg.extension().and_then(|e| e.to_str()).unwrap_or_default();
    let out = match ext {
        "deb" => runner.run("dpkg-deb", &["--field", &p, "Version"]),
        "rpm" => runner.run("rpm", &["-qp", "--queryformat", "%{VERSION}", &p]),
        // An .apk is a gzip'd tar whose .PKGINFO has `pkgver = 0.3.0-r1`.
        "apk" => runner.run("tar", &["-xzOf", &p, ".PKGINFO"]),
        _ => return None,
    }
    .ok()
    .filter(CmdOutput::success)?;
    let text = out.stdout;
    let v = if ext == "apk" {
        text.lines()
            .find_map(|l| l.strip_prefix("pkgver = "))?
            .to_string()
    } else {
        text.trim().to_string()
    };
    (!v.is_empty()).then_some(v)
}

fn binary_version(runner: &dyn CommandRunner, bin: &Path) -> Option<String> {
    runner
        .run(&bin.to_string_lossy(), &["--version"])
        .ok()
        .filter(|o| o.success())
        .and_then(|o| parse_version(&o.stdout))
}

struct Clock {
    start: Instant,
    last: Instant,
    phases: Vec<PhaseTiming>,
}

impl Clock {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            start: now,
            last: now,
            phases: Vec::new(),
        }
    }

    fn mark(&mut self, phase: &str) {
        let now = Instant::now();
        self.phases.push(PhaseTiming {
            phase: phase.to_string(),
            millis: now.duration_since(self.last).as_millis(),
        });
        self.last = now;
    }
}

/// `--version` of the daemon binary `name` in the checked directory: run
/// only after the directory and the file passed the trust check, and
/// through the checked descriptor ([`TrustedDir::checked_exec`]).
fn checked_version(
    runner: &dyn CommandRunner,
    dir: &TrustedDir,
    name: &str,
    owner: u32,
) -> Result<Option<String>, YipError> {
    let exec = dir.checked_exec(name, owner)?;
    Ok(binary_version(runner, &exec.path))
}

/// How long the liveness probe waits for replies before anything changes.
pub const LIVENESS_WINDOW: Duration = Duration::from_secs(2);

/// Whether this node can reach `p` again by itself after a restart: it has
/// an endpoint for it, or a rendezvous server to look it up. A peer that
/// only dials in comes back when it re-handshakes, which yipd does on its
/// rekey timer (`REKEY_INTERVAL_MS`, 120 s): measured with v0.2.1, an idle
/// dial-in peer was back after 68 s, and one sending traffic not within
/// 150 s.
fn dialable(plan: &UpgradePlan, p: &PeerHealth) -> bool {
    plan.dialable
        .as_ref()
        .is_none_or(|d| d.lookup || p.id.as_ref().is_none_or(|id| !d.dial_in.contains(id)))
}

/// Which of the baseline's peers must come back, and why the others are
/// not checked. A peer is required when it is established, carried traffic
/// recently ([`RECENT_ACTIVITY`]), this node can reach it again by itself
/// ([`dialable`]), and it answered now: `last_activity_ms` also moves with
/// what this node sends, so each candidate gets a probe (an ICMPv6 echo
/// and a datagram) and must show received packets (`rx_packets`, counted
/// only for packets yipd decrypted from that peer) within
/// [`LIVENESS_WINDOW`]. A peer without the counter stays required.
async fn required_peers(
    plan: &UpgradePlan,
    probe: &dyn DaemonProbe,
    base: &HealthSnapshot,
) -> (BTreeSet<String>, Vec<String>) {
    let mut required = BTreeSet::new();
    let mut not_checked = Vec::new();
    let mut candidates = Vec::new();
    for p in base.peers.iter().filter(|p| p.established) {
        if !p.recently_active() {
            not_checked.push(format!(
                "{} (no traffic in the last {} s)",
                p.key,
                RECENT_ACTIVITY.as_secs()
            ));
        } else if !dialable(plan, p) {
            not_checked.push(format!(
                "{} (dials in: this node has no endpoint for it)",
                p.key
            ));
        } else if p.rx_packets.is_none() {
            required.insert(p.key.clone());
        } else {
            candidates.push(p.clone());
        }
    }
    if !candidates.is_empty() {
        probe.ping(&candidates).await;
        let deadline = Instant::now() + LIVENESS_WINDOW;
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if let Ok(now) = probe.snapshot().await {
                candidates.retain(|c| {
                    let moved = now.peers.iter().any(|p| {
                        p.key == c.key && p.rx_packets.unwrap_or(0) > c.rx_packets.unwrap_or(0)
                    });
                    if moved {
                        required.insert(c.key.clone());
                    }
                    !moved
                });
            }
            if candidates.is_empty() || Instant::now() >= deadline {
                break;
            }
        }
        for c in candidates {
            not_checked.push(format!(
                "{} (no reply to a probe within {:?})",
                c.key, LIVENESS_WINDOW
            ));
        }
    }
    (required, not_checked)
}

/// The restarted daemon is the new process, healthy and at the expected
/// version (peers aside).
async fn wait_daemon(
    plan: &UpgradePlan,
    runner: &dyn CommandRunner,
    probe: &dyn DaemonProbe,
    expect_version: Option<&str>,
    restarted_at: Instant,
    before_pid: Option<u32>,
    deadline: Instant,
) -> Result<HealthSnapshot, String> {
    loop {
        let err = match probe.snapshot().await {
            Ok(snap) => {
                let pid_changed =
                    before_pid.and_then(|b| plan.backend.main_pid(runner).map(|now| now != b));
                match health_ok(
                    &snap,
                    None,
                    expect_version,
                    restarted_at.elapsed(),
                    pid_changed,
                ) {
                    Ok(()) => return Ok(snap),
                    Err(e) => e,
                }
            }
            Err(e) => e.to_string(),
        };
        if Instant::now() >= deadline {
            return Err(format!(
                "not healthy within {:?}: {err}",
                deadline.saturating_duration_since(restarted_at)
            ));
        }
        tokio::time::sleep(plan.poll_interval).await;
    }
}

/// Every required peer is established again.
async fn wait_peers(
    plan: &UpgradePlan,
    probe: &dyn DaemonProbe,
    base: Option<&HealthSnapshot>,
    required: &BTreeSet<String>,
    restarted_at: Instant,
    deadline: Instant,
) -> Result<HealthSnapshot, String> {
    loop {
        let err = match probe.snapshot().await {
            Ok(snap) => {
                let have = snap.established();
                let missing: Vec<_> = required.difference(&have).cloned().collect();
                if missing.is_empty() {
                    return Ok(snap);
                }
                if plan.nudge {
                    if let Some(base) = base {
                        let peers: Vec<_> = base
                            .peers
                            .iter()
                            .filter(|p| missing.contains(&p.key))
                            .cloned()
                            .collect();
                        probe.nudge(&peers).await;
                    }
                }
                format!("peers not re-established: {}", missing.join(", "))
            }
            Err(e) => e.to_string(),
        };
        if Instant::now() >= deadline {
            return Err(format!(
                "not healthy within {:?}: {err}",
                deadline.saturating_duration_since(restarted_at)
            ));
        }
        tokio::time::sleep(plan.poll_interval).await;
    }
}

/// Runs every guard that captured something, also after one failed.
fn run_guards(
    plan: &UpgradePlan,
    snapshots: &[(usize, Vec<u8>)],
    deadline: Instant,
) -> (Vec<GuardReport>, Vec<String>) {
    let mut reports = Vec::new();
    let mut errors = Vec::new();
    for (i, g) in plan.guards.iter().enumerate() {
        let (action, error) = match snapshots.iter().find(|(j, _)| *j == i) {
            None => (GuardAction::Skipped, None),
            Some((_, snap)) => match g.ensure(snap, deadline) {
                Ok(a) => (a, None),
                Err(e) => {
                    errors.push(format!("{}: {e}", g.name()));
                    (GuardAction::Failed, Some(e.to_string()))
                }
            },
        };
        reports.push(GuardReport {
            guard: g.name(),
            action,
            error,
        });
    }
    (reports, errors)
}

/// The state guards' deadline: the health deadline, but at least a moment
/// from now, so they still run when the health check already failed.
fn guard_deadline(deadline: Instant) -> Instant {
    deadline.max(Instant::now() + Duration::from_secs(2))
}

/// What the run knows before it changes anything.
struct Before<'a> {
    dir: &'a TrustedDir,
    name: &'a str,
    baseline: Option<HealthSnapshot>,
    required: BTreeSet<String>,
    from_version: Option<String>,
    snapshots: Vec<(usize, Vec<u8>)>,
    was_active: bool,
    /// How long a restarted daemon has to become healthy.
    timeout: Duration,
}

impl Before<'_> {
    /// The peers that must come back, unless peer loss is accepted.
    fn required(&self, plan: &UpgradePlan) -> BTreeSet<String> {
        if plan.accept_peer_loss {
            BTreeSet::new()
        } else {
            self.required.clone()
        }
    }
}

/// After a restart: the daemon healthy, then the state guards (as soon as
/// it runs: DNS and the kill switch must not wait for the peers), then the
/// peers. The guards run even when the daemon is not healthy.
#[allow(clippy::too_many_arguments)]
async fn settle(
    plan: &UpgradePlan,
    runner: &dyn CommandRunner,
    probe: &dyn DaemonProbe,
    before: &Before<'_>,
    expect_version: Option<&str>,
    restarted_at: Instant,
    before_pid: Option<u32>,
    clock: Option<&mut Clock>,
) -> (Vec<GuardReport>, Result<HealthSnapshot, String>) {
    let deadline = restarted_at + before.timeout;
    let mut clock = clock;
    let daemon = wait_daemon(
        plan,
        runner,
        probe,
        expect_version,
        restarted_at,
        before_pid,
        deadline,
    )
    .await;
    if let Some(c) = clock.as_deref_mut() {
        c.mark("health");
    }
    // When the daemon never came up, run guards immediately without waiting
    // 2 s for a link a crashed daemon will never create.
    let g_deadline = if daemon.is_ok() {
        guard_deadline(deadline)
    } else {
        Instant::now()
    };
    let (guards, errors) = run_guards(plan, &before.snapshots, g_deadline);
    if let Some(c) = clock.as_deref_mut() {
        c.mark("guards");
    }
    if let Err(e) = daemon {
        return (guards, Err(e));
    }
    if !errors.is_empty() {
        return (
            guards,
            Err(format!("state not preserved: {}", errors.join("; "))),
        );
    }
    let peers = wait_peers(
        plan,
        probe,
        before.baseline.as_ref(),
        &before.required(plan),
        restarted_at,
        deadline,
    )
    .await;
    if let Some(c) = clock {
        c.mark("peers");
    }
    (guards, peers)
}

/// Run an upgrade: stage, swap, restart, health-check, and roll back on
/// failure. `Err` means the upgrade could not start (nothing changed); a
/// refused upgrade (a wire-protocol break without
/// [`UpgradePlan::accept_peer_loss`]) is an `Ok` report with
/// [`UpgradeOutcome::Refused`], and a failed upgrade that was rolled back
/// one with a non-[`UpgradeOutcome::Upgraded`] outcome. A service the user
/// had stopped is upgraded on disk and left stopped.
pub async fn run_upgrade(
    plan: &UpgradePlan,
    runner: &dyn CommandRunner,
    probe: &dyn DaemonProbe,
) -> Result<UpgradeReport, YipError> {
    let mut clock = Clock::new();
    let notice = |msg: &str| {
        if let Some(f) = &plan.on_notice {
            f(msg);
        }
    };
    let (dir_path, name) = crate::securefs::split(&plan.target)?;
    // One descriptor for the binary's directory: checked once, then every
    // read, write, rename and run is relative to it.
    let dir = TrustedDir::open(&dir_path, plan.trusted_owner)?;
    if dir.meta(&name).is_none() {
        return Err(YipError::Io(format!(
            "daemon binary {} not found",
            plan.target.display()
        )));
    }
    let _lock = dir.lock(&lock_name(&name))?;
    // Nothing of the target runs before the directory, the lock and the
    // file itself are checked.
    let from_version = checked_version(runner, &dir, &name, plan.trusted_owner)?;

    // Preflight: the new daemon must at least run.
    let new_version = match &plan.source {
        UpgradeSource::Binary(new) => {
            let out = runner
                .run(&new.to_string_lossy(), &["--version"])?
                .into_result("new yipd --version")?;
            parse_version(&out.stdout)
        }
        UpgradeSource::Package { path, rollback } => {
            for (what, p) in [("package", path), ("rollback package", rollback)] {
                if !p.is_file() {
                    return Err(YipError::Io(format!("{what} {} not found", p.display())));
                }
            }
            package_version(runner, path)
        }
    };
    let was_active = plan.backend.is_active(runner);
    let mut warnings = Vec::new();
    let mut report = UpgradeReport {
        outcome: UpgradeOutcome::Upgraded,
        backend: plan.backend.name(),
        target: plan.target.clone(),
        from_version: from_version.clone(),
        to_version: new_version.clone(),
        total_ms: 0,
        downtime_ms: 0,
        phases: Vec::new(),
        guards: Vec::new(),
        peers_required: Vec::new(),
        peers_not_checked: Vec::new(),
        peers_missing: Vec::new(),
        warnings: Vec::new(),
    };

    // A wire-protocol break cuts this node off from every peer that is not
    // upgraded too: say so before anything changes, and go on only if the
    // caller accepts it.
    match (&from_version, &new_version) {
        (Some(from), Some(to)) => {
            if let Some(at) = wire_break(from, to) {
                let text = wire_break_notice(from, to, &at);
                if !plan.accept_peer_loss {
                    let reason = format!(
                        "{text} Nothing was changed. To upgrade this node anyway, accept that \
                         its peers drop out (yipc: --accept-peer-loss)."
                    );
                    notice(&reason);
                    report.outcome = UpgradeOutcome::Refused { reason };
                    report.total_ms = clock.start.elapsed().as_millis();
                    return Ok(report);
                }
                notice(&format!("{text} Going ahead: peer loss accepted."));
                warnings.push(text);
            }
        }
        (from, to) => {
            let which = match (from.is_none(), to.is_none()) {
                (true, true) => "running or new",
                (true, false) => "running",
                (false, _) => "new",
            };
            let w = format!(
                "could not read the {which} version, so a wire-protocol break (0.2.x <-> 0.3) was \
                 not checked; if it is one, the whole mesh has to be upgraded together",
            );
            notice(&w);
            warnings.push(w);
        }
    }

    // Baseline: what has to come back. A running daemon we cannot vouch for
    // (untrusted or unreachable socket, refused command) leaves nothing to
    // compare against: refuse before touching anything.
    let baseline = match probe.snapshot().await {
        Ok(s) if s.ok => Some(s),
        other if was_active => {
            let why = match other {
                Err(e) => e.to_string(),
                Ok(_) => "status did not report ok".to_string(),
            };
            return Err(YipError::Ipc(format!(
                "{} is running but its control socket gave no trusted health baseline: {why}",
                plan.backend.name()
            )));
        }
        _ => None,
    };
    let (required, not_checked) = match (&baseline, plan.accept_peer_loss) {
        (Some(b), false) => required_peers(plan, probe, b).await,
        (Some(b), true) => (b.required(), Vec::new()),
        (None, _) => (BTreeSet::new(), Vec::new()),
    };
    if !not_checked.is_empty() {
        warnings.push(format!("peers not checked: {}", not_checked.join(", ")));
    }
    let timeout = plan
        .health_timeout
        .unwrap_or(if required.is_empty() || plan.accept_peer_loss {
            HEALTH_TIMEOUT
        } else {
            PEER_HEALTH_TIMEOUT
        });
    let mut snapshots = Vec::new();
    if was_active {
        for (i, g) in plan.guards.iter().enumerate() {
            if let Some(s) = g.capture()? {
                snapshots.push((i, s));
            }
        }
    }
    clock.mark("preflight");

    // Back up the running binary next to it.
    let backup_name = format!("{name}.yip-prev");
    let current = dir.read(&name)?;
    let meta = dir.meta(&name).unwrap_or(FileMeta {
        mode: 0o755,
        owner: None,
    });
    dir.replace(&backup_name, &current, meta)
        .map_err(|e| YipError::Io(format!("backing up {}: {e}", plan.target.display())))?;

    let install = match &plan.source {
        UpgradeSource::Binary(new) => std::fs::read(new)
            .map_err(|e| YipError::Io(format!("reading {}: {e}", new.display())))
            .and_then(|data| install_bytes(&dir, &name, &data)),
        UpgradeSource::Package { path, .. } => package_install(runner, path, false),
    };
    let to_version = match &plan.source {
        UpgradeSource::Package { .. } => {
            checked_version(runner, &dir, &name, plan.trusted_owner).unwrap_or(None)
        }
        UpgradeSource::Binary(_) => new_version,
    };
    clock.mark("install");

    let before = Before {
        dir: &dir,
        name: &name,
        baseline,
        required,
        from_version,
        snapshots,
        was_active,
        timeout,
    };
    report.to_version = to_version.clone();
    report.peers_required = before.required.iter().cloned().collect();
    report.peers_not_checked = not_checked;
    report.warnings = warnings;

    let restarted_at = Instant::now();
    let failure = match install {
        Err(e) => Some(format!("install failed: {e}")),
        Ok(()) if !was_active => {
            report.outcome = UpgradeOutcome::InstalledNotStarted;
            None
        }
        Ok(()) => {
            let before_pid = plan.backend.main_pid(runner);
            match plan.backend.restart(runner) {
                Err(e) => Some(e.to_string()),
                Ok(()) => {
                    clock.mark("restart");
                    let (guards, result) = settle(
                        plan,
                        runner,
                        probe,
                        &before,
                        to_version.as_deref(),
                        restarted_at,
                        before_pid,
                        Some(&mut clock),
                    )
                    .await;
                    report.guards = guards;
                    match result {
                        Err(e) => Some(e),
                        Ok(now) => {
                            if plan.accept_peer_loss {
                                report.peers_missing = before
                                    .required
                                    .difference(&now.established())
                                    .cloned()
                                    .collect();
                                if !report.peers_missing.is_empty() {
                                    report.warnings.push(format!(
                                        "peers not back (accepted): {}",
                                        report.peers_missing.join(", ")
                                    ));
                                }
                            }
                            None
                        }
                    }
                }
            }
        }
    };

    if let Some(reason) = failure {
        clock.mark("failed");
        let (guards, result) = rollback(plan, runner, probe, &before, &backup_name).await;
        if !guards.is_empty() {
            report.guards = guards;
        }
        report.outcome = match result {
            Ok(()) => UpgradeOutcome::RolledBack { reason },
            Err(rollback_error) => UpgradeOutcome::RollbackFailed {
                reason,
                rollback_error,
            },
        };
        clock.mark("rollback");
    }
    report.downtime_ms = if was_active {
        restarted_at.elapsed().as_millis()
    } else {
        0
    };
    report.total_ms = clock.start.elapsed().as_millis();
    report.phases = clock.phases;
    Ok(report)
}

/// Puts the previous daemon back and restarts it. The state guards always
/// run once it was restarted, also when it does not become healthy.
async fn rollback(
    plan: &UpgradePlan,
    runner: &dyn CommandRunner,
    probe: &dyn DaemonProbe,
    before: &Before<'_>,
    backup_name: &str,
) -> (Vec<GuardReport>, Result<(), String>) {
    let reinstall = match &plan.source {
        UpgradeSource::Package { rollback, .. } => {
            package_install(runner, rollback, true).map_err(|e| e.to_string())
        }
        UpgradeSource::Binary(_) => before
            .dir
            .read(backup_name)
            .and_then(|data| install_bytes(before.dir, before.name, &data))
            .map_err(|e| e.to_string()),
    };
    if let Err(e) = reinstall {
        return (Vec::new(), Err(e));
    }
    if !before.was_active {
        return (Vec::new(), Ok(()));
    }
    let before_pid = plan.backend.main_pid(runner);
    let restarted_at = Instant::now();
    if let Err(e) = plan.backend.restart(runner) {
        // Not restarted: the guards still put DNS and the kill switch back.
        let (guards, errors) = run_guards(plan, &before.snapshots, guard_deadline(restarted_at));
        let mut msg = e.to_string();
        if !errors.is_empty() {
            msg = format!("{msg}; state not preserved: {}", errors.join("; "));
        }
        return (guards, Err(msg));
    }
    let (guards, result) = settle(
        plan,
        runner,
        probe,
        before,
        before.from_version.as_deref(),
        restarted_at,
        before_pid,
        None,
    )
    .await;
    (guards, result.map(|_| ()))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::sysrun::fake::FakeRunner;
    use crate::sysrun::{CmdOutput, SystemRunner};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// A daemon whose health depends on how many restarts happened.
    struct FakeProbe {
        restarts: Arc<AtomicUsize>,
        /// Health reported after restart `n` (index); the last entry repeats.
        after: Vec<Option<HealthSnapshot>>,
        before: Option<HealthSnapshot>,
        nudged: Mutex<Vec<String>>,
        /// Peers whose `rx_packets` move after a ping.
        answers: Vec<String>,
        pinged: AtomicUsize,
    }

    impl FakeProbe {
        fn new(
            restarts: &Arc<AtomicUsize>,
            before: Option<HealthSnapshot>,
            after: Vec<Option<HealthSnapshot>>,
        ) -> Self {
            Self {
                restarts: restarts.clone(),
                before,
                after,
                nudged: Mutex::new(vec![]),
                answers: vec![],
                pinged: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl DaemonProbe for FakeProbe {
        async fn snapshot(&self) -> Result<HealthSnapshot, YipError> {
            let n = self.restarts.load(Ordering::SeqCst);
            let s = if n == 0 {
                let pinged = self.pinged.load(Ordering::SeqCst) as u64;
                self.before.clone().map(|mut s| {
                    for p in &mut s.peers {
                        if self.answers.contains(&p.key) {
                            p.rx_packets = p.rx_packets.map(|r| r + pinged);
                        }
                    }
                    s
                })
            } else {
                self.after[(n - 1).min(self.after.len() - 1)].clone()
            };
            s.ok_or_else(|| YipError::Ipc("connection refused".into()))
        }

        async fn nudge(&self, peers: &[PeerHealth]) {
            self.nudged
                .lock()
                .unwrap()
                .extend(peers.iter().map(|p| p.key.clone()));
        }

        async fn ping(&self, _peers: &[PeerHealth]) {
            self.pinged.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Records when it was checked; the state is always unchanged.
    struct RecordingGuard {
        hits: Arc<Mutex<Vec<Instant>>>,
    }

    impl StateGuard for RecordingGuard {
        fn name(&self) -> String {
            "recording".into()
        }
        fn capture(&self) -> Result<Option<Vec<u8>>, YipError> {
            Ok(Some(vec![1]))
        }
        fn ensure(&self, _: &[u8], _: Instant) -> Result<GuardAction, YipError> {
            self.hits.lock().unwrap().push(Instant::now());
            Ok(GuardAction::Unchanged)
        }
    }

    fn snap(version: &str, uptime: u64, peers: &[(&str, bool)]) -> HealthSnapshot {
        HealthSnapshot {
            ok: true,
            version: Some(version.into()),
            uptime_secs: Some(uptime),
            peers: peers
                .iter()
                .map(|(k, e)| PeerHealth {
                    key: k.to_string(),
                    node_addr: Some(k.to_string()),
                    established: *e,
                    idle_ms: None,
                    id: None,
                    rx_packets: None,
                })
                .collect(),
        }
    }

    fn script(dir: &Path, name: &str, version: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\necho yipd {version}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    type Extra = dyn Fn(&str, &[&str]) -> Option<CmdOutput> + Send + Sync;

    /// Runs `--version` for real, counts `systemctl restart`, answers the rest.
    fn runner_with(restarts: Arc<AtomicUsize>, extra: Box<Extra>) -> FakeRunner {
        FakeRunner::new(move |prog, args, stdin| {
            if args == ["--version"] {
                return SystemRunner::default()
                    .run_with_input(prog, args, stdin)
                    .unwrap();
            }
            if let Some(o) = extra(prog, args) {
                return o;
            }
            if prog == "systemctl" && args.first() == Some(&"restart") {
                restarts.fetch_add(1, Ordering::SeqCst);
            }
            CmdOutput::ok("")
        })
    }

    fn runner(restarts: &Arc<AtomicUsize>) -> FakeRunner {
        runner_with(restarts.clone(), Box::new(|_, _| None))
    }

    /// The uid owning `p` (a tempdir: ours), trusted in place of root.
    fn me(p: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(p).unwrap().uid()
    }

    fn binary_plan(target: &Path, new: PathBuf) -> UpgradePlan {
        let mut plan = UpgradePlan::new(
            ServiceBackend::systemd("yipd"),
            UpgradeSource::Binary(new),
            target.to_path_buf(),
        );
        plan.trusted_owner = me(target.parent().unwrap());
        plan
    }

    #[tokio::test]
    async fn upgrade_swaps_binary_and_finishes_within_budget() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.3.1", 500, &[("fd00::b", true), ("fd00::c", false)])),
            vec![Some(snap("0.3.2", 0, &[("fd00::b", true)]))],
        );
        let r = runner(&restarts);
        let profiles = dir.path().join("profiles.json");
        std::fs::write(&profiles, b"{\"profiles\":[]}").unwrap();
        let mut plan = binary_plan(&target, new);
        plan.guards.push(Box::new(FileGuard {
            path: profiles.clone(),
            trusted_owner: me(dir.path()),
        }));
        plan.guards.push(Box::new(FileGuard {
            path: dir.path().join("absent"),
            trusted_owner: me(dir.path()),
        }));

        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        assert_eq!(report.outcome, UpgradeOutcome::Upgraded, "{report:?}");
        assert!(report.succeeded());
        assert!(report.within_budget(), "took {} ms", report.total_ms);
        assert_eq!(report.from_version.as_deref(), Some("0.3.1"));
        assert_eq!(report.to_version.as_deref(), Some("0.3.2"));
        assert_eq!(report.peers_required, vec!["fd00::b".to_string()]);
        assert_eq!(restarts.load(Ordering::SeqCst), 1);
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.3.2"));
        assert!(std::fs::read_to_string(backup_path(&target))
            .unwrap()
            .contains("0.3.1"));
        assert_eq!(report.guards[0].action, GuardAction::Unchanged);
        assert_eq!(report.guards[1].action, GuardAction::Skipped);
        // The lock is released (the file stays; flock is what counts).
        let td = TrustedDir::open(dir.path(), me(dir.path())).unwrap();
        drop(td.lock(&lock_name("yipd")).unwrap());
        let phases: Vec<_> = report.phases.iter().map(|p| p.phase.as_str()).collect();
        assert_eq!(
            phases,
            [
                "preflight",
                "install",
                "restart",
                "health",
                "guards",
                "peers"
            ]
        );
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"result\":\"upgraded\""));
    }

    #[tokio::test]
    async fn unhealthy_upgrade_rolls_back_to_previous_binary() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.3.1", 500, &[("fd00::b", true)])),
            vec![
                // The new daemon never re-establishes the peer.
                Some(snap("0.3.2", 0, &[("fd00::b", false)])),
                // The rolled-back daemon does.
                Some(snap("0.3.1", 0, &[("fd00::b", true)])),
            ],
        );
        let r = runner(&restarts);
        let mut plan = binary_plan(&target, new);
        plan.health_timeout = Some(Duration::from_millis(300));
        plan.poll_interval = Duration::from_millis(20);

        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        match &report.outcome {
            UpgradeOutcome::RolledBack { reason } => {
                assert!(
                    reason.contains("peers not re-established: fd00::b"),
                    "{reason}"
                )
            }
            o => panic!("expected rollback, got {o:?}"),
        }
        assert!(!report.succeeded());
        assert!(!report.within_budget());
        assert_eq!(restarts.load(Ordering::SeqCst), 2);
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.3.1"));
        assert!(probe
            .nudged
            .lock()
            .unwrap()
            .contains(&"fd00::b".to_string()));
        assert!(report.total_ms < UPGRADE_BUDGET.as_millis());
    }

    #[tokio::test]
    async fn failed_rollback_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(&restarts, Some(snap("0.3.1", 500, &[])), vec![None]);
        let r = runner(&restarts);
        let mut plan = binary_plan(&target, new);
        plan.health_timeout = Some(Duration::from_millis(100));
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        match report.outcome {
            UpgradeOutcome::RollbackFailed {
                reason,
                rollback_error,
            } => {
                assert!(reason.contains("connection refused"));
                assert!(rollback_error.contains("not healthy"));
            }
            o => panic!("{o:?}"),
        }
        // The binary is back regardless.
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.3.1"));
    }

    #[tokio::test]
    async fn restart_failure_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.3.1", 9, &[])),
            vec![Some(snap("0.3.1", 0, &[]))],
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let rs = restarts.clone();
        let r = runner_with(
            restarts.clone(),
            Box::new(move |prog, args| {
                if prog == "systemctl" && args[0] == "restart" {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        return Some(CmdOutput::failed(1, "Job for yipd.service failed"));
                    }
                    rs.fetch_add(1, Ordering::SeqCst);
                    return Some(CmdOutput::ok(""));
                }
                None
            }),
        );
        let plan = binary_plan(&target, new);
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        match report.outcome {
            UpgradeOutcome::RolledBack { reason } => {
                assert!(reason.contains("Job for yipd.service failed"))
            }
            o => panic!("{o:?}"),
        }
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.3.1"));
    }

    #[tokio::test]
    async fn broken_new_binary_is_refused_before_anything_changes() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let bad = dir.path().join("bad");
        std::fs::write(&bad, "#!/bin/sh\nexit 1\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(&restarts, None, vec![None]);
        let r = runner(&restarts);
        assert!(run_upgrade(&binary_plan(&target, bad), &r, &probe)
            .await
            .is_err());
        assert_eq!(restarts.load(Ordering::SeqCst), 0);
        assert!(!backup_path(&target).exists());

        let missing = binary_plan(&dir.path().join("nope"), dir.path().join("new"));
        assert!(run_upgrade(&missing, &r, &probe).await.is_err());
    }

    #[tokio::test]
    async fn concurrent_upgrade_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let td = TrustedDir::open(dir.path(), me(dir.path())).unwrap();
        let _held = td.lock(&lock_name("yipd")).unwrap();
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(&restarts, None, vec![None]);
        let r = runner(&restarts);
        let e = run_upgrade(&binary_plan(&target, new), &r, &probe)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("another upgrade"));
    }

    #[tokio::test]
    async fn package_upgrade_and_rollback_use_the_package_manager() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let pkg = dir.path().join("yip_0.3.2-1_amd64.deb");
        let old = dir.path().join("yip_0.3.1-1_amd64.deb");
        std::fs::write(&pkg, b"deb").unwrap();
        std::fs::write(&old, b"deb").unwrap();
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.3.1", 50, &[("fd00::b", true)])),
            vec![
                Some(snap("0.3.1", 0, &[("fd00::b", false)])),
                Some(snap("0.3.1", 0, &[("fd00::b", true)])),
            ],
        );
        let r = runner(&restarts);
        let mut plan = UpgradePlan::new(
            ServiceBackend::systemd("yipd"),
            UpgradeSource::Package {
                path: pkg.clone(),
                rollback: old.clone(),
            },
            target.clone(),
        );
        plan.trusted_owner = me(dir.path());
        plan.health_timeout = Some(Duration::from_millis(150));
        plan.poll_interval = Duration::from_millis(10);
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        assert!(
            matches!(report.outcome, UpgradeOutcome::RolledBack { .. }),
            "{report:?}"
        );
        let calls = r.calls();
        assert!(calls.contains(&format!("dpkg -i {}", pkg.display())));
        assert!(calls.contains(&format!("dpkg -i {}", old.display())));

        // Missing packages are refused up front.
        plan.source = UpgradeSource::Package {
            path: pkg.clone(),
            rollback: dir.path().join("gone.deb"),
        };
        assert!(run_upgrade(&plan, &r, &probe).await.is_err());
        plan.source = UpgradeSource::Package {
            path: dir.path().join("gone.deb"),
            rollback: old.clone(),
        };
        assert!(run_upgrade(&plan, &r, &probe).await.is_err());
    }

    #[tokio::test]
    async fn unknown_package_type_rolls_back_from_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let pkg = dir.path().join("yip.tar.zst");
        std::fs::write(&pkg, b"x").unwrap();
        let prev = dir.path().join("yip_0.3.1-1_amd64.deb");
        std::fs::write(&prev, b"x").unwrap();
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.3.1", 50, &[])),
            vec![Some(snap("0.3.1", 0, &[]))],
        );
        let r = runner(&restarts);
        let mut plan = UpgradePlan::new(
            ServiceBackend::systemd("yipd"),
            UpgradeSource::Package {
                path: pkg,
                rollback: prev.clone(),
            },
            target.clone(),
        );
        plan.trusted_owner = me(dir.path());
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        match report.outcome {
            UpgradeOutcome::RolledBack { reason } => {
                assert!(reason.contains("unknown package type"))
            }
            o => panic!("{o:?}"),
        }
        // The rollback reinstalled the previous package (deb by name).
        assert!(r.calls().contains(&format!("dpkg -i {}", prev.display())));
        assert_eq!(restarts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn ipc_client_probe_reads_status_and_peers() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("yipd.sock");
        let _mock = crate::mock::start_mock_yipd(sock.clone()).await.unwrap();
        // The mock runs as us: trust our uid as well as root.
        let client = IpcClient::new(sock)
            .with_trust(crate::control::DaemonTrust::root_only().with_uid(me(dir.path())));
        let s = DaemonProbe::snapshot(&client).await.unwrap();
        assert!(s.ok);
        assert_eq!(s.peers.len(), 2);
        assert_eq!(s.peers[0].key, "fd00:yip:4f9a::1");
        // The mock reports both peers' sessions as established.
        assert_eq!(
            s.established(),
            ["fd00:yip:4f9a::1", "fd00:yip:4f9a::12"]
                .map(String::from)
                .into_iter()
                .collect()
        );
        // Nudging sends to the discard port; loopback keeps it local.
        client
            .nudge(&[PeerHealth {
                key: "::1".into(),
                node_addr: Some("::1".into()),
                established: false,
                idle_ms: None,
                id: None,
                rx_packets: None,
            }])
            .await;
        let doc = crate::doctor::ControlQuery::query(&client, "status")
            .await
            .unwrap();
        assert_eq!(doc["device"], "yip0");
        let gone = IpcClient::new(dir.path().join("none.sock"))
            .with_trust(crate::control::DaemonTrust::root_only().with_uid(me(dir.path())));
        assert!(DaemonProbe::snapshot(&gone).await.is_err());
    }

    #[test]
    fn package_managers_by_extension() {
        let r = FakeRunner::new(|_, _, _| CmdOutput::ok(""));
        package_install(&r, Path::new("/x/a.rpm"), false).unwrap();
        package_install(&r, Path::new("/x/a.rpm"), true).unwrap();
        package_install(&r, Path::new("/x/a.apk"), false).unwrap();
        assert_eq!(
            r.calls(),
            [
                "rpm -U --force /x/a.rpm",
                "rpm -U --oldpackage --force /x/a.rpm",
                "apk add /x/a.apk"
            ]
        );
        let bad = FakeRunner::new(|_, _, _| CmdOutput::failed(1, "dependency problems"));
        let e = package_install(&bad, Path::new("/x/a.deb"), false).unwrap_err();
        assert!(e.to_string().contains("dependency problems"));
    }

    fn peer(key: &str, established: bool, idle_ms: Option<u64>) -> PeerHealth {
        PeerHealth {
            key: key.into(),
            node_addr: Some(key.into()),
            established,
            idle_ms,
            id: None,
            rx_packets: None,
        }
    }

    /// Only peers with traffic in the last minute must come back.
    #[test]
    fn only_recently_active_peers_are_required() {
        let base = HealthSnapshot {
            ok: true,
            version: Some("0.3.1".into()),
            uptime_secs: Some(90_000),
            peers: vec![
                peer("fd00::a", true, Some(2_000)),
                peer(
                    "fd00::b",
                    true,
                    Some(RECENT_ACTIVITY.as_millis() as u64 + 1),
                ),
                peer("fd00::c", true, None),
                peer("fd00::d", false, Some(0)),
            ],
        };
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        assert_eq!(base.required(), set(&["fd00::a", "fd00::c"]));
        assert_eq!(base.quiet(), set(&["fd00::b"]));
        let s = Duration::from_secs(2);
        let back = |keys: &[&str]| HealthSnapshot {
            ok: true,
            version: Some("0.3.2".into()),
            uptime_secs: Some(1),
            peers: keys.iter().map(|k| peer(k, true, Some(0))).collect(),
        };
        // The quiet peer may stay away; a required one may not.
        assert!(health_ok(&back(&["fd00::a", "fd00::c"]), Some(&base), None, s, None).is_ok());
        assert!(health_ok(&back(&["fd00::a"]), Some(&base), None, s, None)
            .unwrap_err()
            .contains("fd00::c"));
    }

    #[test]
    fn wire_breaks_are_found() {
        assert_eq!(parse_semver("0.3.0-1"), Some((0, 3, 0)));
        assert_eq!(parse_semver("v0.3.1-r1"), Some((0, 3, 1)));
        assert_eq!(parse_semver("1.2"), Some((1, 2, 0)));
        assert_eq!(parse_semver("yipd"), None);
        assert_eq!(wire_break("0.2.1", "0.3.0").as_deref(), Some("0.3"));
        assert_eq!(wire_break("0.2.9", "1.0.0").as_deref(), Some("0.3"));
        assert_eq!(wire_break("0.3.0", "0.2.1").as_deref(), Some("0.3"));
        assert_eq!(wire_break("0.2.1", "0.2.2"), None);
        assert_eq!(wire_break("0.3.0", "0.3.1-1"), None);
        assert_eq!(wire_break("?", "0.3.0"), None);
        assert!(wire_break_notice("0.2.1", "0.3.0", "0.3").contains("whole mesh"));
    }

    /// 0.2.x -> 0.3: refused before anything changes, unless peer loss is
    /// accepted; then everything but the peers is checked.
    #[tokio::test]
    async fn a_wire_break_is_refused_unless_peer_loss_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.2.1");
        let new = script(dir.path(), "yipd-new", "0.3.0");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.2.1", 500, &[("fd00::b", true)])),
            // B stays on 0.2.1: the upgraded node cannot reach it.
            vec![Some(snap("0.3.0", 0, &[("fd00::b", false)]))],
        );
        let r = runner(&restarts);
        let mut plan = binary_plan(&target, new);
        let notices = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = notices.clone();
        plan.on_notice = Some(Box::new(move |m: &str| {
            seen.lock().unwrap().push(m.to_string())
        }));
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        let e = match &report.outcome {
            UpgradeOutcome::Refused { reason } => reason.clone(),
            o => panic!("{o:?}"),
        };
        assert!(
            e.contains("whole mesh") && e.contains("Nothing was changed"),
            "{e}"
        );
        assert_eq!(notices.lock().unwrap().as_slice(), std::slice::from_ref(&e));
        assert_eq!(restarts.load(Ordering::SeqCst), 0);
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.2.1"));
        assert!(!backup_path(&target).exists());

        plan.accept_peer_loss = true;
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        assert_eq!(report.outcome, UpgradeOutcome::Upgraded, "{report:?}");
        assert_eq!(report.peers_missing, ["fd00::b"]);
        assert!(
            report.warnings.iter().any(|w| w.contains("crosses 0.3")),
            "{:?}",
            report.warnings
        );
        assert!(
            report.warnings.iter().any(|w| w.contains("not back")),
            "{:?}",
            report.warnings
        );
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.3.0"));
    }

    /// With peer loss accepted the rest of the check still holds: a daemon
    /// that reports the wrong version is rolled back.
    #[tokio::test]
    async fn accepted_peer_loss_still_checks_the_version() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.2.1");
        let new = script(dir.path(), "yipd-new", "0.3.0");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.2.1", 500, &[])),
            vec![Some(snap("0.2.1", 0, &[]))],
        );
        let r = runner(&restarts);
        let mut plan = binary_plan(&target, new);
        plan.accept_peer_loss = true;
        plan.health_timeout = Some(Duration::from_millis(150));
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        match report.outcome {
            UpgradeOutcome::RolledBack { reason } => {
                assert!(reason.contains("expected 0.3.0"), "{reason}")
            }
            o => panic!("{o:?}"),
        }
    }

    /// A quiet peer is listed, not waited for; the default timeout is the
    /// short one when no peer has to come back.
    #[tokio::test]
    async fn quiet_peers_are_listed_not_required() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let mut base = snap("0.3.1", 7200, &[]);
        base.peers.push(peer("fd00::off", true, Some(3_600_000)));
        let probe = FakeProbe::new(&restarts, Some(base), vec![Some(snap("0.3.2", 0, &[]))]);
        let r = runner(&restarts);
        let plan = binary_plan(&target, new);
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        assert_eq!(report.outcome, UpgradeOutcome::Upgraded, "{report:?}");
        assert!(report.peers_required.is_empty());
        assert_eq!(
            report.peers_not_checked,
            ["fd00::off (no traffic in the last 60 s)"]
        );
        assert!(report.warnings.iter().any(|w| w.contains("not checked")));
    }

    #[test]
    fn package_versions_are_read_without_installing() {
        let r = FakeRunner::new(|prog, args, _| match prog {
            "dpkg-deb" => CmdOutput::ok("0.3.0-1\n"),
            "rpm" if args[0] == "-qp" => CmdOutput::ok("0.3.0"),
            "tar" => CmdOutput::ok("pkgname = yip\npkgver = 0.3.0-r1\n"),
            _ => CmdOutput::failed(1, "?"),
        });
        for (p, v) in [
            ("a.deb", "0.3.0-1"),
            ("a.rpm", "0.3.0"),
            ("a.apk", "0.3.0-r1"),
        ] {
            assert_eq!(package_version(&r, Path::new(p)).as_deref(), Some(v));
        }
        assert_eq!(package_version(&r, Path::new("a.zip")), None);
        assert!(r
            .calls()
            .contains(&"dpkg-deb --field a.deb Version".to_string()));
    }

    #[test]
    fn health_rules() {
        let base = snap("0.3.1", 100, &[("a", true), ("b", false)]);
        let s = Duration::from_secs(2);
        assert!(health_ok(
            &snap("0.3.2", 1, &[("a", true)]),
            Some(&base),
            Some("0.3.2"),
            s,
            None
        )
        .is_ok());
        assert!(health_ok(
            &snap("0.3.2", 1, &[("a", true)]),
            Some(&base),
            Some("0.4.9"),
            s,
            None
        )
        .unwrap_err()
        .contains("expected 0.4.9"));
        assert!(health_ok(
            &snap("0.3.2", 100, &[("a", true)]),
            Some(&base),
            None,
            s,
            None
        )
        .unwrap_err()
        .contains("old process"));
        assert!(health_ok(
            &snap("0.3.2", 1, &[("a", false)]),
            Some(&base),
            None,
            s,
            None
        )
        .unwrap_err()
        .contains("not re-established"));
        let mut down = snap("0.3.2", 1, &[]);
        down.ok = false;
        assert!(health_ok(&down, None, None, s, None).is_err());
        assert!(health_ok(&snap("x", 1, &[]), None, None, s, None).is_ok());
    }

    #[test]
    fn parses_exec_paths_and_versions() {
        assert_eq!(
            parse_systemd_exec_path(
                "{ path=/usr/bin/yipd ; argv[]=/usr/bin/yipd /etc/yip/yipd.conf ; ignore_errors=no ; }"
            ),
            Some(PathBuf::from("/usr/bin/yipd"))
        );
        assert_eq!(parse_systemd_exec_path(""), None);
        assert_eq!(parse_systemd_exec_path("path= ;"), None);
        let run = "#!/bin/sh\nexec 2>&1\nCONF=x\nexec chpst -u yip /usr/local/bin/yipd \"$CONF\"\n";
        assert_eq!(
            parse_runit_exec_path(run),
            Some(PathBuf::from("/usr/local/bin/yipd"))
        );
        assert_eq!(parse_runit_exec_path("exec 2>&1\n"), None);
        assert_eq!(parse_version("yipd 0.3.2\n").as_deref(), Some("0.3.2"));
        assert_eq!(parse_version("0.3.2").as_deref(), Some("0.3.2"));
        assert_eq!(parse_version("yipd\n"), None);
        assert_eq!(parse_version(""), None);
    }

    #[test]
    fn detects_init_systems() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        assert_eq!(ServiceBackend::detect_in(r, "yipd"), None);
        std::fs::create_dir_all(r.join("etc/service/yipd")).unwrap();
        std::fs::write(r.join("etc/service/yipd/run"), "exec /usr/bin/yipd\n").unwrap();
        assert_eq!(
            ServiceBackend::detect_in(r, "yipd"),
            Some(ServiceBackend::runit(r.join("etc/service/yipd")))
        );
        std::fs::create_dir_all(r.join("etc/init.d")).unwrap();
        std::fs::write(r.join("etc/init.d/yipd"), "command=\"/usr/bin/yipd\"\n").unwrap();
        let openrc = ServiceBackend::detect_in(r, "yipd").unwrap();
        assert!(matches!(openrc, ServiceBackend::OpenRc { .. }));
        let fr = FakeRunner::new(|_, _, _| CmdOutput::ok(""));
        assert_eq!(
            openrc.daemon_binary(&fr),
            Some(PathBuf::from("/usr/bin/yipd"))
        );
        std::fs::create_dir_all(r.join("run/systemd/system")).unwrap();
        assert_eq!(
            ServiceBackend::detect_in(r, "yipd"),
            Some(ServiceBackend::systemd("yipd"))
        );
        // The real host: whatever it is, detection must not panic.
        let _ = ServiceBackend::detect("yipd");
        assert_eq!(ServiceBackend::openrc("yipd").name(), "openrc:yipd");
    }

    #[test]
    fn backends_issue_the_right_commands() {
        let r = FakeRunner::new(|prog, args, _| match (prog, args.first().copied()) {
            ("systemctl", Some("show")) => {
                CmdOutput::ok("{ path=/usr/bin/yipd ; argv[]=/usr/bin/yipd x ; }")
            }
            ("sv", Some("status")) => CmdOutput::ok("run: /etc/service/yipd: (pid 1) 5s"),
            ("journalctl", _) => CmdOutput::ok("log line\n"),
            _ => CmdOutput::ok("active"),
        });
        let sd = ServiceBackend::systemd("yipd");
        let rc = ServiceBackend::openrc("yipd");
        let rn = ServiceBackend::runit("/etc/service/yipd");
        for b in [&sd, &rc, &rn] {
            b.restart(&r).unwrap();
            assert!(b.is_active(&r));
            assert!(!b.status_text(&r).is_empty());
        }
        assert_eq!(sd.daemon_binary(&r), Some(PathBuf::from("/usr/bin/yipd")));
        assert_eq!(sd.logs(&r, 5).unwrap(), "log line\n");
        assert_eq!(
            r.calls()[..6],
            [
                "systemctl reset-failed yipd",
                "systemctl restart yipd",
                "systemctl is-active --quiet yipd",
                "systemctl status --no-pager --lines=0 yipd",
                "rc-service yipd restart",
                "rc-service yipd status",
            ]
        );
        assert!(r.calls().contains(&"sv up /etc/service/yipd".to_string()));
        assert!(r.calls().contains(&"sv term /etc/service/yipd".to_string()));
        // Missing runit/OpenRC logs and run scripts are reported, not panics.
        assert!(rn.logs(&r, 5).is_err());
        assert!(rc.logs(&r, 5).is_err());
        assert_eq!(
            ServiceBackend::runit("/nonexistent/yipd").daemon_binary(&r),
            None
        );
        let failing = FakeRunner::new(|_, _, _| CmdOutput::failed(3, "inactive"));
        assert!(!sd.is_active(&failing));
        assert!(sd.restart(&failing).is_err());
        assert!(sd.logs(&failing, 5).is_err());
    }

    #[test]
    fn tail_reads_last_lines() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("current");
        std::fs::write(&f, "1\n2\n3\n4\n").unwrap();
        assert_eq!(
            tail_first_file(&[dir.path().join("nope"), f], 2).unwrap(),
            "3\n4\n"
        );
    }

    /// A file in a directory root does not own (a user's profiles) that
    /// changed meanwhile was saved by the app: kept, and no failure.
    #[test]
    fn file_guard_keeps_changes_outside_root_owned_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("profiles.json");
        std::fs::write(&p, b"before").unwrap();
        let g = FileGuard {
            path: p.clone(),
            trusted_owner: me(dir.path()).wrapping_add(1),
        };
        let snap = g.capture().unwrap().unwrap();
        std::fs::write(&p, b"saved by the app").unwrap();
        assert_eq!(
            g.ensure(&snap, Instant::now()).unwrap(),
            GuardAction::ChangedKept
        );
        assert_eq!(std::fs::read(&p).unwrap(), b"saved by the app");
    }

    #[test]
    fn file_guard_restores_changed_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("profiles.json");
        std::fs::write(&p, b"before").unwrap();
        let g = FileGuard {
            path: p.clone(),
            trusted_owner: me(dir.path()),
        };
        let snap = g.capture().unwrap().unwrap();
        std::fs::write(&p, b"clobbered").unwrap();
        assert_eq!(
            g.ensure(&snap, Instant::now()).unwrap(),
            GuardAction::Restored
        );
        assert_eq!(std::fs::read(&p).unwrap(), b"before");
        assert_eq!(
            g.ensure(&snap, Instant::now()).unwrap(),
            GuardAction::Unchanged
        );
        assert!(g.name().starts_with("file:"));
    }

    /// The running binary is executed (for its version) only after its
    /// directory and the file itself passed the trust check, and through
    /// the checked directory descriptor.
    #[tokio::test]
    async fn untrusted_targets_are_never_run() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        let target = dir.path().join("yipd");
        std::fs::write(
            &target,
            format!("#!/bin/sh\ntouch {}\necho yipd 0.3.1\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.3.1", 500, &[])),
            vec![Some(snap("0.3.2", 0, &[]))],
        );
        let ran = Arc::new(Mutex::new(Vec::<String>::new()));
        let log = ran.clone();
        let r = runner_with(
            restarts.clone(),
            Box::new(move |prog, _| {
                log.lock().unwrap().push(prog.to_string());
                None
            }),
        );
        let target_s = target.to_string_lossy().to_string();

        // A directory owned by someone else: refused, nothing run.
        let mut plan = binary_plan(&target, new.clone());
        plan.trusted_owner = me(dir.path()) + 1;
        assert!(run_upgrade(&plan, &r, &probe).await.is_err());
        // A group-writable binary in a trusted directory: refused too.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o775)).unwrap();
        let plan = binary_plan(&target, new.clone());
        let e = run_upgrade(&plan, &r, &probe)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("refusing to run"), "{e}");
        assert!(!marker.exists(), "an unchecked binary was executed");

        // Checked: it runs, through the directory descriptor.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let report = run_upgrade(&binary_plan(&target, new), &r, &probe)
            .await
            .unwrap();
        assert_eq!(report.from_version.as_deref(), Some("0.3.1"));
        assert!(marker.exists());
        let ran = ran.lock().unwrap();
        assert!(!ran.contains(&target_s), "{ran:?}");
    }

    /// DNS and the kill switch are checked as soon as the new daemon runs,
    /// before the wait for peers.
    #[tokio::test]
    async fn guards_run_before_the_peer_wait() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.3.1", 500, &[("fd00::b", true)])),
            vec![
                // B never comes back to the new daemon...
                Some(snap("0.3.2", 0, &[("fd00::b", false)])),
                // ...but does to the old one.
                Some(snap("0.3.1", 0, &[("fd00::b", true)])),
            ],
        );
        let r = runner(&restarts);
        let hits = Arc::new(Mutex::new(vec![]));
        let mut plan = binary_plan(&target, new);
        plan.health_timeout = Some(Duration::from_millis(800));
        plan.guards
            .push(Box::new(RecordingGuard { hits: hits.clone() }));
        let start = Instant::now();
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        assert!(
            matches!(&report.outcome, UpgradeOutcome::RolledBack { reason } if reason.contains("peers not re-established")),
            "{report:?}"
        );
        let hits = hits.lock().unwrap();
        assert_eq!(hits.len(), 2, "after the upgrade and after the rollback");
        assert!(
            hits[0].duration_since(start) < Duration::from_millis(400),
            "the guards waited for the peers: {:?}",
            hits[0].duration_since(start)
        );
    }

    /// A rollback whose daemon does not come back still puts DNS and the
    /// kill switch back.
    #[tokio::test]
    async fn guards_run_in_a_failed_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(&restarts, Some(snap("0.3.1", 500, &[])), vec![None]);
        let r = runner(&restarts);
        let hits = Arc::new(Mutex::new(vec![]));
        let mut plan = binary_plan(&target, new);
        plan.health_timeout = Some(Duration::from_millis(150));
        plan.guards
            .push(Box::new(RecordingGuard { hits: hits.clone() }));
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        assert!(
            matches!(report.outcome, UpgradeOutcome::RollbackFailed { .. }),
            "{report:?}"
        );
        assert_eq!(hits.lock().unwrap().len(), 2);
        assert_eq!(report.guards.len(), 1);
    }

    /// `last_activity_ms` moves with what this node sends too: a recent
    /// peer is required only when it answers a probe (its `rx_packets`
    /// move).
    #[tokio::test]
    async fn only_peers_that_answer_are_required() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let mut base = snap("0.3.1", 500, &[]);
        for k in ["fd00::a", "fd00::gone"] {
            let mut p = peer(k, true, Some(1_000));
            p.rx_packets = Some(5);
            base.peers.push(p);
        }
        let mut probe = FakeProbe::new(
            &restarts,
            Some(base),
            vec![Some(snap("0.3.2", 0, &[("fd00::a", true)]))],
        );
        probe.answers = vec!["fd00::a".into()];
        let r = runner(&restarts);
        let report = run_upgrade(&binary_plan(&target, new), &r, &probe)
            .await
            .unwrap();
        assert_eq!(report.outcome, UpgradeOutcome::Upgraded, "{report:?}");
        assert_eq!(report.peers_required, ["fd00::a"]);
        assert_eq!(report.peers_not_checked.len(), 1);
        assert!(
            report.peers_not_checked[0].starts_with("fd00::gone (no reply"),
            "{:?}",
            report.peers_not_checked
        );
    }

    /// A peer the config lists without an endpoint dials in: this node
    /// cannot reach it after the restart, so it is not required.
    #[tokio::test]
    async fn dial_in_peers_are_not_required() {
        let d = Dialable::from_config(
            "listen=0.0.0.0:4433\n[peer]\npublic_key=AA\nendpoint=192.0.2.1:4433\n\
             [peer]\npublic_key=BB\nalias=laptop\n",
        );
        assert_eq!(d.dial_in, ["bb".to_string()].into_iter().collect());
        assert!(!d.lookup);
        assert!(Dialable::from_config("rendezvous=203.0.113.1:51821\n").lookup);

        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let mut base = snap("0.3.1", 500, &[("fd00::a", true)]);
        base.peers[0].id = Some("aa".into());
        let mut laptop = peer("fd00::b", true, None);
        laptop.id = Some("bb".into());
        base.peers.push(laptop);
        let probe = FakeProbe::new(
            &restarts,
            Some(base),
            vec![Some(snap("0.3.2", 0, &[("fd00::a", true)]))],
        );
        let r = runner(&restarts);
        let mut plan = binary_plan(&target, new);
        plan.dialable = Some(d);
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        assert_eq!(report.outcome, UpgradeOutcome::Upgraded, "{report:?}");
        assert_eq!(report.peers_required, ["fd00::a"]);
        assert!(report.peers_not_checked[0].contains("dials in"));
    }

    /// The daemon may set the link's DNS itself; that is kept only while it
    /// keeps every routing domain and default-route. What it lost is put
    /// back.
    #[test]
    fn resolved_guard_restores_lost_routing_domains() {
        let state = Arc::new(Mutex::new((
            vec!["10.0.0.53".to_string()],
            vec!["~corp.example".to_string(), "~mesh.yip".to_string()],
            true,
            true,
        )));
        let g = ResolvedLinkGuard {
            link: "yip0".into(),
            runner: Arc::new(resolved_runner(state.clone())),
        };
        let snap = g.capture().unwrap().unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        // The new yipd sets its own server but drops a domain and the
        // default route.
        *state.lock().unwrap() = (
            vec!["10.0.0.99".into()],
            vec!["~mesh.yip".into()],
            false,
            true,
        );
        assert_eq!(g.ensure(&snap, deadline).unwrap(), GuardAction::Restored);
        let s = state.lock().unwrap().clone();
        assert_eq!(s.0, ["10.0.0.99"]);
        assert_eq!(s.1, ["~mesh.yip", "~corp.example"]);
        assert!(s.2);
        // Equal or stronger: kept as the daemon set it.
        *state.lock().unwrap() = (
            vec!["10.0.0.99".into()],
            vec!["~mesh.yip".into(), "~corp.example".into(), "~extra".into()],
            true,
            true,
        );
        assert_eq!(g.ensure(&snap, deadline).unwrap(), GuardAction::SetByDaemon);
        assert_eq!(state.lock().unwrap().1.len(), 3);
    }

    /// (dns, domains, default_route, link_present)
    type ResolvedState = Arc<Mutex<(Vec<String>, Vec<String>, bool, bool)>>;

    fn resolved_runner(state: ResolvedState) -> FakeRunner {
        FakeRunner::new(move |prog, args, _| {
            assert_eq!(prog, "resolvectl");
            let mut s = state.lock().unwrap();
            if !s.3 {
                return CmdOutput::failed(1, "Failed to resolve interface \"yip0\"");
            }
            match (args[0], args.len()) {
                ("dns", 2) => CmdOutput::ok(format!("Link 9 (yip0): {}\n", s.0.join(" "))),
                ("domain", 2) => CmdOutput::ok(format!("Link 9 (yip0): {}\n", s.1.join(" "))),
                ("default-route", 2) => CmdOutput::ok(format!(
                    "Link 9 (yip0): {}\n",
                    if s.2 { "yes" } else { "no" }
                )),
                // One empty argument clears the list (resolvectl(1)).
                ("dns", _) => {
                    s.0 = args[2..]
                        .iter()
                        .filter(|x| !x.is_empty())
                        .map(|x| x.to_string())
                        .collect();
                    CmdOutput::ok("")
                }
                ("domain", _) => {
                    s.1 = args[2..]
                        .iter()
                        .filter(|x| !x.is_empty())
                        .map(|x| x.to_string())
                        .collect();
                    CmdOutput::ok("")
                }
                ("default-route", _) => {
                    s.2 = args[2] == "yes";
                    CmdOutput::ok("")
                }
                _ => CmdOutput::failed(1, "?"),
            }
        })
    }

    #[test]
    fn resolved_guard_reapplies_dns_lost_with_the_link() {
        let state = Arc::new(Mutex::new((
            vec!["10.0.0.53".to_string()],
            vec!["~mesh.yip".to_string()],
            false,
            true,
        )));
        let g = ResolvedLinkGuard {
            link: "yip0".into(),
            runner: Arc::new(resolved_runner(state.clone())),
        };
        let snap = g.capture().unwrap().unwrap();
        // The restart recreates yip0 with no per-link DNS.
        *state.lock().unwrap() = (vec![], vec![], true, true);
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(g.ensure(&snap, deadline).unwrap(), GuardAction::Restored);
        let s = state.lock().unwrap().clone();
        assert_eq!(s.0, ["10.0.0.53"]);
        assert_eq!(s.1, ["~mesh.yip"]);
        assert!(!s.2);
        assert_eq!(g.ensure(&snap, deadline).unwrap(), GuardAction::Unchanged);
        assert_eq!(g.name(), "resolved-link:yip0");
        // A link that never comes back fails the guard (and so the upgrade).
        state.lock().unwrap().3 = false;
        let e = g
            .ensure(&snap, Instant::now() + Duration::from_millis(60))
            .unwrap_err();
        assert!(e.to_string().contains("did not come back"));
        // Nothing to guard when the link is absent or has no DNS.
        assert_eq!(g.capture().unwrap(), None);
        *state.lock().unwrap() = (vec![], vec![], true, true);
        assert_eq!(g.capture().unwrap(), None);
    }

    /// An empty list is set with one empty argument (a bare `resolvectl
    /// domain yip0` only prints), and DNS the new yipd set itself is kept.
    #[test]
    fn resolved_guard_clears_empty_lists_and_keeps_daemon_dns() {
        let state = Arc::new(Mutex::new((
            vec!["10.0.0.53".to_string()],
            vec![],
            false,
            true,
        )));
        let r = Arc::new(resolved_runner(state.clone()));
        let g = ResolvedLinkGuard {
            link: "yip0".into(),
            runner: r.clone(),
        };
        let snap = g.capture().unwrap().unwrap();
        *state.lock().unwrap() = (vec![], vec![], true, true);
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(g.ensure(&snap, deadline).unwrap(), GuardAction::Restored);
        let calls = r.calls();
        assert!(
            calls.contains(&"resolvectl dns yip0 10.0.0.53".to_string()),
            "{calls:?}"
        );
        assert!(
            calls.contains(&"resolvectl domain yip0 ".to_string()),
            "{calls:?}"
        );
        assert_eq!(state.lock().unwrap().1, Vec::<String>::new());

        // The new yipd configures the link's DNS itself: left as it is,
        // and not a failure (no rollback of a good upgrade).
        *state.lock().unwrap() = (vec!["10.9.9.9".into()], vec!["~new.yip".into()], true, true);
        assert_eq!(g.ensure(&snap, deadline).unwrap(), GuardAction::SetByDaemon);
        assert_eq!(state.lock().unwrap().0, ["10.9.9.9"]);
    }

    #[test]
    fn resolved_guard_fails_when_resolved_ignores_the_reapply() {
        let r = FakeRunner::new(|_, args, _| {
            if args.len() == 2 {
                CmdOutput::ok("Link 9 (yip0):\n")
            } else {
                CmdOutput::ok("")
            }
        });
        let g = ResolvedLinkGuard {
            link: "yip0".into(),
            runner: Arc::new(r),
        };
        let snap = serde_json::to_vec(&ResolvedLinkState {
            dns: vec!["10.0.0.53".into()],
            domains: vec![],
            default_route: Some(true),
        })
        .unwrap();
        let e = g.ensure(&snap, Instant::now()).unwrap_err();
        assert!(e.to_string().contains("re-applied DNS"));
        assert!(g.ensure(b"not json", Instant::now()).is_err());
    }

    #[test]
    fn nft_guard_reloads_a_vanished_kill_switch() {
        let loaded = Arc::new(Mutex::new(true));
        let l2 = loaded.clone();
        let r = FakeRunner::new(move |prog, args, stdin| {
            assert_eq!(prog, "nft");
            let mut l = l2.lock().unwrap();
            match args {
                ["list", "table", "inet", "yip_killswitch"] if *l => {
                    CmdOutput::ok("table inet yip_killswitch {\n}\n")
                }
                ["list", ..] => CmdOutput::failed(1, "No such file or directory"),
                ["-f", "-"] => {
                    assert!(stdin.unwrap().starts_with("table inet yip_killswitch"));
                    *l = true;
                    CmdOutput::ok("")
                }
                _ => CmdOutput::failed(1, "?"),
            }
        });
        let g = NftTableGuard::parse("inet yip_killswitch", Arc::new(r));
        let snap = g.capture().unwrap().unwrap();
        assert_eq!(
            g.ensure(&snap, Instant::now()).unwrap(),
            GuardAction::Unchanged
        );
        *loaded.lock().unwrap() = false;
        assert_eq!(
            g.ensure(&snap, Instant::now()).unwrap(),
            GuardAction::Restored
        );
        assert_eq!(g.name(), "nft:inet yip_killswitch");

        // nft accepts the reload but the table never appears: the guard fails.
        let never = NftTableGuard::parse(
            "yip_killswitch",
            Arc::new(FakeRunner::new(|_, args, _| match args {
                ["-f", "-"] => CmdOutput::ok(""),
                _ => CmdOutput::failed(1, "no table"),
            })),
        );
        assert_eq!(never.family, "inet");
        assert_eq!(never.capture().unwrap(), None);
        assert!(never
            .ensure(b"table inet yip_killswitch {}", Instant::now())
            .is_err());
        let d = NftTableGuard::parse("", Arc::new(FakeRunner::new(|_, _, _| CmdOutput::ok(""))));
        assert_eq!(d.table, "yip_killswitch");
    }

    #[tokio::test]
    async fn guard_failure_after_upgrade_triggers_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let loaded = Arc::new(Mutex::new(true));
        let l2 = loaded.clone();
        // nft cannot reload the table: only the rollback's restart brings it back.
        let nft = FakeRunner::new(move |_, args, _| match args {
            ["list", ..] if *l2.lock().unwrap() => CmdOutput::ok("table inet yip_killswitch {}"),
            _ => CmdOutput::failed(1, "gone"),
        });
        let mut plan = binary_plan(&target, new);
        plan.guards.push(Box::new(NftTableGuard::parse(
            "inet yip_killswitch",
            Arc::new(nft),
        )));

        // The table is present at capture and gone after the first restart.
        let restarts = Arc::new(AtomicUsize::new(0));
        let rs = restarts.clone();
        let l3 = loaded.clone();
        let r = runner_with(
            restarts.clone(),
            Box::new(move |prog, args| {
                if prog == "systemctl" && args[0] == "restart" {
                    rs.fetch_add(1, Ordering::SeqCst);
                    *l3.lock().unwrap() = rs.load(Ordering::SeqCst) != 1;
                    return Some(CmdOutput::ok(""));
                }
                None
            }),
        );
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.3.1", 50, &[])),
            vec![Some(snap("0.3.2", 0, &[])), Some(snap("0.3.1", 0, &[]))],
        );
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        match report.outcome {
            UpgradeOutcome::RolledBack { reason } => {
                assert!(reason.contains("state not preserved"), "{reason}")
            }
            o => panic!("{o:?}"),
        }
        assert_eq!(report.guards[0].action, GuardAction::Unchanged);
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.3.1"));
    }

    #[tokio::test]
    async fn upgrade_refuses_an_untrusted_target_directory() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(&restarts, None, vec![None]);
        let mut plan = binary_plan(&target, new);
        plan.trusted_owner = me(dir.path()).wrapping_add(1);
        let e = run_upgrade(&plan, &runner(&restarts), &probe)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("refusing to write"), "{e}");
        assert_eq!(restarts.load(Ordering::SeqCst), 0);
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.3.1"));
    }

    /// A control socket the trust rules reject (here: served by a non-root
    /// user) never counts as healthy: the upgrade is rolled back.
    #[tokio::test]
    async fn untrusted_control_socket_means_rollback_not_healthy() {
        let dir = tempfile::tempdir().unwrap();
        if me(dir.path()) == 0 {
            return; // as root the mock would be a trusted server
        }
        let sock = dir.path().join("yipd.sock");
        let _mock = crate::mock::start_mock_yipd(sock.clone()).await.unwrap();
        let client = IpcClient::new(sock); // trusts root only
        let e = DaemonProbe::snapshot(&client).await.unwrap_err();
        assert!(e.to_string().to_lowercase().contains("uid"), "{e}");

        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let plan = binary_plan(&target, new);
        // The service is running (the fake `systemctl is-active` succeeds):
        // refused before any swap or restart.
        let e = run_upgrade(&plan, &runner(&restarts), &client)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("no trusted health baseline"), "{e}");
        assert_eq!(restarts.load(Ordering::SeqCst), 0);
        assert!(!backup_path(&target).exists());
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.3.1"));

        // With the service down there is no baseline to keep, and the
        // stopped service is upgraded on disk but not started.
        let stopped = runner_with(
            restarts.clone(),
            Box::new(|prog, args| {
                (prog == "systemctl" && args[0] == "is-active")
                    .then(|| CmdOutput::failed(3, "inactive"))
            }),
        );
        let mut plan = plan;
        plan.health_timeout = Some(Duration::from_millis(200));
        let report = run_upgrade(&plan, &stopped, &client).await.unwrap();
        assert_eq!(report.outcome, UpgradeOutcome::InstalledNotStarted);
        assert_eq!(restarts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn health_fails_closed_without_a_restart_signal() {
        let s = Duration::from_secs(2);
        let mut no_uptime = snap("0.3.2", 0, &[]);
        no_uptime.uptime_secs = None;
        assert!(health_ok(&no_uptime, None, None, s, None)
            .unwrap_err()
            .contains("cannot tell"));
        assert!(health_ok(&no_uptime, None, None, s, Some(true)).is_ok());
        assert!(
            health_ok(&snap("0.3.2", 0, &[]), None, None, s, Some(false))
                .unwrap_err()
                .contains("main PID")
        );
        let mut no_version = snap("0.3.2", 0, &[]);
        no_version.version = None;
        assert!(health_ok(&no_version, None, Some("0.3.2"), s, None)
            .unwrap_err()
            .contains("did not report its version"));
        assert!(health_ok(&no_version, None, None, s, None).is_ok());
    }

    #[test]
    fn main_pids_from_the_init_system() {
        assert_eq!(
            parse_runit_pid("run: /etc/service/yipd: (pid 123) 5s"),
            Some(123)
        );
        assert_eq!(parse_runit_pid("down: /etc/service/yipd: 3s"), None);
        let r = FakeRunner::new(|prog, args, _| match (prog, args.first().copied()) {
            ("systemctl", Some("show")) => CmdOutput::ok("4242\n"),
            ("sv", _) => CmdOutput::ok("run: x: (pid 7) 1s"),
            _ => CmdOutput::ok(""),
        });
        assert_eq!(ServiceBackend::systemd("yipd").main_pid(&r), Some(4242));
        assert_eq!(ServiceBackend::runit("/sv/yipd").main_pid(&r), Some(7));
        assert_eq!(ServiceBackend::openrc("yipd").main_pid(&r), None);
        let zero = FakeRunner::new(|_, _, _| CmdOutput::ok("0\n"));
        assert_eq!(ServiceBackend::systemd("yipd").main_pid(&zero), None);
    }

    /// The old process still serving after the "restart" (same MainPID and
    /// an old uptime) is not healthy: rolled back.
    #[tokio::test]
    async fn same_main_pid_is_not_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.1");
        let restarts = Arc::new(AtomicUsize::new(0));
        let mut no_uptime = snap("0.3.1", 0, &[]);
        no_uptime.uptime_secs = None;
        let probe = FakeProbe::new(&restarts, Some(no_uptime.clone()), vec![Some(no_uptime)]);
        let r = runner_with(
            restarts.clone(),
            Box::new(|prog, args| {
                (prog == "systemctl" && args[0] == "show").then(|| CmdOutput::ok("99\n"))
            }),
        );
        let mut plan = binary_plan(&target, new);
        plan.health_timeout = Some(Duration::from_millis(150));
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        match report.outcome {
            UpgradeOutcome::RollbackFailed { reason, .. } => {
                assert!(reason.contains("main PID"), "{reason}")
            }
            o => panic!("{o:?}"),
        }
    }

    /// A service the user stopped is upgraded on disk and left stopped.
    #[tokio::test]
    async fn stopped_service_is_not_started() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.3.1");
        let new = script(dir.path(), "yipd-new", "0.3.2");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(&restarts, None, vec![None]);
        let r = runner_with(
            restarts.clone(),
            Box::new(|prog, args| {
                (prog == "systemctl" && args[0] == "is-active")
                    .then(|| CmdOutput::failed(3, "inactive"))
            }),
        );
        let report = run_upgrade(&binary_plan(&target, new), &r, &probe)
            .await
            .unwrap();
        assert_eq!(report.outcome, UpgradeOutcome::InstalledNotStarted);
        assert!(report.succeeded());
        assert_eq!(report.downtime_ms, 0);
        assert_eq!(restarts.load(Ordering::SeqCst), 0);
        assert!(!r.calls().iter().any(|c| c.contains("restart")));
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.3.2"));
    }

    #[test]
    fn netguard_guard_restores_from_its_state() {
        let dir = tempfile::tempdir().unwrap();
        let helper = script(dir.path(), "yip-netguard", "x");
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let ok = Arc::new(FakeRunner::new(|_, _, _| CmdOutput::ok("")));
        let g = NetguardGuard {
            helper: helper.clone(),
            state_dir: state.clone(),
            runner: ok.clone(),
        };
        assert_eq!(g.name(), "yip-netguard");
        // No netguard state: nothing to guard.
        assert_eq!(g.capture().unwrap(), None);
        assert!(!g.manages_dns());
        std::fs::write(state.join("killswitch.json"), "{}").unwrap();
        std::fs::write(state.join("dns.json"), "{}").unwrap();
        assert!(g.manages_dns());
        let snap = g.capture().unwrap().unwrap();
        assert_eq!(
            g.ensure(&snap, Instant::now()).unwrap(),
            GuardAction::Restored
        );
        let h = helper.display().to_string();
        assert_eq!(
            ok.calls(),
            [
                format!("{h} killswitch restore"),
                format!("{h} dns restore")
            ]
        );
        // A failed restore fails the guard (and so the upgrade rolls back).
        let bad = NetguardGuard {
            helper: helper.clone(),
            state_dir: state.clone(),
            runner: Arc::new(FakeRunner::new(|_, _, _| CmdOutput::failed(1, "no table"))),
        };
        assert!(bad.ensure(&snap, Instant::now()).is_err());
        assert!(bad.ensure(b"junk", Instant::now()).is_err());
        // State without the helper is an error at capture, not a silent skip.
        let missing = NetguardGuard {
            helper: dir.path().join("none"),
            state_dir: state,
            runner: ok,
        };
        assert!(missing.capture().is_err());
        assert_eq!(
            NetguardGuard::new(Arc::new(FakeRunner::new(|_, _, _| CmdOutput::ok("")))).helper,
            PathBuf::from(NETGUARD_HELPER)
        );
    }

    #[test]
    fn file_guard_keeps_the_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("yipd.conf");
        std::fs::write(&cfg, b"a").unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        let g = FileGuard {
            path: cfg.clone(),
            trusted_owner: me(dir.path()),
        };
        let snap = g.capture().unwrap().unwrap();
        std::fs::write(&cfg, b"b").unwrap();
        assert_eq!(
            g.ensure(&snap, Instant::now()).unwrap(),
            GuardAction::Restored
        );
        assert_eq!(
            std::fs::metadata(&cfg).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(FileGuard::new("/x").trusted_owner, TRUSTED_DIR_OWNER);
        // In a directory of another owner nothing is written: the change is
        // kept (see file_guard_keeps_changes_outside_root_owned_dirs).
        let g = FileGuard {
            path: cfg.clone(),
            trusted_owner: me(dir.path()).wrapping_add(1),
        };
        assert_eq!(
            g.ensure(b"c", Instant::now()).unwrap(),
            GuardAction::ChangedKept
        );
        assert_eq!(std::fs::read(&cfg).unwrap(), b"a");
    }

    #[test]
    fn netns_detection_does_not_panic() {
        // The test runs in some netns; the answer is a bool either way.
        let _ = in_init_netns();
    }

    #[test]
    fn dialable_handles_quotes_peer_endpoint_and_other_sections() {
        let cfg = r#"
[other]
rendezvous = "198.51.100.1:443"

[ PEER ]
public_key = "AA11"
endpoint = ""

[peer]
public_key = 'BB22'
peer_endpoint = "203.0.113.2:51820"
"#;
        let d = Dialable::from_config(cfg);
        assert!(
            !d.lookup,
            "rendezvous inside [other] must not count as global"
        );
        assert!(d.dial_in.contains("aa11"), "quoted key + empty endpoint");
        assert!(
            !d.dial_in.contains("bb22"),
            "peer_endpoint marks peer dialable"
        );
    }

    #[test]
    fn parse_semver_strips_debian_epoch() {
        assert_eq!(parse_semver("1:0.2.1-1"), Some((0, 2, 1)));
        assert_eq!(parse_semver("2:0.3.0-1"), Some((0, 3, 0)));
        assert_eq!(wire_break("1:0.2.1-1", "1:0.3.0-1"), Some("0.3".into()));
    }
}
