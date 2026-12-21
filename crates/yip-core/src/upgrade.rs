//! Safe `yipd` upgrades on Linux (#60).
//!
//! The coordinator stages the new daemon, swaps it in atomically, restarts the
//! service through the init system yip ships units for (systemd, OpenRC,
//! runit), and health-checks the result through the control socket: the
//! daemon must answer `status`, be the freshly started process, and have
//! re-established every peer that was established before the upgrade. If that
//! does not happen within the health timeout, the previous binary (or
//! package) is put back and the daemon restarted again.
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
use crate::sysrun::CommandRunner;
use async_trait::async_trait;
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The acceptance bound for an upgrade (#60): stage, restart, healthy.
pub const UPGRADE_BUDGET: Duration = Duration::from_secs(5);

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
}

/// The health check's view of the daemon, over its control socket.
#[async_trait]
pub trait DaemonProbe: Send + Sync {
    async fn snapshot(&self) -> Result<HealthSnapshot, YipError>;

    /// Prompt yipd to handshake with `peers` (builds that handshake lazily,
    /// on the first packet). The default does nothing.
    async fn nudge(&self, _peers: &[PeerHealth]) {}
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
        let peers = self
            .list_peers()
            .await?
            .into_iter()
            .map(|p| {
                let node_addr = (!p.ip.is_empty()).then(|| p.ip.clone());
                PeerHealth {
                    key: node_addr.clone().unwrap_or_else(|| p.name.clone()),
                    node_addr,
                    established: p.state.as_deref() == Some("established"),
                }
            })
            .collect();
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
}

/// Whether `now` shows the upgraded daemon up and back to the `baseline`.
pub fn health_ok(
    now: &HealthSnapshot,
    baseline: Option<&HealthSnapshot>,
    expect_version: Option<&str>,
    since_restart: Duration,
) -> Result<(), String> {
    if !now.ok {
        return Err("daemon did not report ok".into());
    }
    if let (Some(want), Some(got)) = (expect_version, now.version.as_deref()) {
        if want != got {
            return Err(format!("daemon reports version {got}, expected {want}"));
        }
    }
    if let Some(up) = now.uptime_secs {
        // The previous process would report its whole lifetime.
        if up > since_restart.as_secs() + 1 {
            return Err(format!(
                "daemon uptime {up}s predates the restart ({}s ago): still the old process",
                since_restart.as_secs()
            ));
        }
    }
    if let Some(base) = baseline {
        let missing: Vec<_> = base
            .established()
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
        let meta = FileMeta::of(&self.path).unwrap_or(FileMeta {
            mode: 0o600,
            owner: None,
        });
        secure_replace(&self.path, snapshot, meta, self.trusted_owner)?;
        Ok(GuardAction::Restored)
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
        let mut args = vec!["dns", self.link.as_str()];
        args.extend(s.dns.iter().map(String::as_str));
        self.runner
            .run("resolvectl", &args)?
            .into_result("resolvectl dns")?;
        let mut args = vec!["domain", self.link.as_str()];
        args.extend(s.domains.iter().map(String::as_str));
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
        // The restarted daemon recreates the link; wait for it.
        let current = loop {
            match self.read() {
                Ok(s) => break s,
                Err(e) if Instant::now() >= deadline => {
                    return Err(YipError::Io(format!(
                        "link {} did not come back: {e}",
                        self.link
                    )))
                }
                Err(_) => std::thread::sleep(Duration::from_millis(25)),
            }
        };
        if current == want {
            return Ok(GuardAction::Unchanged);
        }
        self.apply(&want)?;
        let after = self.read()?;
        if after.dns != want.dns || after.domains != want.domains {
            return Err(YipError::Io(format!(
                "re-applied DNS on {} but resolved reports {:?} / {:?}",
                self.link, after.dns, after.domains
            )));
        }
        Ok(GuardAction::Restored)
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

// ---------------------------------------------------------------------------
// The coordinator
// ---------------------------------------------------------------------------

/// What to upgrade to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeSource {
    /// A new `yipd` executable, swapped over the service's binary.
    Binary(PathBuf),
    /// A `.deb`, `.rpm` or `.apk`; `rollback` reinstalls the previous one,
    /// else the previous binary is restored from the backup.
    Package {
        path: PathBuf,
        rollback: Option<PathBuf>,
    },
}

/// One upgrade run.
pub struct UpgradePlan {
    pub backend: ServiceBackend,
    pub source: UpgradeSource,
    /// The daemon binary the service runs (see [`ServiceBackend::daemon_binary`]).
    pub target: PathBuf,
    /// How long the upgraded (or rolled-back) daemon has to become healthy.
    pub health_timeout: Duration,
    pub poll_interval: Duration,
    /// Send a datagram to each previously established peer while waiting.
    pub nudge: bool,
    pub guards: Vec<Box<dyn StateGuard>>,
    /// Who must own the daemon binary's directory ([`TRUSTED_DIR_OWNER`]).
    pub trusted_owner: u32,
}

impl UpgradePlan {
    pub fn new(backend: ServiceBackend, source: UpgradeSource, target: PathBuf) -> Self {
        Self {
            backend,
            source,
            target,
            health_timeout: Duration::from_secs(4),
            poll_interval: Duration::from_millis(50),
            nudge: true,
            guards: Vec::new(),
            trusted_owner: TRUSTED_DIR_OWNER,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum UpgradeOutcome {
    Upgraded,
    RolledBack {
        reason: String,
    },
    RollbackFailed {
        reason: String,
        rollback_error: String,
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
    pub peers_required: Vec<String>,
}

impl UpgradeReport {
    pub fn succeeded(&self) -> bool {
        self.outcome == UpgradeOutcome::Upgraded
    }

    pub fn within_budget(&self) -> bool {
        self.succeeded() && self.total_ms < UPGRADE_BUDGET.as_millis()
    }
}

fn sibling(target: &Path, suffix: &str) -> PathBuf {
    let mut name = target
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| "yipd".into());
    name.push(suffix);
    target.with_file_name(name)
}

/// The backup of the previous daemon binary, kept after a successful upgrade.
pub fn backup_path(target: &Path) -> PathBuf {
    sibling(target, ".yip-prev")
}

/// The owner a directory must have before the coordinator (running as root)
/// writes into it: root. Tests use their own uid.
pub const TRUSTED_DIR_OWNER: u32 = 0;

/// Refuse a directory that someone other than `owner` could plant files in:
/// owned by another uid, or group/world-writable.
#[cfg(unix)]
pub fn check_dir_trusted(dir: &Path, owner: u32) -> Result<(), YipError> {
    use std::os::unix::fs::MetadataExt;
    let real =
        std::fs::canonicalize(dir).map_err(|e| YipError::Io(format!("{}: {e}", dir.display())))?;
    let m = std::fs::metadata(&real)?;
    if !m.is_dir() {
        return Err(YipError::Io(format!(
            "{} is not a directory",
            real.display()
        )));
    }
    if m.uid() != owner {
        return Err(YipError::Io(format!(
            "refusing to write in {}: owned by uid {}, not {owner}",
            real.display(),
            m.uid()
        )));
    }
    if m.mode() & 0o022 != 0 {
        return Err(YipError::Io(format!(
            "refusing to write in {}: it is group- or world-writable ({:o})",
            real.display(),
            m.mode() & 0o777
        )));
    }
    Ok(())
}

/// Windows: no POSIX owner/mode to check; the ACLs of the install
/// directories are the system's.
#[cfg(not(unix))]
pub fn check_dir_trusted(_dir: &Path, _owner: u32) -> Result<(), YipError> {
    Ok(())
}

fn random_suffix() -> String {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let mixed = blake3::hash(&[&b[..], &t.to_le_bytes()].concat());
    crate::certificate::hex_encode(&mixed.as_bytes()[..8])
}

/// Create a new, empty, owner-only file at `path`: never an existing file,
/// never through a symlink.
#[cfg(unix)]
fn open_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(not(unix))]
fn open_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// Final permissions and owner for [`secure_replace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    pub mode: u32,
    /// `(uid, gid)`; `None` keeps the writer's.
    pub owner: Option<(u32, u32)>,
}

impl FileMeta {
    /// The mode and owner of the file at `path`, if it exists.
    #[cfg(unix)]
    pub fn of(path: &Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path).ok()?;
        m.is_file().then(|| Self {
            mode: m.mode() & 0o7777,
            owner: Some((m.uid(), m.gid())),
        })
    }

    #[cfg(not(unix))]
    pub fn of(path: &Path) -> Option<Self> {
        std::fs::symlink_metadata(path)
            .ok()
            .filter(|m| m.is_file())
            .map(|_| Self {
                mode: 0o644,
                owner: None,
            })
    }
}

/// Replace `path` with `data` atomically and safely when running as root in
/// a directory that must belong to `trusted_owner`:
/// the directory is checked (owner, not group/world-writable); the data goes
/// to a randomly named temp file opened `O_CREAT|O_EXCL|O_NOFOLLOW` with mode
/// 0600; owner and final mode are set on the descriptor before any data is
/// written; the file is fsynced, renamed over `path` (replacing a symlink
/// there rather than following it), and the directory is fsynced.
pub fn secure_replace(
    path: &Path,
    data: &[u8],
    meta: FileMeta,
    trusted_owner: u32,
) -> Result<(), YipError> {
    use std::io::Write;
    let name = path
        .file_name()
        .ok_or_else(|| YipError::Io(format!("{} has no file name", path.display())))?
        .to_string_lossy()
        .into_owned();
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    check_dir_trusted(&parent, trusted_owner)?;
    let dir = std::fs::canonicalize(&parent)?;
    let tmp = dir.join(format!(".{name}.yip-{}.tmp", random_suffix()));
    let f = open_new_private(&tmp)
        .map_err(|e| YipError::Io(format!("creating {}: {e}", tmp.display())))?;
    let result = (|| -> Result<(), YipError> {
        let mut f = f;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Some((uid, gid)) = meta.owner {
                std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
            }
            // fchmod after fchown: chown clears set-id bits.
            f.set_permissions(std::fs::Permissions::from_mode(meta.mode))?;
        }
        #[cfg(not(unix))]
        let _ = meta;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, dir.join(&name))?;
        #[cfg(unix)]
        std::fs::File::open(&dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Install `src` as `dst` (executable, owned like the binary it replaces).
fn install_binary(src: &Path, dst: &Path, trusted_owner: u32) -> Result<(), YipError> {
    let data =
        std::fs::read(src).map_err(|e| YipError::Io(format!("reading {}: {e}", src.display())))?;
    let meta = FileMeta::of(dst)
        .map(|m| FileMeta {
            mode: 0o755,
            owner: m.owner,
        })
        .unwrap_or(FileMeta {
            mode: 0o755,
            owner: None,
        });
    secure_replace(dst, &data, meta, trusted_owner)
        .map_err(|e| YipError::Io(format!("swapping in {}: {e}", dst.display())))
}

fn package_install(
    runner: &dyn CommandRunner,
    pkg: &Path,
    downgrade: bool,
) -> Result<(), YipError> {
    let p = pkg.to_string_lossy();
    let ext = pkg.extension().and_then(|e| e.to_str()).unwrap_or_default();
    let out = match ext {
        "deb" => runner.run("dpkg", &["-i", &p])?,
        "rpm" if downgrade => runner.run("rpm", &["-U", "--oldpackage", "--force", &p])?,
        "rpm" => runner.run("rpm", &["-U", "--force", &p])?,
        "apk" => runner.run("apk", &["add", "--allow-untrusted", &p])?,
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

fn binary_version(runner: &dyn CommandRunner, bin: &Path) -> Option<String> {
    runner
        .run(&bin.to_string_lossy(), &["--version"])
        .ok()
        .filter(|o| o.success())
        .and_then(|o| parse_version(&o.stdout))
}

struct Lock(PathBuf);

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn take_lock(target: &Path) -> Result<Lock, YipError> {
    let path = sibling(target, ".yip-upgrade.lock");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| {
            YipError::Io(format!(
                "another upgrade holds {} ({e}); remove it if no upgrade is running",
                path.display()
            ))
        })?;
    Ok(Lock(path))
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

async fn wait_healthy(
    plan: &UpgradePlan,
    probe: &dyn DaemonProbe,
    baseline: Option<&HealthSnapshot>,
    expect_version: Option<&str>,
    restarted_at: Instant,
) -> Result<HealthSnapshot, String> {
    let deadline = restarted_at + plan.health_timeout;
    loop {
        let err = match probe.snapshot().await {
            Ok(snap) => match health_ok(&snap, baseline, expect_version, restarted_at.elapsed()) {
                Ok(()) => return Ok(snap),
                Err(e) => {
                    if plan.nudge {
                        if let Some(base) = baseline {
                            let have = snap.established();
                            let missing: Vec<_> = base
                                .peers
                                .iter()
                                .filter(|p| p.established && !have.contains(&p.key))
                                .cloned()
                                .collect();
                            probe.nudge(&missing).await;
                        }
                    }
                    e
                }
            },
            Err(e) => e.to_string(),
        };
        if Instant::now() >= deadline {
            return Err(format!(
                "not healthy within {:?}: {err}",
                plan.health_timeout
            ));
        }
        tokio::time::sleep(plan.poll_interval).await;
    }
}

fn run_guards(
    plan: &UpgradePlan,
    snapshots: &[(usize, Vec<u8>)],
    deadline: Instant,
) -> Result<Vec<GuardReport>, String> {
    let mut reports = Vec::new();
    for (i, g) in plan.guards.iter().enumerate() {
        let action = match snapshots.iter().find(|(j, _)| *j == i) {
            None => GuardAction::Skipped,
            Some((_, snap)) => g
                .ensure(snap, deadline)
                .map_err(|e| format!("{}: {e}", g.name()))?,
        };
        reports.push(GuardReport {
            guard: g.name(),
            action,
        });
    }
    Ok(reports)
}

/// Run an upgrade: stage, swap, restart, health-check, and roll back on
/// failure. `Err` means the upgrade was refused before anything changed; a
/// failed upgrade that was rolled back is an `Ok` report with a
/// non-[`UpgradeOutcome::Upgraded`] outcome.
pub async fn run_upgrade(
    plan: &UpgradePlan,
    runner: &dyn CommandRunner,
    probe: &dyn DaemonProbe,
) -> Result<UpgradeReport, YipError> {
    let mut clock = Clock::new();
    if !plan.target.is_file() {
        return Err(YipError::Io(format!(
            "daemon binary {} not found",
            plan.target.display()
        )));
    }
    if let Some(dir) = plan.target.parent().filter(|d| !d.as_os_str().is_empty()) {
        check_dir_trusted(dir, plan.trusted_owner)?;
    }
    let _lock = take_lock(&plan.target)?;

    // Preflight: the new daemon must at least run.
    let new_version = match &plan.source {
        UpgradeSource::Binary(new) => {
            let out = runner
                .run(&new.to_string_lossy(), &["--version"])?
                .into_result("new yipd --version")?;
            parse_version(&out.stdout)
        }
        UpgradeSource::Package { path, rollback } => {
            if !path.is_file() {
                return Err(YipError::Io(format!(
                    "package {} not found",
                    path.display()
                )));
            }
            if let Some(r) = rollback.as_ref().filter(|r| !r.is_file()) {
                return Err(YipError::Io(format!(
                    "rollback package {} not found",
                    r.display()
                )));
            }
            None
        }
    };
    let from_version = binary_version(runner, &plan.target);

    // Baseline: what has to come back.
    // A running daemon we cannot vouch for (untrusted or unreachable socket,
    // refused command) would leave nothing to compare against: refuse before
    // touching anything rather than upgrade blind.
    let baseline = match probe.snapshot().await {
        Ok(s) if s.ok => Some(s),
        other if plan.backend.is_active(runner) => {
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
    let mut snapshots = Vec::new();
    for (i, g) in plan.guards.iter().enumerate() {
        if let Some(s) = g.capture()? {
            snapshots.push((i, s));
        }
    }
    clock.mark("preflight");

    // Back up the running binary next to it (same filesystem: rename-safe).
    let backup = backup_path(&plan.target);
    let current = std::fs::read(&plan.target)?;
    let meta = FileMeta::of(&plan.target).unwrap_or(FileMeta {
        mode: 0o755,
        owner: None,
    });
    secure_replace(&backup, &current, meta, plan.trusted_owner)
        .map_err(|e| YipError::Io(format!("backing up {}: {e}", plan.target.display())))?;

    let install = match &plan.source {
        UpgradeSource::Binary(new) => install_binary(new, &plan.target, plan.trusted_owner),
        UpgradeSource::Package { path, .. } => package_install(runner, path, false),
    };
    let to_version = match &plan.source {
        UpgradeSource::Package { .. } => binary_version(runner, &plan.target),
        UpgradeSource::Binary(_) => new_version,
    };
    clock.mark("install");

    let mut report = UpgradeReport {
        outcome: UpgradeOutcome::Upgraded,
        backend: plan.backend.name(),
        target: plan.target.clone(),
        from_version: from_version.clone(),
        to_version: to_version.clone(),
        total_ms: 0,
        downtime_ms: 0,
        phases: Vec::new(),
        guards: Vec::new(),
        peers_required: baseline
            .as_ref()
            .map(|b| b.established().into_iter().collect())
            .unwrap_or_default(),
    };

    let restarted_at = Instant::now();
    let failure = match install {
        Err(e) => Some(format!("install failed: {e}")),
        Ok(()) => match plan.backend.restart(runner) {
            Err(e) => Some(e.to_string()),
            Ok(()) => {
                clock.mark("restart");
                match wait_healthy(
                    plan,
                    probe,
                    baseline.as_ref(),
                    to_version.as_deref(),
                    restarted_at,
                )
                .await
                {
                    Err(e) => Some(e),
                    Ok(_) => {
                        clock.mark("health");
                        match run_guards(plan, &snapshots, restarted_at + plan.health_timeout) {
                            Ok(g) => {
                                report.guards = g;
                                None
                            }
                            Err(e) => Some(format!("state not preserved: {e}")),
                        }
                    }
                }
            }
        },
    };

    if let Some(reason) = failure {
        clock.mark("failed");
        let rolled = rollback(
            plan,
            runner,
            probe,
            &backup,
            baseline.as_ref(),
            from_version.as_deref(),
            &snapshots,
        )
        .await;
        report.outcome = match rolled {
            Ok(guards) => {
                report.guards = guards;
                UpgradeOutcome::RolledBack { reason }
            }
            Err(rollback_error) => UpgradeOutcome::RollbackFailed {
                reason,
                rollback_error,
            },
        };
        clock.mark("rollback");
    } else {
        clock.mark("guards");
    }
    report.downtime_ms = restarted_at.elapsed().as_millis();
    report.total_ms = clock.start.elapsed().as_millis();
    report.phases = clock.phases;
    Ok(report)
}

async fn rollback(
    plan: &UpgradePlan,
    runner: &dyn CommandRunner,
    probe: &dyn DaemonProbe,
    backup: &Path,
    baseline: Option<&HealthSnapshot>,
    from_version: Option<&str>,
    snapshots: &[(usize, Vec<u8>)],
) -> Result<Vec<GuardReport>, String> {
    match &plan.source {
        UpgradeSource::Package {
            rollback: Some(prev),
            ..
        } => package_install(runner, prev, true).map_err(|e| e.to_string())?,
        _ => install_binary(backup, &plan.target, plan.trusted_owner).map_err(|e| e.to_string())?,
    }
    let restarted_at = Instant::now();
    plan.backend.restart(runner).map_err(|e| e.to_string())?;
    wait_healthy(plan, probe, baseline, from_version, restarted_at).await?;
    run_guards(plan, snapshots, restarted_at + plan.health_timeout)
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
            }
        }
    }

    #[async_trait]
    impl DaemonProbe for FakeProbe {
        async fn snapshot(&self) -> Result<HealthSnapshot, YipError> {
            let n = self.restarts.load(Ordering::SeqCst);
            let s = if n == 0 {
                self.before.clone()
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
        let target = script(dir.path(), "yipd", "0.2.1");
        let new = script(dir.path(), "yipd-new", "0.3.0");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.2.1", 500, &[("fd00::b", true), ("fd00::c", false)])),
            vec![Some(snap("0.3.0", 0, &[("fd00::b", true)]))],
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
        assert_eq!(report.from_version.as_deref(), Some("0.2.1"));
        assert_eq!(report.to_version.as_deref(), Some("0.3.0"));
        assert_eq!(report.peers_required, vec!["fd00::b".to_string()]);
        assert_eq!(restarts.load(Ordering::SeqCst), 1);
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.3.0"));
        assert!(std::fs::read_to_string(backup_path(&target))
            .unwrap()
            .contains("0.2.1"));
        assert_eq!(report.guards[0].action, GuardAction::Unchanged);
        assert_eq!(report.guards[1].action, GuardAction::Skipped);
        // The lock is released.
        assert!(!sibling(&target, ".yip-upgrade.lock").exists());
        let phases: Vec<_> = report.phases.iter().map(|p| p.phase.as_str()).collect();
        assert_eq!(
            phases,
            ["preflight", "install", "restart", "health", "guards"]
        );
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"result\":\"upgraded\""));
    }

    #[tokio::test]
    async fn unhealthy_upgrade_rolls_back_to_previous_binary() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.2.1");
        let new = script(dir.path(), "yipd-new", "0.3.0");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.2.1", 500, &[("fd00::b", true)])),
            vec![
                // The new daemon never re-establishes the peer.
                Some(snap("0.3.0", 0, &[("fd00::b", false)])),
                // The rolled-back daemon does.
                Some(snap("0.2.1", 0, &[("fd00::b", true)])),
            ],
        );
        let r = runner(&restarts);
        let mut plan = binary_plan(&target, new);
        plan.health_timeout = Duration::from_millis(300);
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
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.2.1"));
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
        let target = script(dir.path(), "yipd", "0.2.1");
        let new = script(dir.path(), "yipd-new", "0.3.0");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(&restarts, Some(snap("0.2.1", 500, &[])), vec![None]);
        let r = runner(&restarts);
        let mut plan = binary_plan(&target, new);
        plan.health_timeout = Duration::from_millis(100);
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
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.2.1"));
    }

    #[tokio::test]
    async fn restart_failure_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.2.1");
        let new = script(dir.path(), "yipd-new", "0.3.0");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.2.1", 9, &[])),
            vec![Some(snap("0.2.1", 0, &[]))],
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
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.2.1"));
    }

    #[tokio::test]
    async fn broken_new_binary_is_refused_before_anything_changes() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.2.1");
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
        let target = script(dir.path(), "yipd", "0.2.1");
        let new = script(dir.path(), "yipd-new", "0.3.0");
        std::fs::write(sibling(&target, ".yip-upgrade.lock"), b"").unwrap();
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
        let target = script(dir.path(), "yipd", "0.2.1");
        let pkg = dir.path().join("yip_0.3.0-1_amd64.deb");
        let old = dir.path().join("yip_0.2.1-1_amd64.deb");
        std::fs::write(&pkg, b"deb").unwrap();
        std::fs::write(&old, b"deb").unwrap();
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.2.1", 50, &[("fd00::b", true)])),
            vec![
                Some(snap("0.2.1", 0, &[("fd00::b", false)])),
                Some(snap("0.2.1", 0, &[("fd00::b", true)])),
            ],
        );
        let r = runner(&restarts);
        let mut plan = UpgradePlan::new(
            ServiceBackend::systemd("yipd"),
            UpgradeSource::Package {
                path: pkg.clone(),
                rollback: Some(old.clone()),
            },
            target.clone(),
        );
        plan.trusted_owner = me(dir.path());
        plan.health_timeout = Duration::from_millis(150);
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
            rollback: Some(dir.path().join("gone.deb")),
        };
        assert!(run_upgrade(&plan, &r, &probe).await.is_err());
        plan.source = UpgradeSource::Package {
            path: dir.path().join("gone.deb"),
            rollback: None,
        };
        assert!(run_upgrade(&plan, &r, &probe).await.is_err());
    }

    #[tokio::test]
    async fn unknown_package_type_rolls_back_from_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.2.1");
        let pkg = dir.path().join("yip.tar.zst");
        std::fs::write(&pkg, b"x").unwrap();
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(
            &restarts,
            Some(snap("0.2.1", 50, &[])),
            vec![Some(snap("0.2.1", 0, &[]))],
        );
        let r = runner(&restarts);
        let mut plan = UpgradePlan::new(
            ServiceBackend::systemd("yipd"),
            UpgradeSource::Package {
                path: pkg,
                rollback: None,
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
        // The mock reports no session state: not established.
        assert!(s.established().is_empty());
        // Nudging sends to the discard port; loopback keeps it local.
        client
            .nudge(&[PeerHealth {
                key: "::1".into(),
                node_addr: Some("::1".into()),
                established: false,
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
                "apk add --allow-untrusted /x/a.apk"
            ]
        );
        let bad = FakeRunner::new(|_, _, _| CmdOutput::failed(1, "dependency problems"));
        let e = package_install(&bad, Path::new("/x/a.deb"), false).unwrap_err();
        assert!(e.to_string().contains("dependency problems"));
    }

    #[test]
    fn health_rules() {
        let base = snap("0.2.1", 100, &[("a", true), ("b", false)]);
        let s = Duration::from_secs(2);
        assert!(health_ok(
            &snap("0.3.0", 1, &[("a", true)]),
            Some(&base),
            Some("0.3.0"),
            s
        )
        .is_ok());
        assert!(health_ok(
            &snap("0.3.0", 1, &[("a", true)]),
            Some(&base),
            Some("0.4.0"),
            s
        )
        .unwrap_err()
        .contains("expected 0.4.0"));
        assert!(
            health_ok(&snap("0.3.0", 100, &[("a", true)]), Some(&base), None, s)
                .unwrap_err()
                .contains("old process")
        );
        assert!(
            health_ok(&snap("0.3.0", 1, &[("a", false)]), Some(&base), None, s)
                .unwrap_err()
                .contains("not re-established")
        );
        let mut down = snap("0.3.0", 1, &[]);
        down.ok = false;
        assert!(health_ok(&down, None, None, s).is_err());
        assert!(health_ok(&snap("x", 1, &[]), None, None, s).is_ok());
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
        assert_eq!(parse_version("yipd 0.3.0\n").as_deref(), Some("0.3.0"));
        assert_eq!(parse_version("0.3.0").as_deref(), Some("0.3.0"));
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
                ("dns", _) => {
                    s.0 = args[2..].iter().map(|x| x.to_string()).collect();
                    CmdOutput::ok("")
                }
                ("domain", _) => {
                    s.1 = args[2..].iter().map(|x| x.to_string()).collect();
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
        let target = script(dir.path(), "yipd", "0.2.1");
        let new = script(dir.path(), "yipd-new", "0.3.0");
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
            Some(snap("0.2.1", 50, &[])),
            vec![Some(snap("0.3.0", 0, &[])), Some(snap("0.2.1", 0, &[]))],
        );
        let report = run_upgrade(&plan, &r, &probe).await.unwrap();
        match report.outcome {
            UpgradeOutcome::RolledBack { reason } => {
                assert!(reason.contains("state not preserved"), "{reason}")
            }
            o => panic!("{o:?}"),
        }
        assert_eq!(report.guards[0].action, GuardAction::Unchanged);
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.2.1"));
    }

    #[test]
    fn secure_replace_refuses_untrusted_directories() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let owner = me(dir.path());
        let p = dir.path().join("f");
        let meta = FileMeta {
            mode: 0o600,
            owner: None,
        };
        // Someone else's directory.
        let e = secure_replace(&p, b"x", meta, owner.wrapping_add(1)).unwrap_err();
        assert!(e.to_string().contains("owned by uid"), "{e}");
        // Group/world-writable directory.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = secure_replace(&p, b"x", meta, owner).unwrap_err();
        assert!(e.to_string().contains("world-writable"), "{e}");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        secure_replace(&p, b"x", meta, owner).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"x");
        assert!(check_dir_trusted(&dir.path().join("nope"), owner).is_err());
        assert!(check_dir_trusted(&p, owner).is_err());
    }

    #[test]
    fn temp_files_never_follow_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, b"precious").unwrap();
        // A pre-planted symlink at the temp path is refused, not followed.
        let link = dir.path().join(".planted.tmp");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(open_new_private(&link).is_err());
        // A dangling symlink too (O_EXCL|O_NOFOLLOW: no create through it).
        let dangling = dir.path().join(".dangling.tmp");
        std::os::unix::fs::symlink(dir.path().join("created-through-link"), &dangling).unwrap();
        assert!(open_new_private(&dangling).is_err());
        assert!(!dir.path().join("created-through-link").exists());
        assert_eq!(std::fs::read(&outside).unwrap(), b"precious");

        // A symlink at the destination is replaced, its target untouched.
        let dest = dir.path().join("profiles.json");
        std::os::unix::fs::symlink(&outside, &dest).unwrap();
        let meta = FileMeta {
            mode: 0o600,
            owner: None,
        };
        secure_replace(&dest, b"restored", meta, me(dir.path())).unwrap();
        assert_eq!(std::fs::read(&outside).unwrap(), b"precious");
        assert!(std::fs::symlink_metadata(&dest).unwrap().is_file());
        assert_eq!(std::fs::read(&dest).unwrap(), b"restored");
        // No temp files are left behind.
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".yip-"))
            .collect();
        assert!(left.is_empty());
    }

    #[test]
    fn modes_are_never_wider_than_final() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let fresh = dir.path().join(".fresh");
        let f = open_new_private(&fresh).unwrap();
        let created = f.metadata().unwrap().mode() & 0o7777;
        assert_eq!(created, 0o600);
        drop(f);
        for final_mode in [0o600, 0o640, 0o644, 0o700, 0o755] {
            // The temp file starts owner-only: no bit outside the final mode.
            assert_eq!(created & !final_mode, 0, "{final_mode:o}");
            let p = dir.path().join(format!("f{final_mode:o}"));
            let m = std::fs::metadata(dir.path()).unwrap();
            let meta = FileMeta {
                mode: final_mode,
                owner: Some((m.uid(), m.gid())),
            };
            secure_replace(&p, b"data", meta, me(dir.path())).unwrap();
            let got = std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777;
            assert_eq!(got, final_mode);
            assert_eq!(FileMeta::of(&p).unwrap().mode, final_mode);
        }
        // A restore keeps the file's own mode (0600 config stays 0600).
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
        assert!(FileMeta::of(&dir.path().join("none")).is_none());
        assert_eq!(FileGuard::new("/x").trusted_owner, TRUSTED_DIR_OWNER);
    }

    #[tokio::test]
    async fn upgrade_refuses_an_untrusted_target_directory() {
        let dir = tempfile::tempdir().unwrap();
        let target = script(dir.path(), "yipd", "0.2.1");
        let new = script(dir.path(), "yipd-new", "0.3.0");
        let restarts = Arc::new(AtomicUsize::new(0));
        let probe = FakeProbe::new(&restarts, None, vec![None]);
        let mut plan = binary_plan(&target, new);
        plan.trusted_owner = me(dir.path()).wrapping_add(1);
        let e = run_upgrade(&plan, &runner(&restarts), &probe)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("refusing to write"), "{e}");
        assert_eq!(restarts.load(Ordering::SeqCst), 0);
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.2.1"));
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

        let target = script(dir.path(), "yipd", "0.2.1");
        let new = script(dir.path(), "yipd-new", "0.3.0");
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
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.2.1"));

        // With the service down there is no baseline to keep; after the
        // restart the untrusted socket still never counts as healthy.
        let stopped = runner_with(
            restarts.clone(),
            Box::new(|prog, args| {
                (prog == "systemctl" && args[0] == "is-active")
                    .then(|| CmdOutput::failed(3, "inactive"))
            }),
        );
        let mut plan = plan;
        plan.health_timeout = Duration::from_millis(200);
        let report = run_upgrade(&plan, &stopped, &client).await.unwrap();
        assert!(!report.succeeded(), "{report:?}");
        assert!(std::fs::read_to_string(&target).unwrap().contains("0.2.1"));
    }
}
