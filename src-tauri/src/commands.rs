use crate::mobile::MobileVpnBridge;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use tauri::State;
use yip_core::audit::{
    AuditEventType, AuditLevel, AuditLogEntry, CryptoAuditStore, WiresharkDissectorExporter,
};
use yip_core::control::{DaemonLink, LinkOptions, LinkUpdate, FIRST_PERMISSION_GRACE_ATTEMPTS};
use yip_core::dns::{DnsResolutionResult, MagicDnsConfig};
use yip_core::ipc::{
    DaemonCertRenew, DaemonCertStatus, DaemonSplitTunnelStatus, DaemonStatus, IpcClient,
    IpcFailure, IpcOutcome, PeerCryptoStatus, PeerInfo,
};
use yip_core::key_backup::{
    backup_text_hash, current_backup_status, display_safe, extra_secrets, key_fingerprint,
    open_key_backup, open_key_backup_detailed, profile_differences, profile_hash,
    seal_profile_keys, similar_profiles, trust_settings, SealedKeyBackup,
};
use yip_core::mnemonic::{
    create_backup_quiz, generate_node_mnemonic_full, validate_mnemonic_phrase, verify_quiz_answers,
    BackupQuiz, ExistingProfileInfo, KeyBackupFile, KeyBackupPreview, MnemonicBackupStatus,
    MnemonicGenerationResult, MnemonicValidationResult, NodeRestoreResult,
};
use yip_core::nat::NatTraversalReport;
use yip_core::profile::{
    DaitaConfig, FecConfig, Profile, ProfileStore, SplitMode, SplitTunnelConfig,
};
use yip_core::storage::SecretStore;
use yip_core::telemetry::{
    build_mesh_topology, simulate_fec_recovery, FecSimulationResult, MeshTopologyGraph,
    TelemetryEngine, TelemetrySnapshot,
};
use yip_core::tunnel::{TunnelState, TunnelStateMachine};
use zeroize::Zeroizing;

/// Real RFC 5389 binding probe of the server the user named (#110).
fn probe_stun_server(stun_server: Option<&str>) -> Result<NatTraversalReport, String> {
    let server = stun_server
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Enter a STUN server (host:port) to probe".to_string())?;
    yip_core::nat::probe_stun(server, std::time::Duration::from_secs(3)).map_err(|e| e.to_string())
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct DaitaShapingResult {
    pub raw_len: usize,
    pub padded_len: usize,
    pub padding_bytes: usize,
    pub bucket: usize,
    pub overhead_pct: f64,
}

/// Which secrets a profile holds, for the UI: presence only, never values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileSecrets {
    pub local_private_key: bool,
    pub member_signing_key: bool,
    pub obfuscation_key: bool,
    pub control_ticket: bool,
    pub control_signing_key: bool,
}

/// A profile as the web view gets it: every setting, no secret values.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ProfileForUi {
    #[serde(flatten)]
    pub profile: Profile,
    pub secrets: ProfileSecrets,
}

/// `p` without its secrets, and which of them it holds.
pub fn profile_for_ui(p: &Profile) -> ProfileForUi {
    let secrets = ProfileSecrets {
        local_private_key: p.local_private_hex.is_some(),
        member_signing_key: p.member_sign_private_hex.is_some(),
        obfuscation_key: p.obf_psk_hex.is_some(),
        control_ticket: p.control_ticket.is_some(),
        control_signing_key: p.control_sign_private_hex.is_some(),
    };
    let mut profile = p.clone();
    for secret in [
        &mut profile.local_private_hex,
        &mut profile.local_pq_seed_hex,
        &mut profile.member_sign_private_hex,
        &mut profile.obf_psk_hex,
        &mut profile.control_ticket,
        &mut profile.control_sign_private_hex,
    ] {
        if let Some(mut value) = secret.take() {
            zeroize::Zeroize::zeroize(&mut value);
        }
    }
    ProfileForUi { profile, secrets }
}

/// The web view never holds secrets, so a profile it sends back keeps the
/// stored ones (none for a new profile), and the stored backup status.
fn keep_stored_secrets(incoming: &mut Profile, stored: Option<&Profile>) {
    incoming.local_private_hex = stored.and_then(|p| p.local_private_hex.clone());
    incoming.local_pq_seed_hex = stored.and_then(|p| p.local_pq_seed_hex.clone());
    incoming.member_sign_private_hex = stored.and_then(|p| p.member_sign_private_hex.clone());
    incoming.obf_psk_hex = stored.and_then(|p| p.obf_psk_hex.clone());
    incoming.control_ticket = stored.and_then(|p| p.control_ticket.clone());
    incoming.control_sign_private_hex = stored.and_then(|p| p.control_sign_private_hex.clone());
    incoming.mnemonic_backup = stored.and_then(|p| p.mnemonic_backup.clone());
}

/// How a restore would change the profile that already has the backup's id.
fn existing_info(existing: &Profile, backup: &Profile, backup_fp: &str) -> ExistingProfileInfo {
    yip_core::key_backup::existing_profile_info(existing, backup, backup_fp)
}

/// What importing a network ticket would add, shown before anything is
/// saved. Text from the ticket is display-safe (escaped).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct TicketImportPreview {
    pub profile_name: String,
    pub network_id: String,
    pub route_mode: String,
    /// True when the ticket carries this node's private keys. (No key
    /// fingerprint: it covers the profile id, which is assigned on import.)
    pub has_keys: bool,
    /// Every setting that differs from a fresh profile for this network,
    /// as the profile will hold it (escaped and capped, as in #113).
    pub settings: Vec<yip_core::mnemonic::ProfileSetting>,
    /// Settings beyond what a ticket normally carries (exit gateway,
    /// control URL, relays, DNS, split rules, ...): each needs confirming.
    pub unusual_settings: Vec<String>,
    /// Profiles with the same name or network ID: importing adds another.
    pub similar_profiles: Vec<yip_core::mnemonic::SimilarProfile>,
    /// Hash of the exact ticket text: the import must present it.
    pub ticket_hash: String,
    /// True when the import needs the user's explicit confirmation.
    pub needs_confirmation: bool,
}

/// Parse a ticket into a profile, keeping every credential it carries, and
/// check it as a restored profile is checked.
fn profile_from_ticket(ticket: &str) -> Result<Profile, String> {
    let json = yip_core::mobile::parse_mobile_ticket(ticket)?;
    let mut profile: Profile = serde_json::from_str(&json).map_err(|e| e.to_string())?;
    // A fresh random id: never one derived from the name and network (which
    // an existing profile may have) or taken from a pasted profile JSON.
    // Adding refuses an existing id anyway, so an import never replaces.
    profile.id = yip_core::profile::random_profile_id().map_err(|e| e.to_string())?;
    profile.mnemonic_backup = None;
    profile.validate_settings().map_err(|e| {
        format!(
            "The ticket's settings are invalid: {}",
            display_safe(&e.to_string())
        )
    })?;
    // Keys that are present must be usable: a malformed key is refused now,
    // not when the profile is backed up or used.
    if profile.local_private_hex.is_some() {
        key_fingerprint(&profile).map_err(|e| format!("The ticket's keys are invalid: {e}"))?;
    }
    Ok(profile)
}

/// How yipd's split rules differ from the active profile's (display-safe).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SplitDrift {
    pub profile_id: String,
    /// Set when yipd could not say what rules it holds (an error, a
    /// timeout or an unknown command); the yipd fields are empty then.
    pub unreadable: Option<String>,
    pub yipd_enabled: bool,
    pub yipd_mode: String,
    pub yipd_cidrs: Vec<String>,
    pub profile_enabled: bool,
    pub profile_mode: String,
    pub profile_cidrs: Vec<String>,
    /// The app is disconnected from yipd, and yipd (which keeps running)
    /// still applies these split rules: shown so they are not forgotten.
    #[serde(default)]
    pub after_disconnect: bool,
}

/// Why a split push failed.
#[derive(Debug, Clone)]
pub enum PushFailure {
    /// The rules are invalid: nothing was sent.
    Invalid(String),
    /// The request failed, with what is known about its outcome.
    Ipc(IpcFailure),
}

impl std::fmt::Display for PushFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PushFailure::Invalid(e) => f.write_str(e),
            PushFailure::Ipc(e) => e.fmt(f),
        }
    }
}

/// What a resync after a gap (or a retry of one) did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResyncOutcome {
    /// Skipped: no profile active, or no split settings and no warning.
    NotNeeded,
    /// yipd's rules match the profile's: nothing sent, warning cleared.
    InSync,
    /// yipd's split tunnel was off: the profile's rules were pushed.
    Pushed(Result<SplitTunnelConfig, String>),
    /// yipd runs other rules: left alone, warning set.
    AskUser,
    /// yipd's rules could not be read: left alone, warning set. `retry` is
    /// false for an unknown command, which asking again will not change.
    Unknown { retry: bool },
    /// A retry stopped, or the check was skipped: the profile changed, a
    /// gap or an explicit push came, yipd stopped answering, or the user
    /// disconnected.
    Stopped,
}

impl ResyncOutcome {
    /// The warning or yipd's rules may have changed: refresh the tray.
    pub fn changed_state(&self) -> bool {
        !matches!(self, ResyncOutcome::NotNeeded | ResyncOutcome::Stopped)
    }
}

/// What to do with the split rules when yipd is back after a gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapAction {
    /// yipd already holds the profile's rules, or the profile has none.
    Nothing,
    /// yipd's split tunnel is off (a restarted yipd): push the profile's.
    Push,
    /// yipd holds other rules, or could not say which: show it, let the
    /// user choose.
    AskUser,
}

fn split_mode_name(mode: SplitMode) -> &'static str {
    match mode {
        SplitMode::Exclude => "exclude",
        SplitMode::Include => "include",
    }
}

/// yipd enforces enabled, mode and CIDRs (not domains or apps). Two
/// disabled configs match whatever they list.
pub fn split_matches(yipd: &DaemonSplitTunnelStatus, profile: &SplitTunnelConfig) -> bool {
    if !yipd.enabled && !profile.enabled {
        return true;
    }
    let mut a: Vec<&str> = yipd.cidrs.iter().map(|c| c.trim()).collect();
    let mut b: Vec<&str> = profile.cidrs.iter().map(|c| c.trim()).collect();
    a.sort_unstable();
    b.sort_unstable();
    yipd.enabled == profile.enabled
        && yipd
            .mode
            .trim()
            .eq_ignore_ascii_case(split_mode_name(profile.mode))
        && a == b
}

/// The decision after a gap: `profile` is the active profile's split
/// settings (`None`: it has none).
pub fn gap_action(
    profile: Option<&SplitTunnelConfig>,
    yipd: &DaemonSplitTunnelStatus,
) -> GapAction {
    let Some(profile) = profile else {
        return GapAction::Nothing;
    };
    if split_matches(yipd, profile) {
        GapAction::Nothing
    } else if !yipd.enabled {
        GapAction::Push
    } else {
        GapAction::AskUser
    }
}

/// Tracks whether yipd has been seen since the last gap, so the split
/// rules are checked once each time it comes back: the first telemetry
/// frame of a subscription, or, for a yipd without `subscribe`, the first
/// status that answers.
#[derive(Debug, Default)]
pub struct YipdGapTracker {
    seen: bool,
}

impl YipdGapTracker {
    /// yipd answered. True the first time after a gap (or at start).
    pub fn yipd_seen(&mut self) -> bool {
        !std::mem::replace(&mut self.seen, true)
    }

    /// The stream ended or yipd did not answer: it may restart, and a
    /// restart, however quick, loses its split rules.
    pub fn gap(&mut self) {
        self.seen = false;
    }
}

/// yipd joins the network its own yipd.conf names: it has no command that
/// takes a profile's keys, certificate or endpoint (#115), so selecting a
/// profile for another network does not move yipd. Returns the warning to
/// show when yipd reports a different network than the profile's. An
/// absent or empty id on either side is unknown, not different: yipd
/// without CA membership reports an empty network id.
pub fn yipd_network_mismatch(
    yipd_network: Option<&str>,
    profile_network: Option<&str>,
) -> Option<String> {
    let yipd = yipd_network.map(str::trim).filter(|id| !id.is_empty())?;
    let profile = profile_network.map(str::trim).filter(|id| !id.is_empty())?;
    if yipd.trim().eq_ignore_ascii_case(profile.trim()) {
        return None;
    }
    Some(format!(
        "yipd stays on network {}: it has no command that takes this profile's keys, so it joins the network its own yipd.conf names, not {}",
        display_safe(yipd),
        display_safe(profile)
    ))
}

/// Fields a ticket normally carries; any other non-default setting in an
/// import needs the user's confirmation.
const TICKET_FIELDS: &[&str] = &[
    "endpoint",
    "assigned_ip",
    "ca_root_pubkey",
    "roots",
    "member_cert",
    "private keys or tickets",
];

/// The settings of an imported profile that differ from a fresh profile
/// for the same network, and which of them are unusual for a ticket.
fn ticket_settings(profile: &Profile) -> (Vec<yip_core::mnemonic::ProfileSetting>, Vec<String>) {
    let mut baseline = Profile::new(
        profile.name.clone(),
        profile.network_id.clone(),
        profile.route_mode,
    );
    baseline.id = profile.id.clone();
    let diffs = profile_differences(&baseline, profile);
    let unusual = diffs
        .iter()
        .filter(|d| !TICKET_FIELDS.contains(&d.field.as_str()))
        .map(|d| d.field.clone())
        .collect();
    let settings = diffs
        .into_iter()
        .map(|d| {
            let secret = d.field == "private keys or tickets";
            yip_core::mnemonic::ProfileSetting {
                value: if secret {
                    "present (not shown)".into()
                } else {
                    d.backup
                },
                full_value: if secret { None } else { d.full_backup },
                field: d.field,
            }
        })
        .collect();
    (settings, unusual)
}

/// What yipd does with an applied split config. yipd drops what its rules
/// call "bypass" (femboyisp/yip#559): the listed CIDRs in Exclude mode,
/// everything else in Include mode. Domains and apps are never enforced.
pub fn split_effect_message(config: &SplitTunnelConfig) -> String {
    if !config.enabled {
        return "Applied by yipd: split tunnel off, no split rules are enforced".into();
    }
    let effect = match config.mode {
        SplitMode::Exclude => "traffic to these CIDRs is blocked",
        SplitMode::Include => "all traffic outside these CIDRs is blocked",
    };
    format!("Applied by yipd: {effect} (yip#559); domain and app rules are saved only")
}

/// Outcome of saving a split-tunnel policy: whether yipd applied it, and
/// the UI view of the profile.
#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct SplitTunnelUpdate {
    pub profile: ProfileForUi,
    pub applied: bool,
    pub message: String,
}

/// The node certificate as yipd reports it. The desktop app has no CA of its
/// own: when yipd cannot be asked, `available` is false and `error` says why.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct CertificateInfo {
    pub available: bool,
    pub error: Option<String>,
    pub status: Option<DaemonCertStatus>,
    /// Elapsed share of the certificate's lifetime, 0-100.
    pub renewal_progress: f64,
    pub is_due_for_renewal: bool,
    pub is_expired: bool,
}

impl CertificateInfo {
    fn unavailable(error: String) -> Self {
        Self {
            available: false,
            error: Some(error),
            status: None,
            renewal_progress: 0.0,
            is_due_for_renewal: false,
            is_expired: false,
        }
    }

    fn from_status(status: DaemonCertStatus) -> Self {
        let total = status.not_after.saturating_sub(status.not_before);
        let elapsed = total.saturating_sub(status.ttl_remaining_secs);
        let renewal_progress = if total > 0 {
            (elapsed as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
        } else {
            100.0
        };
        let is_expired = status.ttl_remaining_secs == 0;
        let is_due_for_renewal = !is_expired && elapsed >= status.renewal_threshold_secs;
        Self {
            available: true,
            error: None,
            status: Some(status),
            renewal_progress,
            is_due_for_renewal,
            is_expired,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct TrayPreferences {
    pub close_to_tray: bool,
    pub start_minimized: bool,
    pub show_latency: bool,
}

impl Default for TrayPreferences {
    fn default() -> Self {
        Self {
            close_to_tray: true,
            start_minimized: false,
            show_latency: true,
        }
    }
}

pub struct AppState {
    pub client: IpcClient,
    pub profiles: Mutex<ProfileStore>,
    pub telemetry: Mutex<TelemetryEngine>,
    pub keyring: Arc<dyn SecretStore>,
    pub tray_prefs: Mutex<TrayPreferences>,
    pub audit_store: Mutex<CryptoAuditStore>,
    pub mobile_bridge: Arc<MobileVpnBridge>,
    pub last_nat_report: Mutex<Option<NatTraversalReport>>,
    /// Held across each split-rule push so pushes reach yipd one at a time,
    /// each with the rules of the profile active when it ran.
    split_push_lock: tokio::sync::Mutex<()>,
    /// Why yipd is not applying the active profile's split rules, if it is
    /// not. Shown on the split card and in the tray.
    /// The last split-push problem, with the profile it was about (`None`
    /// when no profile was active), so it is never shown next to another
    /// profile's rules.
    split_warning: Mutex<Option<(Option<String>, String)>>,
    /// Set when the selected profile is for another network than the one
    /// yipd runs (#115).
    network_warning: Mutex<Option<String>>,
    /// The last tray action that failed, until the window has shown it.
    tray_error: Mutex<Option<String>>,
    /// Bumped by every explicit split push and every yipd gap: a retry of
    /// an unreadable split state stops when it changes.
    split_epoch: std::sync::atomic::AtomicU64,
    /// The peers of the last `list_peers` reply, by node address: the
    /// names the telemetry stream does not carry.
    peer_names: Mutex<PeerNames>,
    /// The desktop's tunnel state: the app's link to yipd (see
    /// [`DaemonLink`]). Mobile keeps its own in the engine.
    pub tunnel: TunnelStateMachine,
    link: Mutex<Option<RunningLink>>,
    link_sink: Mutex<Option<LinkSink>>,
    /// Desktop: the user disconnected (detached from yipd) and has not
    /// connected since. Warnings about that connection are hidden then.
    disconnected: std::sync::atomic::AtomicBool,
    /// Desktop: counts Connects and Disconnects. Changed together with
    /// `disconnected`, under the `link` lock. A Connect remembers the value
    /// its attach set and goes on only while it is unchanged, so a
    /// Disconnect (or a newer Connect) while it waits for yipd wins.
    connection: std::sync::atomic::AtomicU64,
}

/// Receives each status and telemetry frame the yipd link reads.
pub type LinkSink = Arc<dyn Fn(LinkUpdate) + Send + Sync>;

/// A running [`DaemonLink`]: how to stop it, and its task.
struct RunningLink {
    stop: tokio::sync::watch::Sender<bool>,
    task: tauri::async_runtime::JoinHandle<()>,
}

/// Peers by node address, for their names.
pub type PeerNames = std::collections::HashMap<String, PeerInfo>;

impl AppState {
    pub fn new(
        client: IpcClient,
        profiles: ProfileStore,
        telemetry: TelemetryEngine,
        keyring: Arc<dyn SecretStore>,
    ) -> Self {
        // Starts empty: only events this app records are shown.
        let audit_store = CryptoAuditStore::new(1000);

        let is_mobile = cfg!(any(target_os = "android", target_os = "ios"));
        let mobile_bridge = Arc::new(MobileVpnBridge::new(is_mobile));

        Self {
            client,
            profiles: Mutex::new(profiles),
            telemetry: Mutex::new(telemetry),
            keyring,
            tray_prefs: Mutex::new(TrayPreferences::default()),
            audit_store: Mutex::new(audit_store),
            mobile_bridge,
            last_nat_report: Mutex::new(None),
            split_push_lock: tokio::sync::Mutex::new(()),
            split_warning: Mutex::new(None),
            network_warning: Mutex::new(None),
            tray_error: Mutex::new(None),
            split_epoch: std::sync::atomic::AtomicU64::new(0),
            peer_names: Mutex::new(PeerNames::new()),
            tunnel: TunnelStateMachine::new(),
            link: Mutex::new(None),
            link_sink: Mutex::new(None),
            disconnected: std::sync::atomic::AtomicBool::new(false),
            connection: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Where the yipd link sends status and telemetry frames.
    pub fn set_link_sink(&self, sink: LinkSink) {
        if let Ok(mut s) = self.link_sink.lock() {
            *s = Some(sink);
        }
    }

    /// The tunnel state the UI shows.
    pub fn tunnel_state(&self) -> TunnelState {
        if self.mobile_bridge.is_mobile() {
            return match self.mobile_bridge.get_mobile_status() {
                Ok(s) if s.connected => TunnelState::Connected,
                _ => TunnelState::Disconnected,
            };
        }
        self.tunnel.state()
    }

    /// Desktop: start watching yipd over its control socket, unless a link
    /// is already up or trying. Progress and failures (not running, not in
    /// the `yip` group, ...) arrive as tunnel states. Returns this
    /// connection's number (see [`Self::is_current_connection`]).
    pub fn attach_daemon(&self) -> u64 {
        use std::sync::atomic::Ordering::SeqCst;
        if self.mobile_bridge.is_mobile() {
            return self.connection.load(SeqCst);
        }
        let Ok(mut slot) = self.link.lock() else {
            return self.connection.load(SeqCst);
        };
        self.disconnected.store(false, SeqCst);
        let connection = self.connection.fetch_add(1, SeqCst) + 1;
        self.attach_locked(&mut slot);
        connection
    }

    fn attach_locked(&self, slot: &mut Option<RunningLink>) {
        // Everything below happens under the slot lock, so two attaches (or
        // an attach and a detach) cannot interleave.
        if self.tunnel.state().is_active() {
            return; // a live link is already up or trying
        }
        if let Some(old) = slot.take() {
            // Finished (Error) or stopped: make sure it can no longer touch
            // the state machine, and start from Disconnected.
            old.task.abort();
            self.tunnel.disconnect();
        }
        // Connecting is entered here, synchronously, so the state never
        // says Connecting without a task behind it.
        // The lease keeps an old link that is still winding down (abort
        // does not wait for a task in the middle of a poll) from moving the
        // state after this attempt has started.
        let Ok(lease) = self.tunnel.begin_attempt() else {
            return;
        };
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let link = DaemonLink::new(
            self.client.control_client(),
            self.tunnel.clone(),
            LinkOptions::default(),
        );
        let sink = self.link_sink.lock().ok().and_then(|s| s.clone());
        let task = tauri::async_runtime::spawn(async move {
            let _ = link
                .run_started(lease, stop_rx, move |update| {
                    if let Some(sink) = &sink {
                        sink(update);
                    }
                })
                .await;
        });
        *slot = Some(RunningLink { stop, task });
    }

    /// Desktop: the user disconnected; stop watching yipd. The tunnel keeps
    /// running under yipd. The `disconnected` flag and the connection count
    /// change under the `link` lock, like in [`Self::attach_daemon`], so
    /// the two never interleave.
    pub fn detach_daemon(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        let Ok(mut slot) = self.link.lock() else {
            self.disconnected.store(true, SeqCst);
            self.connection.fetch_add(1, SeqCst);
            self.tunnel.disconnect();
            return;
        };
        self.disconnected.store(true, SeqCst);
        self.connection.fetch_add(1, SeqCst);
        if let Some(running) = slot.take() {
            let _ = running.stop.send(true);
            running.task.abort();
        }
        self.tunnel.disconnect();
    }

    /// Why the selected profile is not the network yipd runs, if it is not.
    pub fn network_warning(&self) -> Option<String> {
        self.network_warning.lock().ok().and_then(|w| w.clone())
    }

    /// The peers of the last `list_peers` reply, by node address.
    pub fn peer_names(&self) -> PeerNames {
        self.peer_names
            .lock()
            .map(|names| names.clone())
            .unwrap_or_default()
    }

    /// Why yipd is not applying the active profile's split rules, if so.
    pub fn split_warning(&self) -> Option<String> {
        self.split_warning_for_ui().map(|w| w.message)
    }

    /// The warning with the profile it is about, for the window to compare
    /// with the profile it shows.
    pub fn split_warning_for_ui(&self) -> Option<SplitPushWarning> {
        if self.is_disconnected() {
            return None; // about the connection that ended
        }
        let active = self.active_profile_id();
        self.split_warning
            .lock()
            .ok()
            .and_then(|w| w.clone())
            .filter(|(about, _)| *about == active)
            .map(|(profile_id, message)| SplitPushWarning {
                profile_id,
                message,
            })
    }

    /// Records (or clears) the split-push outcome for profile `about`.
    fn set_split_warning(&self, about: Option<String>, warning: Option<String>) {
        if let Ok(mut w) = self.split_warning.lock() {
            *w = warning.map(|msg| (about, msg));
        }
    }

    /// Desktop: the user disconnected and has not connected since.
    pub fn is_disconnected(&self) -> bool {
        self.disconnected.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether no Disconnect or other Connect came after the attach that
    /// returned `connection`.
    pub fn is_current_connection(&self, connection: u64) -> bool {
        self.connection.load(std::sync::atomic::Ordering::SeqCst) == connection
    }

    /// The active profile's id, if any.
    pub fn active_profile_id(&self) -> Option<String> {
        self.profiles
            .lock()
            .ok()
            .and_then(|s| s.get_active().map(|p| p.id.clone()))
    }

    /// Delete a profile; if it was the active one, clear its split rules
    /// from yipd (a refusal is kept in `split_warning`).
    pub async fn delete_profile_synced(&self, profile_id: &str) -> Result<bool, String> {
        let was_active = self.is_active_profile(profile_id);
        let removed = self.delete_profile_inner(profile_id)?;
        if was_active && !self.mobile_bridge.is_mobile() {
            let _ = self.sync_split_to_active().await;
        }
        Ok(removed)
    }

    /// After a profile was replaced (restored from a backup): if it is the
    /// active one, push its split rules, which may have changed.
    pub async fn resync_if_active(&self, profile_id: &str) {
        if self.is_active_profile(profile_id) && !self.mobile_bridge.is_mobile() {
            let _ = self.sync_split_to_active().await;
        }
    }

    pub fn is_active_profile(&self, profile_id: &str) -> bool {
        self.profiles
            .lock()
            .ok()
            .is_some_and(|s| s.get_active().is_some_and(|a| a.id == profile_id))
    }

    /// Push the active profile's split rules to yipd ("off" if no profile
    /// is active or it has none). yipd's rules are global, so this runs on
    /// every switch, delete and restore of the active profile. Pushes are
    /// serialised and each reads the active profile only once it holds the
    /// lock, so quick switches cannot land out of order. If yipd explicitly
    /// refuses the rules, "off" is pushed instead so the previous network's
    /// rules do not linger (see [`Self::sync_split_locked`] for the other
    /// failures); the outcome is kept for the split card and the tray.
    /// Returns the config yipd now applies. Desktop only.
    pub async fn sync_split_to_active(&self) -> Result<SplitTunnelConfig, String> {
        // An explicit push (connect, rule edit, the split card's button):
        // any retry of an unreadable state stops.
        self.split_epoch
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _turn = self.split_push_lock.lock().await;
        let active = self.active_profile_id();
        self.sync_split_locked(active.as_deref()).await
    }

    /// [`Self::sync_split_to_active`] for a Connect: nothing is pushed if a
    /// Disconnect (or a newer Connect) came after it, checked under
    /// `split_push_lock` right before the push.
    async fn sync_split_for_connection(&self, connection: u64) -> Result<(), String> {
        self.split_epoch
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _turn = self.split_push_lock.lock().await;
        if !self.is_current_connection(connection) {
            return Ok(());
        }
        let active = self.active_profile_id();
        self.sync_split_locked(active.as_deref()).await.map(|_| ())
    }

    /// [`Self::sync_split_to_active`] for a caller that holds
    /// `split_push_lock` and decided for the profile `expected`: if the
    /// active profile changed since, nothing is sent (its own push follows).
    ///
    /// "Off" is pushed only when yipd explicitly refused the rules. After a
    /// timeout or a dropped connection, yipd may have applied them: its
    /// rules are read back, and if that fails too, yipd is left alone and
    /// the warning says its state is unknown.
    async fn sync_split_locked(&self, expected: Option<&str>) -> Result<SplitTunnelConfig, String> {
        let (about, config) = {
            let store = self.profiles.lock().map_err(|e| e.to_string())?;
            let active = store.get_active();
            (
                active.map(|p| p.id.clone()),
                active
                    .and_then(|p| p.split_tunnel.clone())
                    .unwrap_or_default(),
            )
        };
        if about.as_deref() != expected {
            return Err("The active profile changed meanwhile: its own split push follows".into());
        }
        let result = match self.push_split_to_yipd(&config).await {
            Ok(()) => Ok(config),
            Err(PushFailure::Invalid(e)) => Err(format!(
                "this network's split rules are invalid and were not sent ({}); yipd keeps the rules it had, which may be the previous network's: fix this profile's split rules",
                display_safe(&e)
            )),
            Err(PushFailure::Ipc(f)) => match f.outcome {
                IpcOutcome::Refused { .. } if self.is_disconnected() => Err(format!(
                    "yipd refused this network's split rules ({f}); disconnected meanwhile, so yipd was left as it is"
                )),
                IpcOutcome::Refused { .. } => {
                    let off = SplitTunnelConfig::default();
                    Err(match self.push_split_to_yipd(&off).await {
                        Ok(()) => format!(
                            "yipd refused this network's split rules ({f}); split tunnel was turned off in yipd instead, so no split rules are enforced and traffic they blocked now flows"
                        ),
                        Err(off_err) => format!(
                            "yipd refused this network's split rules ({f}), and turning split tunnel off failed too ({off_err}): yipd may still apply the previous network's rules"
                        ),
                    })
                }
                IpcOutcome::NotSent => Err(format!(
                    "yipd could not be reached ({f}), so this network's split rules were not applied"
                )),
                IpcOutcome::TimedOut | IpcOutcome::Unknown => {
                    match self.client.get_split_tunnel_detailed().await {
                        Ok(yipd) if split_matches(&yipd, &config) => {
                            self.record_enforced(&config);
                            Ok(config)
                        }
                        Ok(_) => Err(format!(
                            "yipd did not confirm this network's split rules ({f}) and runs other rules; they were left as they are"
                        )),
                        Err(read) => Err(format!(
                            "yipd did not confirm this network's split rules ({f}), and reading them back failed ({read}): the split state in yipd is unknown and was left as it is"
                        )),
                    }
                }
            },
        };
        self.set_split_warning(about, result.as_ref().err().cloned());
        result
    }

    /// yipd is back after a gap (its stream ended, or the app just
    /// started): yipd keeps split rules in memory only, so a restarted yipd
    /// holds none. yipd's rules are compared with the active profile's
    /// first (see [`gap_action`]), all under `split_push_lock`:
    /// - they match: nothing is sent, and a split warning is cleared;
    /// - yipd's are off (a restarted yipd): the profile's are pushed;
    /// - yipd's differ (set with the CLI, say): left alone, and the warning
    ///   says so, so the tray shows it too;
    /// - yipd cannot say (an error, a timeout): left alone, warned, and
    ///   [`Self::retry_unknown_split`] tries again; an unknown command is
    ///   not retried.
    ///
    /// Skipped when the active profile has no split settings and no warning
    /// is shown: there is nothing to apply and nothing to clear. A warning
    /// never leads to overwriting different rules.
    pub async fn resync_split_after_gap(&self) -> ResyncOutcome {
        let _turn = self.split_push_lock.lock().await;
        self.resync_locked().await
    }

    async fn resync_locked(&self) -> ResyncOutcome {
        // Disconnect sets the flag before it waits for `split_push_lock`,
        // which every caller holds here: a check that started before the
        // disconnect cannot push or warn after it.
        if self.is_disconnected() {
            return ResyncOutcome::Stopped;
        }
        let Some((id, own)) = self.profiles.lock().ok().and_then(|s| {
            s.get_active()
                .map(|p| (p.id.clone(), p.split_tunnel.clone()))
        }) else {
            return ResyncOutcome::NotNeeded;
        };
        if own.is_none() && self.split_warning().is_none() {
            return ResyncOutcome::NotNeeded;
        }
        let target = own.unwrap_or_default();
        match self.client.get_split_tunnel_detailed().await {
            Ok(yipd) => match gap_action(Some(&target), &yipd) {
                GapAction::Nothing => {
                    self.set_split_warning(Some(id), None);
                    ResyncOutcome::InSync
                }
                GapAction::Push if self.is_disconnected() => ResyncOutcome::Stopped,
                GapAction::Push => ResyncOutcome::Pushed(self.sync_split_locked(Some(&id)).await),
                GapAction::AskUser => {
                    self.set_split_warning(
                        Some(id),
                        Some(
                            "yipd runs other split rules than this network's (set with the yipd CLI, or there before the app started); they were left as they are: replace them from the split card".into(),
                        ),
                    );
                    ResyncOutcome::AskUser
                }
            },
            Err(f) => {
                self.set_split_warning(
                    Some(id),
                    Some(format!(
                        "Could not read yipd's split rules; this profile's rules may not be applied ({})",
                        display_safe(&f.to_string())
                    )),
                );
                ResyncOutcome::Unknown {
                    retry: !f.is_unknown_command(),
                }
            }
        }
    }

    /// yipd's split rules could not be read after a gap: read them again
    /// with a backoff (`first`, doubling up to `cap`) while yipd answers,
    /// then decide as [`Self::resync_split_after_gap`] does. The lock is
    /// not held between tries. Stops when the active profile changes, a
    /// new gap starts, an explicit push runs or yipd stops answering.
    pub async fn retry_unknown_split(
        &self,
        first: std::time::Duration,
        cap: std::time::Duration,
    ) -> ResyncOutcome {
        use std::sync::atomic::Ordering;
        let epoch = self.split_epoch.load(Ordering::SeqCst);
        let profile = self.active_profile_id();
        let unchanged = || {
            self.split_epoch.load(Ordering::SeqCst) == epoch
                && self.active_profile_id() == profile
                && !self.is_disconnected()
        };
        let mut delay = first;
        loop {
            tokio::time::sleep(delay).await;
            if !unchanged() || self.client.status().await.is_err() {
                return ResyncOutcome::Stopped;
            }
            let turn = self.split_push_lock.lock().await;
            if !unchanged() {
                return ResyncOutcome::Stopped;
            }
            match self.resync_locked().await {
                ResyncOutcome::Unknown { retry: true } => {}
                other => return other,
            }
            drop(turn);
            delay = (delay * 2).min(cap);
        }
    }

    /// The telemetry stream ended or yipd stopped answering.
    pub fn note_yipd_gap(&self) {
        self.split_epoch
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// How yipd's split rules differ from the active profile's, if they do:
    /// a change made with the CLI, or rules yipd held when the app started.
    /// `None` when they match or no profile is active.
    pub async fn split_drift_inner(&self) -> Result<Option<SplitDrift>, String> {
        let Some((profile_id, own)) = self.profiles.lock().ok().and_then(|s| {
            s.get_active()
                .map(|p| (p.id.clone(), p.split_tunnel.clone().unwrap_or_default()))
        }) else {
            return Ok(None);
        };
        let yipd = self.client.get_split_tunnel().await;
        // Read after the reply: a Disconnect while yipd answered counts.
        let disconnected = self.is_disconnected();
        let yipd = match yipd {
            Ok(yipd) => yipd,
            // Disconnected: only rules yipd is known to still apply count.
            Err(_) if disconnected => return Ok(None),
            Err(e) => {
                // yipd down: other warnings say so. yipd up but cannot say
                // what rules it holds: this profile's may not be applied.
                if self.client.status().await.is_err() || !own.enabled || self.is_disconnected() {
                    return Ok(None);
                }
                return Ok(Some(SplitDrift {
                    profile_id,
                    unreadable: Some(format!(
                        "Could not read yipd's split rules; this profile's rules may not be applied ({})",
                        display_safe(&e.to_string())
                    )),
                    yipd_enabled: false,
                    yipd_mode: String::new(),
                    yipd_cidrs: Vec::new(),
                    profile_enabled: own.enabled,
                    profile_mode: split_mode_name(own.mode).to_string(),
                    profile_cidrs: own.cidrs.iter().map(|c| display_safe(c)).collect(),
                    after_disconnect: false,
                }));
            }
        };
        if disconnected {
            // The comparison with the profile was about the connection
            // that ended. Rules yipd still applies stay visible.
            if !yipd.enabled {
                return Ok(None);
            }
        } else if split_matches(&yipd, &own) {
            return Ok(None);
        }
        Ok(Some(SplitDrift {
            profile_id,
            unreadable: None,
            yipd_enabled: yipd.enabled,
            yipd_mode: display_safe(&yipd.mode),
            yipd_cidrs: yipd
                .cidrs
                .iter()
                .take(32)
                .map(|c| display_safe(c))
                .collect(),
            profile_enabled: own.enabled,
            profile_mode: split_mode_name(own.mode).to_string(),
            profile_cidrs: own.cidrs.iter().map(|c| display_safe(c)).collect(),
            after_disconnect: disconnected,
        }))
    }

    /// A tray action failed: kept until the window shows it.
    pub fn report_tray_error(&self, message: String) {
        if let Ok(mut e) = self.tray_error.lock() {
            *e = Some(message);
        }
    }

    /// The last failed tray action, once.
    pub fn take_tray_error(&self) -> Option<String> {
        self.tray_error.lock().ok().and_then(|mut e| e.take())
    }

    pub fn tray_preferences(&self) -> TrayPreferences {
        self.tray_prefs
            .lock()
            .map(|p| p.clone())
            .unwrap_or_default()
    }

    pub fn set_tray_preferences_inner(&self, prefs: TrayPreferences) -> TrayPreferences {
        if let Ok(mut p) = self.tray_prefs.lock() {
            *p = prefs.clone();
        }
        prefs
    }

    pub async fn get_status_inner(&self) -> Result<DaemonStatus, String> {
        if self.mobile_bridge.is_mobile() {
            self.mobile_bridge.get_mobile_status()
        } else {
            // `connected` means the app's link to yipd is up, not only that
            // yipd answers: after a detach the UI must not claim a link.
            let status = self.client.status().await.map_err(|e| e.to_string());
            self.update_network_warning(status.as_ref().ok());
            let mut status = status?;
            status.connected = status.connected && self.tunnel.state() == TunnelState::Connected;
            Ok(status)
        }
    }

    /// Work the network warning out again from yipd's current status and
    /// the active profile, so it is there from app start and goes once
    /// yipd runs the right network. Without a status (yipd unreachable)
    /// yipd's network is unknown and nothing is claimed.
    fn update_network_warning(&self, status: Option<&DaemonStatus>) {
        let profile_network = self
            .profiles
            .lock()
            .ok()
            .and_then(|store| store.get_active().map(|p| p.network_id.clone()));
        let warning = status.and_then(|status| {
            yipd_network_mismatch(status.network_id.as_deref(), profile_network.as_deref())
        });
        if let Ok(mut w) = self.network_warning.lock() {
            *w = warning;
        }
    }

    pub async fn connect_profile_inner(&self, profile_id: &str) -> Result<(), String> {
        if self.mobile_bridge.is_mobile() {
            let profile = {
                let store = self.profiles.lock().map_err(|e| e.to_string())?;
                store
                    .get(profile_id)
                    .cloned()
                    .ok_or_else(|| format!("Profile not found: {profile_id}"))?
            };
            self.mobile_bridge.connect_mobile_profile(&profile)?;
            if let Ok(mut store) = self.profiles.lock() {
                let _ = store.set_active(Some(profile_id.to_string()));
            }
            Ok(())
        } else {
            // yipd owns the tunnel and has no `connect` command: connecting
            // attaches the app to yipd, whose link reports progress and
            // failures (not running, not in the `yip` group, ...) through the
            // tunnel state. The status check below returns the reason at once
            // and decides about the profile and its split rules.
            let connection = self.attach_daemon();
            // A socket yipd has just bound is still `0600`: asked again
            // briefly, as the background link does on its first connection.
            let opts = LinkOptions::default();
            let first = self
                .client
                .status_with_permission_grace(
                    FIRST_PERMISSION_GRACE_ATTEMPTS,
                    opts.initial_backoff,
                    opts.max_backoff,
                )
                .await;
            let status = match first {
                Ok(status) => status,
                Err(_) => {
                    // The tray marks the profile active before connecting: if
                    // yipd can't be reached, its split rules were not pushed.
                    // Decided under the push lock, with yipd asked again, so a
                    // push that succeeded meanwhile is never overwritten. The
                    // lock is released at the end of this arm, before the
                    // push below takes it.
                    let _turn = self.split_push_lock.lock().await;
                    match self.client.status().await {
                        Ok(status) => status,
                        // Disconnected meanwhile: nothing is about this
                        // connection any more.
                        Err(_) if !self.is_current_connection(connection) => return Ok(()),
                        Err(e) => {
                            // yipd keeps split rules in memory only: if it
                            // restarted it holds none, even for this same
                            // profile. A warning already given for this
                            // profile is kept.
                            let has_own = self.split_warning.lock().ok().is_some_and(|w| {
                                w.as_ref()
                                    .is_some_and(|(about, _)| about.as_deref() == Some(profile_id))
                            });
                            if !has_own && self.is_active_profile(profile_id) {
                                self.set_split_warning(
                                    Some(profile_id.to_string()),
                                    Some(format!(
                                        "yipd could not be reached ({e}), so this network's split rules were not applied"
                                    )),
                                );
                            }
                            return Err(e.to_string());
                        }
                    }
                }
            };
            // A Disconnect while yipd was answering: the Disconnect wins,
            // and this Connect neither switches nor pushes. Checked under
            // the link lock, which `detach_daemon` takes to end the
            // connection, and kept while the profile is switched, so a
            // Disconnect lands wholly before (no switch) or after it. Lock
            // order: link, then profiles.
            let (switched, save_error) = {
                let _link = self.link.lock().map_err(|e| e.to_string())?;
                if !self.is_current_connection(connection) {
                    return Ok(());
                }
                let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
                match store.set_active(Some(profile_id.to_string())) {
                    // Saved, so the window and the tray start on it next time.
                    Ok(()) => (true, store.save().err().map(|e| e.to_string())),
                    Err(_) => (false, None),
                }
            };
            // Kept for the UI, not returned as an error: it is the normal
            // state until yipd can take a profile's keys (#115).
            self.update_network_warning(Some(&status));
            // yipd's split rules are global: replace the previous network's
            // rules with this profile's (or none), so they don't outlive the
            // switch. Pushed even if saving failed: the switch happened.
            let push_error = if switched {
                self.sync_split_for_connection(connection).await.err()
            } else {
                None
            };
            match (save_error, push_error) {
                (None, None) => Ok(()),
                (None, Some(push)) => Err(format!("Switched profile, but {push}")),
                (Some(save), None) => Err(format!(
                    "Switched, but could not save the active profile: {save}"
                )),
                (Some(save), Some(push)) => Err(format!(
                    "Switched, but could not save the active profile: {save}; and {push}"
                )),
            }
        }
    }

    pub async fn disconnect_inner(&self) -> Result<(), String> {
        if self.mobile_bridge.is_mobile() {
            self.mobile_bridge.disconnect_mobile()?;
            if let Ok(mut store) = self.profiles.lock() {
                let _ = store.set_active(None);
            }
            Ok(())
        } else {
            // Detach the app from yipd. yipd has no `disconnect` command; the
            // tunnel keeps running under its service manager. The selected
            // profile stays; only the connection's state and its warnings
            // (split pushes, drift) go. Rules yipd still applies stay
            // visible (see `split_drift_inner`).
            // Flag and epoch first: a gap check or retry already running
            // stops at its next check (`resync_locked`,
            // `retry_unknown_split`), and a Connect waiting for yipd stops
            // before it switches or pushes. The warning is cleared under
            // `split_push_lock`, after any push that holds it now.
            // The flag and the connection count change under the link
            // lock (`detach_daemon`), so a Connect in flight sees it.
            self.detach_daemon();
            self.split_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _turn = self.split_push_lock.lock().await;
            self.set_split_warning(None, None);
            Ok(())
        }
    }

    pub fn list_profiles_inner(&self) -> Result<Vec<Profile>, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        Ok(store.list())
    }

    /// Save an edited profile: replaces the profile with the same id.
    pub fn save_profile_inner(&self, profile: Profile) -> Result<(), String> {
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let mut next = store.clone();
        next.replace(profile).map_err(|e| e.to_string())?;
        next.save().map_err(|e| e.to_string())?;
        *store = next;
        Ok(())
    }

    /// Add a new profile (the enrol dialog). An existing id is refused, so
    /// adding never replaces a profile or its keys.
    /// Profiles for the web view: no secret values (see [`profile_for_ui`]).
    pub fn list_profiles_for_ui_inner(&self) -> Result<Vec<ProfileForUi>, String> {
        Ok(self
            .list_profiles_inner()?
            .iter()
            .map(profile_for_ui)
            .collect())
    }

    /// Save a profile edited in the web view: its secrets are the stored
    /// ones, whatever it sent.
    pub fn save_profile_from_ui_inner(&self, mut profile: Profile) -> Result<(), String> {
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let stored = store.get(&profile.id);
        keep_stored_secrets(&mut profile, stored);
        let mut next = store.clone();
        next.replace(profile).map_err(|e| e.to_string())?;
        next.save().map_err(|e| e.to_string())?;
        *store = next;
        Ok(())
    }

    /// Add a profile made in the web view: it holds no secrets.
    pub fn add_profile_from_ui_inner(&self, mut profile: Profile) -> Result<(), String> {
        keep_stored_secrets(&mut profile, None);
        self.add_profile_inner(profile)
    }

    pub fn add_profile_inner(&self, profile: Profile) -> Result<(), String> {
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let mut next = store.clone();
        next.add(profile).map_err(|e| e.to_string())?;
        next.save().map_err(|e| e.to_string())?;
        *store = next;
        Ok(())
    }

    pub fn delete_profile_inner(&self, profile_id: &str) -> Result<bool, String> {
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let mut next = store.clone();
        let removed = next.remove(profile_id).map_err(|e| e.to_string())?;
        next.save().map_err(|e| e.to_string())?;
        *store = next;
        // Only once the profile is gone for good.
        let _ = self.keyring.delete_secret(profile_id);
        Ok(removed)
    }

    pub async fn list_peers_inner(&self) -> Result<Vec<PeerInfo>, String> {
        if self.mobile_bridge.is_mobile() {
            Ok(self.mobile_bridge.list_mobile_peers())
        } else {
            let peers = self.client.list_peers().await.map_err(|e| e.to_string())?;
            if let Ok(mut names) = self.peer_names.lock() {
                *names = peers.iter().map(|p| (p.ip.clone(), p.clone())).collect();
            }
            Ok(peers)
        }
    }

    pub fn get_telemetry_inner(&self) -> Result<TelemetrySnapshot, String> {
        if self.mobile_bridge.is_mobile() {
            self.mobile_bridge.get_mobile_telemetry()
        } else {
            // Polled only while yipd's telemetry stream is quiet: there is no
            // measurement then, so the rates are `None` (NO DATA), never a
            // made-up 0.0 (#110).
            let telem = self.telemetry.lock().map_err(|e| e.to_string())?;
            Ok(telem.snapshot(None, None, None))
        }
    }

    pub async fn export_diagnostics_inner(&self) -> Result<String, String> {
        let status = self.get_status_inner().await.unwrap_or(DaemonStatus {
            connected: false,
            overlay_ip: None,
            network_id: None,
            active_kem: None,
            crypto_workers: 0,
        });
        let peers = self.list_peers_inner().await.unwrap_or_default();
        let telem = self.get_telemetry_inner()?;
        let bundle = serde_json::json!({
            "client_version": env!("CARGO_PKG_VERSION"),
            "app": "yip",
            "timestamp": yip_core::clock::now_rfc3339(),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "status": status,
            "telemetry": telem,
            "peers": peers,
        });
        serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())
    }

    /// The node certificate comes from yipd (`cert_status`); yipd holds one
    /// certificate for the node, whichever profile is selected.
    pub async fn check_certificate_inner(&self) -> CertificateInfo {
        match self.client.cert_status().await {
            Ok(status) => CertificateInfo::from_status(status),
            Err(e) => CertificateInfo::unavailable(format!(
                "Certificate status not available from yipd: {e}"
            )),
        }
    }

    /// Asks yipd to renew the node certificate with its CA (`cert_renew`).
    pub async fn renew_certificate_inner(&self) -> Result<DaemonCertRenew, String> {
        self.client
            .cert_renew()
            .await
            .map_err(|e| format!("Certificate renewal not available from yipd: {e}"))
    }

    pub fn get_split_tunnel_config_inner(
        &self,
        profile_id: &str,
    ) -> Result<SplitTunnelConfig, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        let profile = store
            .get(profile_id)
            .ok_or_else(|| format!("Profile {profile_id} not found"))?;
        Ok(profile.split_tunnel.clone().unwrap_or_default())
    }

    /// Send `config` to yipd and record how many CIDRs it now enforces.
    /// Callers hold `split_push_lock`. The config is validated first, and
    /// domain and app rules are not sent: yipd does not enforce them, and an
    /// app given as a path is refused for anyone but root and yipd's user.
    async fn push_split_to_yipd(&self, config: &SplitTunnelConfig) -> Result<(), PushFailure> {
        config
            .validate()
            .map_err(|e| PushFailure::Invalid(e.to_string()))?;
        let enforced = SplitTunnelConfig {
            enabled: config.enabled,
            mode: config.mode,
            cidrs: config.cidrs.clone(),
            domains: Vec::new(),
            apps: Vec::new(),
        };
        self.client
            .set_split_tunnel_detailed(&enforced)
            .await
            .map_err(PushFailure::Ipc)?;
        self.record_enforced(config);
        Ok(())
    }

    /// Record how many CIDRs yipd now enforces.
    fn record_enforced(&self, config: &SplitTunnelConfig) {
        if let Ok(mut telem) = self.telemetry.lock() {
            let mut stats = telem.bypass_stats().clone();
            stats.active_excluded_cidrs = if config.enabled {
                config.cidrs.len() as u32
            } else {
                0
            };
            // yipd does not enforce domain or app rules.
            stats.active_excluded_domains = 0;
            stats.active_excluded_apps = 0;
            telem.set_bypass_stats(stats);
        }
    }

    /// Save the split-tunnel policy to the profile and, if it is the active
    /// profile, push it to yipd with `set_split_tunnel`. yipd enforces only
    /// the CIDRs, and today it drops traffic to them rather than bypassing
    /// the tunnel (femboyisp/yip#559); domains and apps are saved only.
    pub async fn update_split_tunnel_config_inner(
        &self,
        profile_id: &str,
        config: SplitTunnelConfig,
    ) -> Result<SplitTunnelUpdate, String> {
        let (updated, is_active) = {
            let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
            let updated = store
                .update_split_tunnel(profile_id, config.clone())
                .map_err(|e| e.to_string())?;
            store.save().map_err(|e| e.to_string())?;
            let is_active = store.get_active().is_some_and(|a| a.id == profile_id);
            (updated, is_active)
        };

        if !is_active {
            return Ok(SplitTunnelUpdate {
                profile: profile_for_ui(&updated),
                applied: false,
                message: "Saved to profile, not applied: this is not the active network".into(),
            });
        }
        if self.mobile_bridge.is_mobile() {
            return Ok(SplitTunnelUpdate {
                profile: profile_for_ui(&updated),
                applied: false,
                message: "Saved to profile, not applied: takes effect on the next connect".into(),
            });
        }
        match self.sync_split_to_active().await {
            Ok(applied) => Ok(SplitTunnelUpdate {
                profile: profile_for_ui(&updated),
                applied: true,
                message: split_effect_message(&applied),
            }),
            Err(e) => Ok(SplitTunnelUpdate {
                profile: profile_for_ui(&updated),
                applied: false,
                message: format!("Saved to profile, not applied: {e}"),
            }),
        }
    }

    pub fn evaluate_split_route_inner(
        &self,
        profile_id: &str,
        ip: Option<&str>,
        domain: Option<&str>,
        app: Option<&str>,
    ) -> Result<bool, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        let profile = store
            .get(profile_id)
            .ok_or_else(|| format!("Profile {profile_id} not found"))?;
        let config = profile.split_tunnel.as_ref().cloned().unwrap_or_default();
        Ok(config.should_route_overlay(ip, domain, app))
    }

    pub fn get_daita_config_inner(&self, profile_id: &str) -> Result<DaitaConfig, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        let profile = store
            .get(profile_id)
            .ok_or_else(|| format!("Profile {profile_id} not found"))?;
        Ok(profile.daita_config.clone().unwrap_or_default())
    }

    pub fn update_daita_config_inner(
        &self,
        profile_id: &str,
        config: DaitaConfig,
    ) -> Result<Profile, String> {
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let updated = store
            .update_daita_config(profile_id, config.clone())
            .map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())?;
        // Saved to the profile only: the live DAITA stats describe what yipd
        // runs, so a saved preset must not show up there (#110).
        Ok(updated)
    }

    pub fn simulate_daita_shaping_inner(
        &self,
        profile_id: &str,
        raw_packet_len: usize,
    ) -> Result<DaitaShapingResult, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        let profile = store
            .get(profile_id)
            .ok_or_else(|| format!("Profile {profile_id} not found"))?;
        let config = profile.daita_config.clone().unwrap_or_default();
        let padded_len = config.quantize_packet_len(raw_packet_len, 1420);
        let padding_bytes = config.calculate_padding_bytes(raw_packet_len, 1420);
        let overhead_pct = if raw_packet_len > 0 {
            (padding_bytes as f64 / raw_packet_len as f64) * 100.0
        } else {
            0.0
        };

        Ok(DaitaShapingResult {
            raw_len: raw_packet_len,
            padded_len,
            padding_bytes,
            bucket: padded_len,
            overhead_pct,
        })
    }

    pub async fn get_mesh_topology_inner(&self) -> Result<MeshTopologyGraph, String> {
        let status = self.get_status_inner().await.ok();
        let (self_ip, self_name) = {
            let store = self.profiles.lock().map_err(|e| e.to_string())?;
            if let Some(active) = store.get_active() {
                let ip = status
                    .as_ref()
                    .and_then(|s| s.overlay_ip.clone())
                    .or_else(|| active.assigned_ip.clone());
                (ip, Some(active.name.clone()))
            } else {
                let ip = status.as_ref().and_then(|s| s.overlay_ip.clone());
                (ip, None)
            }
        };

        let peers = self.list_peers_inner().await.unwrap_or_default();
        let routes = {
            let telem = self.telemetry.lock().map_err(|e| e.to_string())?;
            telem.snapshot(None, None, None).routes
        };

        Ok(build_mesh_topology(
            self_ip.as_deref(),
            self_name.as_deref(),
            &peers,
            &routes,
        ))
    }

    pub fn get_fec_config_inner(&self, profile_id: &str) -> Result<FecConfig, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        let profile = store
            .get(profile_id)
            .ok_or_else(|| format!("Profile {profile_id} not found"))?;
        Ok(profile.fec_config.clone().unwrap_or_default())
    }

    pub fn update_fec_config_inner(
        &self,
        profile_id: &str,
        config: FecConfig,
    ) -> Result<Profile, String> {
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let updated = store
            .update_fec_config(profile_id, config.clone())
            .map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())?;
        // Saved to the profile only: yipd takes its FEC mode from yipd.conf, so
        // the live counters are not touched (#110).
        Ok(updated)
    }

    pub fn simulate_fec_loss_inner(
        &self,
        data_shards: usize,
        parity_shards: usize,
        dropped_indices: &[usize],
    ) -> Result<FecSimulationResult, String> {
        Ok(simulate_fec_recovery(
            data_shards,
            parity_shards,
            dropped_indices,
        ))
    }

    /// The last real STUN probe's report, or `None` if none ran yet.
    pub fn get_nat_status_inner(&self) -> Result<Option<NatTraversalReport>, String> {
        Ok(self
            .last_nat_report
            .lock()
            .map_err(|e| e.to_string())?
            .clone())
    }

    /// Run a real RFC 5389 binding probe against the server the user named.
    /// There is no default server: a VPN app does not contact a third party
    /// unasked. Blocking socket I/O; call from a blocking context.
    pub fn run_stun_probe_inner(
        &self,
        stun_server: Option<&str>,
    ) -> Result<NatTraversalReport, String> {
        let report = probe_stun_server(stun_server)?;
        self.record_nat_report(report.clone())?;
        Ok(report)
    }

    fn record_nat_report(&self, report: NatTraversalReport) -> Result<(), String> {
        *self.last_nat_report.lock().map_err(|e| e.to_string())? = Some(report);
        Ok(())
    }

    pub fn get_dns_config_inner(&self, profile_id: Option<&str>) -> Result<MagicDnsConfig, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        if let Some(id) = profile_id {
            let profile = store
                .get(id)
                .ok_or_else(|| format!("Profile {id} not found"))?;
            Ok(profile.magic_dns.clone().unwrap_or_default())
        } else if let Some(active) = store.get_active() {
            Ok(active.magic_dns.clone().unwrap_or_default())
        } else if let Some(first) = store.list().first() {
            Ok(first.magic_dns.clone().unwrap_or_default())
        } else {
            Ok(MagicDnsConfig::default())
        }
    }

    /// [`Self::update_dns_config_inner`], returning the UI view of the profile.
    pub fn update_dns_config_for_ui(
        &self,
        profile_id: &str,
        config: MagicDnsConfig,
    ) -> Result<ProfileForUi, String> {
        self.update_dns_config_inner(profile_id, config)
            .map(|p| profile_for_ui(&p))
    }

    /// [`Self::rename_profile_device_inner`], returning the UI view.
    pub fn rename_profile_device_for_ui(
        &self,
        profile_id: &str,
        device_name: &str,
    ) -> Result<ProfileForUi, String> {
        self.rename_profile_device_inner(profile_id, device_name)
            .map(|p| profile_for_ui(&p))
    }

    /// [`Self::set_profile_mdns_inner`], returning the UI view.
    pub fn set_profile_mdns_for_ui(
        &self,
        profile_id: &str,
        enabled: bool,
    ) -> Result<ProfileForUi, String> {
        self.set_profile_mdns_inner(profile_id, enabled)
            .map(|p| profile_for_ui(&p))
    }

    pub fn update_dns_config_inner(
        &self,
        profile_id: &str,
        config: MagicDnsConfig,
    ) -> Result<Profile, String> {
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let updated = store
            .update_magic_dns_config(profile_id, config)
            .map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())?;
        Ok(updated)
    }

    pub fn rename_profile_device_inner(
        &self,
        profile_id: &str,
        device_name: &str,
    ) -> Result<Profile, String> {
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let updated = store
            .update_device_name(profile_id, device_name)
            .map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())?;
        Ok(updated)
    }

    pub fn set_profile_mdns_inner(
        &self,
        profile_id: &str,
        enabled: bool,
    ) -> Result<Profile, String> {
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let updated = store
            .set_mdns_enabled(profile_id, enabled)
            .map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())?;
        Ok(updated)
    }

    pub async fn resolve_dns_query_inner(
        &self,
        query: &str,
        profile_id: Option<&str>,
    ) -> Result<DnsResolutionResult, String> {
        let config = self.get_dns_config_inner(profile_id)?;
        let peers = self.list_peers_inner().await.unwrap_or_default();
        Ok(config.resolve_query(query, &peers))
    }

    pub fn generate_node_mnemonic_inner(
        &self,
        passphrase: Option<&str>,
    ) -> Result<MnemonicGenerationResult, String> {
        generate_node_mnemonic_full(passphrase).map_err(|e| e.to_string())
    }

    pub fn validate_node_mnemonic_inner(&self, phrase: &str) -> MnemonicValidationResult {
        validate_mnemonic_phrase(phrase)
    }

    pub fn create_mnemonic_quiz_inner(
        &self,
        phrase: &str,
        questions_count: Option<usize>,
    ) -> Result<BackupQuiz, String> {
        create_backup_quiz(phrase, questions_count.unwrap_or(3)).map_err(|e| e.to_string())
    }

    pub fn verify_mnemonic_quiz_inner(
        &self,
        phrase: &str,
        user_answers: &[(usize, String)],
    ) -> bool {
        let answers_ref: Vec<(usize, &str)> =
            user_answers.iter().map(|(s, a)| (*s, a.as_str())).collect();
        verify_quiz_answers(phrase, &answers_ref)
    }

    /// Seal the profile's real keys under `phrase` (+ `passphrase`) and return
    /// the backup file. The quiz answers are checked here, not trusted from
    /// the UI. Nothing is marked backed up until [`Self::verify_key_backup_inner`]
    /// reopens the saved file. The phrase is never stored.
    pub fn create_key_backup_inner(
        &self,
        profile_id: &str,
        phrase: &str,
        passphrase: Option<&str>,
        quiz_answers: &[(usize, String)],
    ) -> Result<KeyBackupFile, String> {
        let answers: Vec<(usize, &str)> =
            quiz_answers.iter().map(|(s, a)| (*s, a.as_str())).collect();
        if !verify_quiz_answers(phrase, &answers) {
            return Err("The quiz answers do not match the recovery phrase".into());
        }
        let profile = {
            let store = self.profiles.lock().map_err(|e| e.to_string())?;
            store
                .get(profile_id)
                .cloned()
                .ok_or_else(|| format!("Profile {profile_id} not found"))?
        };
        // A backup is only made of settings that would restore as they are.
        profile.validate_settings().map_err(|e| {
            format!(
                "Fix this profile's settings before backing it up: {}",
                display_safe(&e.to_string())
            )
        })?;
        let backup = seal_profile_keys(&profile, phrase, passphrase.unwrap_or(""))
            .map_err(|e| e.to_string())?;
        let safe_name: String = profile
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        Ok(KeyBackupFile {
            file_name: format!("{safe_name}.yipkeys"),
            contents: backup.to_text().map_err(|e| e.to_string())?,
            fingerprint: backup.fingerprint,
            network_id: backup.network_id,
        })
    }

    /// Reopen a saved backup file with the phrase. Only if it opens and holds
    /// this profile's current keys is the profile marked backed up.
    pub fn verify_key_backup_inner(
        &self,
        profile_id: &str,
        contents: &str,
        phrase: &str,
        passphrase: Option<&str>,
    ) -> Result<MnemonicBackupStatus, String> {
        let backup = SealedKeyBackup::from_text(contents).map_err(|e| e.to_string())?;
        let opened = open_key_backup(&backup, phrase, passphrase.unwrap_or(""))
            .map_err(|e| e.to_string())?;
        // Never mark verified a backup that would not restore as it is.
        opened.validate_settings().map_err(|e| {
            format!(
                "This backup's settings are invalid, so it is not marked verified: {}. Make a new backup",
                display_safe(&e.to_string())
            )
        })?;
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let profile = store
            .get(profile_id)
            .ok_or_else(|| format!("Profile {profile_id} not found"))?;
        let current = key_fingerprint(profile).map_err(|e| e.to_string())?;
        if opened.id != profile.id
            || key_fingerprint(&opened).map_err(|e| e.to_string())? != current
        {
            return Err("This backup file holds a different profile's keys".into());
        }
        let status = MnemonicBackupStatus {
            profile_id: profile_id.to_string(),
            backed_up: true,
            verified_at: Some(yip_core::clock::now_rfc3339()),
            fingerprint: current,
        };
        store
            .update_mnemonic_backup_status(profile_id, status.clone())
            .map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())?;
        Ok(status)
    }

    /// Restore a profile, with its real keys, from a backup file and its phrase.
    /// Open a backup and describe what it would restore, without changing
    /// anything.
    pub fn preview_key_backup_inner(
        &self,
        phrase: &str,
        passphrase: Option<&str>,
        backup_contents: &str,
    ) -> Result<KeyBackupPreview, String> {
        let backup = SealedKeyBackup::from_text(backup_contents).map_err(|e| e.to_string())?;
        let (mut profile, unknown) =
            open_key_backup_detailed(&backup, phrase, passphrase.unwrap_or(""))
                .map_err(|e| e.to_string())?;
        // Invalid settings never keep anyone from their keys: the bad
        // sections are reset, and the preview says which.
        // Already display-safe.
        let reset_settings: Vec<String> = profile.reset_invalid_settings();
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        let existing = store
            .get(&profile.id)
            .map(|p| existing_info(p, &profile, &backup.fingerprint));
        let profiles = store.list();
        // Everything from the file is shown escaped (display_safe).
        Ok(KeyBackupPreview {
            profile_id: display_safe(&profile.id),
            profile_name: display_safe(&profile.name),
            network_id: display_safe(&profile.network_id),
            fingerprint: display_safe(&backup.fingerprint),
            created_at: display_safe(&backup.created_at),
            settings: trust_settings(&profile),
            backup_hash: backup_text_hash(backup_contents),
            existing,
            similar_profiles: similar_profiles(&profiles, &profile),
            reset_settings,
            unknown_fields: unknown.iter().map(|f| display_safe(f)).collect(),
            extra_secrets: extra_secrets(&profile),
        })
    }

    /// Restore a profile and its keys from a backup, bound to what the user
    /// previewed: `backup_hash` must match the file text, and
    /// `existing_profile_hash` the profile with the same id as it is now
    /// (`None` if there was none). A profile whose keys or settings differ
    /// is replaced only with `replace_existing`. The save is transactional:
    /// if writing profiles.json fails, nothing in memory changes. Nothing is
    /// written to the keyring.
    pub fn restore_node_from_mnemonic_inner(
        &self,
        phrase: &str,
        passphrase: Option<&str>,
        backup_contents: &str,
        backup_hash: &str,
        existing_profile_hash: Option<&str>,
        replace_existing: bool,
    ) -> Result<NodeRestoreResult, String> {
        if backup_text_hash(backup_contents) != backup_hash {
            return Err(
                "The backup file differs from the one previewed; open it again before restoring"
                    .into(),
            );
        }
        let backup = SealedKeyBackup::from_text(backup_contents).map_err(|e| e.to_string())?;
        let mut profile = open_key_backup(&backup, phrase, passphrase.unwrap_or(""))
            .map_err(|e| e.to_string())?;
        // Same reset as the preview, so what is saved is what was shown.
        // Already display-safe.
        let reset_settings: Vec<String> = profile.reset_invalid_settings();
        let fingerprint = key_fingerprint(&profile).map_err(|e| e.to_string())?;
        profile.mnemonic_backup = Some(MnemonicBackupStatus {
            profile_id: profile.id.clone(),
            backed_up: true,
            verified_at: Some(yip_core::clock::now_rfc3339()),
            fingerprint: fingerprint.clone(),
        });

        let result = NodeRestoreResult {
            success: true,
            profile_id: profile.id.clone(),
            profile_name: display_safe(&profile.name),
            network_id: display_safe(&profile.network_id),
            overlay_ipv6: display_safe(&profile.assigned_ip.clone().unwrap_or_default()),
            fingerprint: fingerprint.clone(),
            reset_settings,
        };
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        // Checked under the lock: the profile must be exactly the one shown
        // in the preview.
        let current = store.get(&profile.id);
        if current.map(profile_hash).as_deref() != existing_profile_hash {
            return Err(
                "The existing profile changed since the preview; open the backup again before restoring"
                    .into(),
            );
        }
        if let Some(existing) = current {
            let info = existing_info(existing, &profile, &fingerprint);
            if info.needs_confirmation && !replace_existing {
                return Err(format!(
                    "A profile with this id (\"{}\") already exists with different keys or settings; confirm replacing it to restore",
                    display_safe(&existing.name)
                ));
            }
        }
        // Replacing is explicit here: confirmed above, bound to the preview.
        let mut next = store.clone();
        next.replace(profile).map_err(|e| e.to_string())?;
        next.save().map_err(|e| e.to_string())?;
        *store = next;
        Ok(result)
    }

    /// Show what a network ticket would add (#115), without saving anything.
    pub fn preview_ticket_import_inner(&self, ticket: &str) -> Result<TicketImportPreview, String> {
        let profile = profile_from_ticket(ticket)?;
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        let similar = similar_profiles(&store.list(), &profile);
        let (settings, unusual_settings) = ticket_settings(&profile);
        Ok(TicketImportPreview {
            profile_name: display_safe(&profile.name),
            network_id: display_safe(&profile.network_id),
            route_mode: profile.route_mode.as_str().to_string(),
            has_keys: profile.local_private_hex.is_some(),
            settings,
            needs_confirmation: !similar.is_empty() || !unusual_settings.is_empty(),
            unusual_settings,
            similar_profiles: similar,
            ticket_hash: backup_text_hash(ticket),
        })
    }

    /// Import a network ticket as a new profile, keeping its keys,
    /// certificate, CA and PSK (#115). Bound to the preview by
    /// `ticket_hash`; a profile with the same name or network ID is added
    /// alongside only with `confirm`. Saved like a restore: transactionally,
    /// to the owner-only profiles.json, never to the keyring. Returns the
    /// new profile's id.
    pub fn import_ticket_inner(
        &self,
        ticket: &str,
        ticket_hash: &str,
        confirm: bool,
    ) -> Result<String, String> {
        if backup_text_hash(ticket) != ticket_hash {
            return Err("The ticket differs from the one previewed; paste it again".into());
        }
        let profile = profile_from_ticket(ticket)?;
        let id = profile.id.clone();
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        // Checked under the lock, against the profiles as they are now.
        if !similar_profiles(&store.list(), &profile).is_empty() && !confirm {
            return Err(
                "A profile with this name or network ID already exists; confirm adding another"
                    .into(),
            );
        }
        let (_, unusual) = ticket_settings(&profile);
        if !unusual.is_empty() && !confirm {
            return Err(format!(
                "The ticket sets more than a network ticket normally does ({}); confirm to import it",
                unusual.join(", ")
            ));
        }
        if store.get(&profile.id).is_some() {
            return Err("Refusing to import over an existing profile".into());
        }
        let mut next = store.clone();
        next.add(profile).map_err(|e| e.to_string())?;
        next.save().map_err(|e| e.to_string())?;
        *store = next;
        Ok(id)
    }

    /// The backup status, recomputed against the profile's current keys.
    pub fn get_mnemonic_backup_status_inner(
        &self,
        profile_id: &str,
    ) -> Result<MnemonicBackupStatus, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        let profile = store
            .get(profile_id)
            .ok_or_else(|| format!("Profile {profile_id} not found"))?;
        Ok(current_backup_status(profile))
    }

    pub fn get_audit_logs_inner(
        &self,
        level: Option<&str>,
        query: Option<&str>,
    ) -> Result<Vec<AuditLogEntry>, String> {
        let store = self.audit_store.lock().map_err(|e| e.to_string())?;
        let parsed_level = match level {
            Some(l) if !l.trim().is_empty() && !l.eq_ignore_ascii_case("ALL") => {
                Some(l.parse::<AuditLevel>()?)
            }
            _ => None,
        };
        Ok(store.filter(parsed_level, query, None))
    }

    pub fn record_audit_event_inner(&self, entry: AuditLogEntry) -> Result<(), String> {
        let mut store = self.audit_store.lock().map_err(|e| e.to_string())?;
        store.record(entry);
        Ok(())
    }

    pub fn export_audit_logs_inner(
        &self,
        format: &str,
        level: Option<&str>,
        query: Option<&str>,
    ) -> Result<String, String> {
        let store = self.audit_store.lock().map_err(|e| e.to_string())?;
        let parsed_level = match level {
            Some(l) if !l.trim().is_empty() && !l.eq_ignore_ascii_case("ALL") => {
                Some(l.parse::<AuditLevel>()?)
            }
            _ => None,
        };

        match format.trim().to_lowercase().as_str() {
            "csv" => Ok(store.export_csv(parsed_level, query)),
            "json" => store
                .export_json(parsed_level, query)
                .map_err(|e| e.to_string()),
            other => Err(format!(
                "Unsupported export format '{other}', expected 'csv' or 'json'"
            )),
        }
    }

    pub fn export_wireshark_dissector_inner(ports: Option<Vec<u16>>) -> Result<String, String> {
        let ports_ref = ports.as_deref().unwrap_or(&[443, 8443]);
        Ok(WiresharkDissectorExporter::generate_lua_dissector(
            ports_ref,
        ))
    }

    pub async fn get_crypto_sessions_inner(&self) -> Result<Vec<PeerCryptoStatus>, String> {
        self.client
            .get_crypto_status(None)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn trigger_peer_rekey_inner(&self, peer_id: &str) -> Result<String, String> {
        let res = self
            .client
            .trigger_rekey(peer_id)
            .await
            .map_err(|e| e.to_string())?;

        if let Ok(mut store) = self.audit_store.lock() {
            store.record_event(
                AuditLevel::Info,
                AuditEventType::EpochRotation,
                peer_id,
                None,
                // yipd's reply names no algorithm or epoch: not filled in.
                None,
                "unknown",
                format!("Initiated manual rekey for peer {peer_id}"),
                serde_json::json!({ "result": res }),
            );
        }

        Ok(res)
    }

    pub fn get_mobile_provider_config_inner(
        &self,
        profile_id: Option<&str>,
    ) -> Result<String, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        let profile = match profile_id {
            Some(id) => store
                .get(id)
                .cloned()
                .ok_or_else(|| format!("Profile not found: {id}"))?,
            None => {
                if let Some(active) = store.get_active() {
                    active.clone()
                } else {
                    store.list().into_iter().next().ok_or_else(|| {
                        "No profile available to generate provider config".to_string()
                    })?
                }
            }
        };
        self.mobile_bridge.build_ios_provider_config(&profile)
    }

    pub fn get_ios_app_group_path_inner(&self) -> String {
        self.mobile_bridge.get_ios_app_group_path()
    }

    pub async fn set_crypto_workers_inner(&self, workers: usize) -> Result<(), String> {
        // yipd has no live `set_crypto_workers` IPC command (it is a daemon startup option).
        if let Ok(mut telem) = self.telemetry.lock() {
            telem.set_crypto_workers(workers);
        }
        Ok(())
    }
}

#[tauri::command]
pub fn get_tunnel_state(state: State<'_, AppState>) -> TunnelState {
    state.tunnel_state()
}

#[tauri::command]
pub async fn get_status(state: State<'_, AppState>) -> Result<DaemonStatus, String> {
    state.get_status_inner().await
}

/// Rebuild the tray after anything that can change the split warning, so
/// a refusal (or its recovery) shows there whether or not it came from the
/// tray.
async fn refresh_tray(app: &tauri::AppHandle) {
    #[cfg(desktop)]
    crate::tray::update_tray_async(app.clone()).await;
    #[cfg(not(desktop))]
    let _ = app;
}

#[tauri::command]
pub async fn connect_profile(
    app: tauri::AppHandle,
    profile_id: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let result = state.connect_profile_inner(&profile_id).await;
    refresh_tray(&app).await;
    result
}

#[tauri::command]
pub async fn disconnect(state: State<'_, AppState>) -> Result<(), String> {
    state.disconnect_inner().await
}

#[tauri::command]
pub fn list_profiles(state: State<'_, AppState>) -> Result<Vec<ProfileForUi>, String> {
    state.list_profiles_for_ui_inner()
}

/// Why the saved networks couldn't be read, if so. Nothing is saved then.
#[tauri::command]
pub fn profiles_unreadable(state: State<'_, AppState>) -> Result<Option<String>, String> {
    let store = state.profiles.lock().map_err(|e| e.to_string())?;
    Ok(store.unreadable().map(str::to_string))
}

#[tauri::command]
pub fn save_profile(profile: Profile, state: State<'_, AppState>) -> Result<(), String> {
    state.save_profile_from_ui_inner(profile)
}

#[tauri::command]
pub fn add_profile(profile: Profile, state: State<'_, AppState>) -> Result<(), String> {
    state.add_profile_from_ui_inner(profile)
}

#[tauri::command]
pub async fn delete_profile(
    app: tauri::AppHandle,
    profile_id: String,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    let result = state.delete_profile_synced(&profile_id).await;
    refresh_tray(&app).await;
    result
}

/// How yipd's split rules differ from the active profile's, if they do.
#[tauri::command]
pub async fn get_split_drift(state: State<'_, AppState>) -> Result<Option<SplitDrift>, String> {
    state.split_drift_inner().await
}

/// Replace yipd's split rules with the active profile's (the user chose
/// this after seeing the difference).
#[tauri::command]
pub async fn apply_active_split_rules(
    state: State<'_, AppState>,
) -> Result<SplitTunnelConfig, String> {
    state.sync_split_to_active().await
}

/// The last failed tray action, once.
#[tauri::command]
pub fn take_tray_error(state: State<'_, AppState>) -> Option<String> {
    state.take_tray_error()
}

/// Why the selected profile is not the network yipd runs, if it is not.
#[tauri::command]
pub fn get_yipd_network_warning(state: State<'_, AppState>) -> Option<String> {
    state.network_warning()
}

#[tauri::command]
pub async fn preview_ticket_import(
    state: State<'_, AppState>,
    ticket: String,
) -> Result<TicketImportPreview, String> {
    let ticket = Zeroizing::new(ticket);
    state.preview_ticket_import_inner(&ticket)
}

#[tauri::command]
pub async fn import_ticket(
    state: State<'_, AppState>,
    ticket: String,
    ticket_hash: String,
    confirm: Option<bool>,
) -> Result<String, String> {
    let ticket = Zeroizing::new(ticket);
    state.import_ticket_inner(&ticket, &ticket_hash, confirm.unwrap_or(false))
}

/// Why yipd is not applying the active profile's split rules, if it is not.
#[tauri::command]
pub fn get_split_push_warning(state: State<'_, AppState>) -> Option<SplitPushWarning> {
    state.split_warning_for_ui()
}

/// Why yipd is not applying a profile's split rules, and which profile.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SplitPushWarning {
    pub profile_id: Option<String>,
    pub message: String,
}

/// The active profile's id, so the window starts on (and follows) the
/// profile the tray and yipd use.
#[tauri::command]
pub fn get_active_profile_id(state: State<'_, AppState>) -> Option<String> {
    state.active_profile_id()
}

#[tauri::command]
pub async fn list_peers(state: State<'_, AppState>) -> Result<Vec<PeerInfo>, String> {
    state.list_peers_inner().await
}

#[tauri::command]
pub async fn get_telemetry(state: State<'_, AppState>) -> Result<TelemetrySnapshot, String> {
    state.get_telemetry_inner()
}

#[tauri::command]
pub async fn export_diagnostics(state: State<'_, AppState>) -> Result<String, String> {
    state.export_diagnostics_inner().await
}

#[tauri::command]
pub async fn check_certificate(state: State<'_, AppState>) -> Result<CertificateInfo, String> {
    Ok(state.check_certificate_inner().await)
}

#[tauri::command]
pub async fn renew_certificate(state: State<'_, AppState>) -> Result<DaemonCertRenew, String> {
    state.renew_certificate_inner().await
}

#[tauri::command]
pub fn get_tray_preferences(state: State<'_, AppState>) -> TrayPreferences {
    state.tray_preferences()
}

#[tauri::command]
pub fn set_tray_preferences(
    preferences: TrayPreferences,
    state: State<'_, AppState>,
) -> TrayPreferences {
    state.set_tray_preferences_inner(preferences)
}

#[tauri::command]
pub async fn update_tray_menu(app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(desktop)]
    crate::tray::update_tray_async(app).await;
    #[cfg(not(desktop))]
    let _ = app;
    Ok(())
}

#[tauri::command]
pub async fn get_split_tunnel_config(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<SplitTunnelConfig, String> {
    state.get_split_tunnel_config_inner(&profile_id)
}

#[tauri::command]
pub async fn update_split_tunnel_config(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    config: SplitTunnelConfig,
) -> Result<SplitTunnelUpdate, String> {
    let result = state
        .update_split_tunnel_config_inner(&profile_id, config)
        .await;
    refresh_tray(&app).await;
    result
}

#[tauri::command]
pub async fn evaluate_split_route(
    state: State<'_, AppState>,
    profile_id: String,
    ip: Option<String>,
    domain: Option<String>,
    app: Option<String>,
) -> Result<bool, String> {
    state.evaluate_split_route_inner(
        &profile_id,
        ip.as_deref(),
        domain.as_deref(),
        app.as_deref(),
    )
}

#[tauri::command]
pub async fn get_daita_config(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<DaitaConfig, String> {
    state.get_daita_config_inner(&profile_id)
}

#[tauri::command]
pub async fn update_daita_config(
    state: State<'_, AppState>,
    profile_id: String,
    config: DaitaConfig,
) -> Result<ProfileForUi, String> {
    state
        .update_daita_config_inner(&profile_id, config)
        .map(|p| profile_for_ui(&p))
}

#[tauri::command]
pub async fn simulate_daita_shaping(
    state: State<'_, AppState>,
    profile_id: String,
    raw_packet_len: usize,
) -> Result<DaitaShapingResult, String> {
    state.simulate_daita_shaping_inner(&profile_id, raw_packet_len)
}

#[tauri::command]
pub async fn get_mesh_topology(state: State<'_, AppState>) -> Result<MeshTopologyGraph, String> {
    state.get_mesh_topology_inner().await
}

#[tauri::command]
pub async fn get_fec_config(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<FecConfig, String> {
    state.get_fec_config_inner(&profile_id)
}

#[tauri::command]
pub async fn update_fec_config(
    state: State<'_, AppState>,
    profile_id: String,
    config: FecConfig,
) -> Result<ProfileForUi, String> {
    state
        .update_fec_config_inner(&profile_id, config)
        .map(|p| profile_for_ui(&p))
}

#[tauri::command]
pub async fn simulate_fec_loss(
    state: State<'_, AppState>,
    data_shards: usize,
    parity_shards: usize,
    dropped_indices: Vec<usize>,
) -> Result<FecSimulationResult, String> {
    state.simulate_fec_loss_inner(data_shards, parity_shards, &dropped_indices)
}

#[tauri::command]
pub async fn get_nat_status(
    state: State<'_, AppState>,
) -> Result<Option<NatTraversalReport>, String> {
    state.get_nat_status_inner()
}

#[tauri::command]
pub async fn run_stun_probe(
    state: State<'_, AppState>,
    stun_server: Option<String>,
) -> Result<NatTraversalReport, String> {
    // Socket I/O runs off the async runtime; no lock is held meanwhile.
    let report = tokio::task::spawn_blocking(move || probe_stun_server(stun_server.as_deref()))
        .await
        .map_err(|e| e.to_string())??;
    state.record_nat_report(report.clone())?;
    Ok(report)
}

#[tauri::command]
pub async fn get_dns_config(
    state: State<'_, AppState>,
    profile_id: Option<String>,
) -> Result<MagicDnsConfig, String> {
    state.get_dns_config_inner(profile_id.as_deref())
}

#[tauri::command]
pub async fn update_dns_config(
    state: State<'_, AppState>,
    profile_id: String,
    config: MagicDnsConfig,
) -> Result<ProfileForUi, String> {
    state.update_dns_config_for_ui(&profile_id, config)
}

#[tauri::command]
pub async fn rename_profile_device(
    state: State<'_, AppState>,
    profile_id: String,
    device_name: String,
) -> Result<ProfileForUi, String> {
    state.rename_profile_device_for_ui(&profile_id, &device_name)
}

#[tauri::command]
pub async fn set_profile_mdns(
    state: State<'_, AppState>,
    profile_id: String,
    enabled: bool,
) -> Result<ProfileForUi, String> {
    state.set_profile_mdns_for_ui(&profile_id, enabled)
}

#[tauri::command]
pub async fn resolve_dns_query(
    state: State<'_, AppState>,
    query: String,
    profile_id: Option<String>,
) -> Result<DnsResolutionResult, String> {
    state
        .resolve_dns_query_inner(&query, profile_id.as_deref())
        .await
}

#[tauri::command]
pub async fn generate_node_mnemonic(
    state: State<'_, AppState>,
    passphrase: Option<String>,
) -> Result<MnemonicGenerationResult, String> {
    state.generate_node_mnemonic_inner(passphrase.as_deref())
}

#[tauri::command]
pub fn validate_node_mnemonic(
    state: State<'_, AppState>,
    phrase: String,
) -> Result<MnemonicValidationResult, String> {
    Ok(state.validate_node_mnemonic_inner(&phrase))
}

#[tauri::command]
pub fn create_mnemonic_quiz(
    state: State<'_, AppState>,
    phrase: String,
    questions_count: Option<usize>,
) -> Result<BackupQuiz, String> {
    state.create_mnemonic_quiz_inner(&phrase, questions_count)
}

#[tauri::command]
pub fn verify_mnemonic_quiz(
    state: State<'_, AppState>,
    phrase: String,
    user_answers: Vec<(usize, String)>,
) -> Result<bool, String> {
    Ok(state.verify_mnemonic_quiz_inner(&phrase, &user_answers))
}

#[tauri::command]
pub fn create_key_backup(
    state: State<'_, AppState>,
    profile_id: String,
    phrase: String,
    passphrase: Option<String>,
    quiz_answers: Vec<(usize, String)>,
) -> Result<KeyBackupFile, String> {
    let phrase = Zeroizing::new(phrase);
    let passphrase = passphrase.map(Zeroizing::new);
    state.create_key_backup_inner(
        &profile_id,
        &phrase,
        passphrase.as_deref().map(|s| s.as_str()),
        &quiz_answers,
    )
}

#[tauri::command]
pub fn verify_key_backup(
    state: State<'_, AppState>,
    profile_id: String,
    contents: String,
    phrase: String,
    passphrase: Option<String>,
) -> Result<MnemonicBackupStatus, String> {
    let phrase = Zeroizing::new(phrase);
    let passphrase = passphrase.map(Zeroizing::new);
    state.verify_key_backup_inner(
        &profile_id,
        &contents,
        &phrase,
        passphrase.as_deref().map(|s| s.as_str()),
    )
}

// Tauri passes each argument by name from the UI; the app handle and state
// are injected, so the count is not a design smell here.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn restore_node_from_mnemonic(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    phrase: String,
    passphrase: Option<String>,
    backup_contents: String,
    backup_hash: String,
    existing_profile_hash: Option<String>,
    replace_existing: Option<bool>,
) -> Result<NodeRestoreResult, String> {
    let phrase = Zeroizing::new(phrase);
    let passphrase = passphrase.map(Zeroizing::new);
    let result = state.restore_node_from_mnemonic_inner(
        &phrase,
        passphrase.as_deref().map(|s| s.as_str()),
        &backup_contents,
        &backup_hash,
        existing_profile_hash.as_deref(),
        replace_existing.unwrap_or(false),
    )?;
    // Restoring over the active profile may change its split rules.
    state.resync_if_active(&result.profile_id).await;
    refresh_tray(&app).await;
    Ok(result)
}

#[tauri::command]
pub async fn preview_key_backup(
    state: State<'_, AppState>,
    phrase: String,
    passphrase: Option<String>,
    backup_contents: String,
) -> Result<KeyBackupPreview, String> {
    let phrase = Zeroizing::new(phrase);
    let passphrase = passphrase.map(Zeroizing::new);
    state.preview_key_backup_inner(
        &phrase,
        passphrase.as_deref().map(|s| s.as_str()),
        &backup_contents,
    )
}

#[tauri::command]
pub fn get_mnemonic_backup_status(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<MnemonicBackupStatus, String> {
    state.get_mnemonic_backup_status_inner(&profile_id)
}

#[tauri::command]
pub fn get_audit_logs(
    state: State<'_, AppState>,
    level: Option<String>,
    query: Option<String>,
) -> Result<Vec<AuditLogEntry>, String> {
    state.get_audit_logs_inner(level.as_deref(), query.as_deref())
}

#[tauri::command]
pub fn record_audit_event(state: State<'_, AppState>, entry: AuditLogEntry) -> Result<(), String> {
    state.record_audit_event_inner(entry)
}

#[tauri::command]
pub fn export_audit_logs(
    state: State<'_, AppState>,
    format: String,
    level: Option<String>,
    query: Option<String>,
) -> Result<String, String> {
    state.export_audit_logs_inner(&format, level.as_deref(), query.as_deref())
}

#[tauri::command]
pub fn export_wireshark_dissector(ports: Option<Vec<u16>>) -> Result<String, String> {
    AppState::export_wireshark_dissector_inner(ports)
}

#[tauri::command]
pub async fn get_crypto_sessions(
    state: State<'_, AppState>,
) -> Result<Vec<PeerCryptoStatus>, String> {
    state.get_crypto_sessions_inner().await
}

#[tauri::command]
pub async fn trigger_peer_rekey(
    state: State<'_, AppState>,
    peer_id: String,
) -> Result<String, String> {
    state.trigger_peer_rekey_inner(&peer_id).await
}

#[tauri::command]
pub fn get_mobile_provider_config(
    profile_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<String, String> {
    state.get_mobile_provider_config_inner(profile_id.as_deref())
}

#[tauri::command]
pub fn get_ios_app_group_path(state: State<'_, AppState>) -> Result<String, String> {
    Ok(state.get_ios_app_group_path_inner())
}

#[tauri::command]
pub fn derive_node_ipv6(public_key_hex: String) -> Result<String, String> {
    let bytes = yip_core::certificate::hex_decode(public_key_hex.trim())
        .map_err(|e| format!("Invalid public key hex: {e}"))?;
    if bytes.len() != 32 {
        return Err("Public key must be exactly 32 bytes".to_string());
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&bytes);
    Ok(yip_core::crypto::node_addr(&pk).to_string())
}

#[tauri::command]
pub async fn set_crypto_workers(workers: usize, state: State<'_, AppState>) -> Result<(), String> {
    state.set_crypto_workers_inner(workers).await
}

#[tauri::command]
pub fn get_windows_service_status() -> yip_core::windows::WindowsServiceStatus {
    let mgr = yip_core::windows::WindowsServiceManager::new(
        yip_core::windows::YipWindowsServiceConfig::default(),
    );
    mgr.query_status()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trust the test user to serve sockets: tests are not root.
    fn test_trust() -> yip_core::control::DaemonTrust {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let dir = tempfile::tempdir().unwrap();
            let uid = std::fs::metadata(dir.path()).unwrap().uid();
            yip_core::control::DaemonTrust::root_only().with_uid(uid)
        }
        #[cfg(not(unix))]
        yip_core::control::DaemonTrust::root_only()
    }
    use tempfile::tempdir;
    use yip_core::mock::MockYipd;
    use yip_core::profile::RouteMode;

    #[test]
    fn certificate_info_reflects_the_daemon_status() {
        let status = |ttl: u64| DaemonCertStatus {
            not_before: 1_000,
            not_after: 2_000,
            ttl_remaining_secs: ttl,
            renewal_threshold_secs: 700,
            ..DaemonCertStatus::default()
        };
        let fresh = CertificateInfo::from_status(status(900));
        assert!(fresh.available && !fresh.is_due_for_renewal && !fresh.is_expired);
        assert!((fresh.renewal_progress - 10.0).abs() < 0.01);

        let due = CertificateInfo::from_status(status(200));
        assert!(due.is_due_for_renewal && !due.is_expired);

        let expired = CertificateInfo::from_status(status(0));
        assert!(expired.is_expired && !expired.is_due_for_renewal);
        assert_eq!(expired.renewal_progress, 100.0);

        let none = CertificateInfo::unavailable("no yipd".to_string());
        assert!(!none.available && none.status.is_none());
        assert_eq!(none.error.as_deref(), Some("no yipd"));
    }

    async fn wait_state(state: &AppState, want: &str) {
        for _ in 0..400 {
            if state.tunnel_state().as_str() == want {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("never reached {want}; at {:?}", state.tunnel_state());
    }

    /// Attaches and detaches racing each other never leave the state at
    /// Connecting with no link behind it, nor two links.
    #[tokio::test]
    async fn attach_and_detach_do_not_race() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let _mock = MockYipd::bind(&socket_path).await.unwrap();
        let state = Arc::new(AppState::new(
            IpcClient::new(&socket_path).with_trust(test_trust()),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        ));
        for round in 0..20 {
            let handles: Vec<_> = (0..4)
                .map(|i| {
                    let st = Arc::clone(&state);
                    std::thread::spawn(move || {
                        if (i + round) % 3 == 0 {
                            st.detach_daemon();
                        }
                        st.attach_daemon();
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
            // The last call in every thread was an attach: a link must be
            // running and reach Connected.
            assert!(state.link.lock().unwrap().is_some(), "round {round}");
            wait_state(&state, "connected").await;
        }
        state.detach_daemon();
        assert_eq!(state.tunnel_state(), TunnelState::Disconnected);
        assert!(state.link.lock().unwrap().is_none());
    }

    /// A link that ended in Error is replaced on the next attach.
    #[tokio::test]
    async fn attach_after_an_error_starts_over() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let state = AppState::new(
            // Nobody may serve this socket: the link ends in Error.
            IpcClient::new(&socket_path)
                .with_trust(yip_core::control::DaemonTrust::root_only().with_uid(4_242_424)),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let _mock = MockYipd::bind(&socket_path).await.unwrap();
        state.attach_daemon();
        wait_state(&state, "error").await;
        // Same client, a socket that still is not trusted: Error again, via
        // a fresh link (not a stuck Connecting).
        state.attach_daemon();
        wait_state(&state, "error").await;
        match state.tunnel_state() {
            TunnelState::Error(m) => assert!(m.contains("impersonating yipd"), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    fn split(enabled: bool, cidrs: &[&str]) -> SplitTunnelConfig {
        SplitTunnelConfig {
            enabled,
            mode: SplitMode::Exclude,
            cidrs: cidrs.iter().map(|c| c.to_string()).collect(),
            domains: vec!["*.corp.example".into()],
            apps: vec!["curl".into()],
        }
    }

    /// A desktop state on a mock yipd, connected to a profile with split
    /// rules (pushed to yipd).
    async fn connected_with_split_rules() -> (tempfile::TempDir, MockYipd, AppState, Profile) {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let mock = MockYipd::bind(&socket_path).await.unwrap();
        let state = AppState::new(
            IpcClient::new(socket_path).with_trust(test_trust()),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let mut a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        a.split_tunnel = Some(split(true, &["10.0.0.0/8"]));
        state.save_profile_inner(a.clone()).unwrap();
        state.connect_profile_inner(&a.id).await.unwrap();
        (dir, mock, state, a)
    }

    /// Connect pressed just as yipd binds its socket (still `0600`): asked
    /// again briefly, the profile is switched once the group and mode
    /// arrive, with no error. A socket that stays refused still fails.
    #[cfg(unix)]
    #[tokio::test]
    async fn connect_waits_briefly_for_a_socket_yipd_has_just_bound() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempdir().unwrap();
        // root opens a `0000` socket anyway: nothing to check there.
        if std::fs::metadata(dir.path()).unwrap().uid() == 0 {
            return;
        }
        let socket_path = dir.path().join("yipd.sock");
        let _mock = MockYipd::bind(&socket_path).await.unwrap();
        let state = AppState::new(
            IpcClient::new(socket_path.clone()).with_trust(test_trust()),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        state.save_profile_inner(a.clone()).unwrap();
        let mode = |m| std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(m));
        mode(0o000).unwrap();
        let opener = {
            let socket_path = socket_path.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660))
                    .unwrap();
            })
        };
        state.connect_profile_inner(&a.id).await.unwrap();
        opener.await.unwrap();
        assert!(state.is_active_profile(&a.id));

        // One that stays refused is an error after the short grace.
        state.disconnect_inner().await.unwrap();
        mode(0o000).unwrap();
        let err = state.connect_profile_inner(&a.id).await.unwrap_err();
        mode(0o660).unwrap();
        assert!(err.to_lowercase().contains("permission denied"), "{err}");
    }

    /// Disconnect keeps the selected profile and drops what was about the
    /// connection that ended: its split-push warning, and the comparison of
    /// yipd's rules with the profile's.
    #[tokio::test]
    async fn disconnect_keeps_the_profile_and_drops_the_connections_warnings() {
        let (_dir, _mock, state, a) = connected_with_split_rules().await;
        state.set_split_warning(Some(a.id.clone()), Some("push failed".into()));
        assert!(state.split_warning().is_some());
        // yipd's rules no longer match the profile's: drift while connected.
        state
            .client
            .set_split_tunnel(&SplitTunnelConfig::default())
            .await
            .unwrap();
        assert!(state.split_drift_inner().await.unwrap().is_some());

        state.disconnect_inner().await.unwrap();
        assert_eq!(state.tunnel_state(), TunnelState::Disconnected);
        assert!(state.is_active_profile(&a.id), "the profile stays selected");
        assert_eq!(state.split_warning(), None);
        assert_eq!(state.split_drift_inner().await.unwrap(), None);

        // Connecting again brings the checks back.
        state.connect_profile_inner(&a.id).await.unwrap();
        assert!(!state.is_disconnected());
    }

    /// A gap check and a retry that are waiting for the split lock when
    /// the user disconnects push nothing and bring no warning back, in
    /// whichever order the three get the lock. A new Connect afterwards
    /// pushes the profile's rules as usual.
    #[tokio::test]
    async fn a_check_running_during_disconnect_pushes_nothing() {
        let (_dir, _mock, state, a) = connected_with_split_rules().await;
        let state = Arc::new(state);
        // yipd restarted and holds no rules: a gap check would push them.
        state
            .client
            .set_split_tunnel(&SplitTunnelConfig::default())
            .await
            .unwrap();
        let guard = state.split_push_lock.lock().await;
        let st = Arc::clone(&state);
        let gap_check = tokio::spawn(async move { st.resync_split_after_gap().await });
        let st = Arc::clone(&state);
        let retry = tokio::spawn(async move {
            st.retry_unknown_split(
                std::time::Duration::ZERO,
                std::time::Duration::from_millis(10),
            )
            .await
        });
        let st = Arc::clone(&state);
        let disconnect = tokio::spawn(async move { st.disconnect_inner().await });
        // Disconnect sets its flag before it waits for the lock.
        while !state.is_disconnected() {
            tokio::task::yield_now().await;
        }
        drop(guard);
        assert_eq!(gap_check.await.unwrap(), ResyncOutcome::Stopped);
        assert_eq!(retry.await.unwrap(), ResyncOutcome::Stopped);
        disconnect.await.unwrap().unwrap();
        let yipd = state.client.get_split_tunnel().await.unwrap();
        assert!(!yipd.enabled, "nothing pushed after the disconnect");
        assert_eq!(state.split_warning(), None);

        state.connect_profile_inner(&a.id).await.unwrap();
        let yipd = state.client.get_split_tunnel().await.unwrap();
        assert!(yipd.enabled && yipd.cidrs == vec!["10.0.0.0/8".to_string()]);
        assert_eq!(state.split_warning(), None);
    }

    /// Commands return the UI view of a profile: checked on the output of
    /// each one for a profile with every field set, and on the source for
    /// every registered command (none returns a whole `Profile`, and the
    /// mobile bridge's provider config is not registered).
    #[tokio::test]
    async fn profile_commands_return_the_ui_view() {
        let secrets = [
            "5ec7e7000000000000000000000000000000000000000000000000000000a001",
            "5ec7e7000000000000000000000000000000000000000000000000000000a002",
            "5ec7e7000000000000000000000000000000000000000000000000000000a003",
            "5ec7e7-control-ticket-a004",
            "5ec7e7000000000000000000000000000000000000000000000000000000a005",
        ];
        let (_dir, _mock, state, a) = connected_with_split_rules().await;
        let mut p = state.profiles.lock().unwrap().get(&a.id).cloned().unwrap();
        p.local_private_hex = Some(secrets[0].into());
        p.member_sign_private_hex = Some(secrets[1].into());
        p.obf_psk_hex = Some(secrets[2].into());
        p.control_ticket = Some(secrets[3].into());
        p.control_sign_private_hex = Some(secrets[4].into());
        state.profiles.lock().unwrap().replace(p).unwrap();

        let mut outputs: Vec<(&str, String)> = Vec::new();
        let mut add = |name, v: serde_json::Value| outputs.push((name, v.to_string()));
        add(
            "list_profiles",
            serde_json::to_value(state.list_profiles_for_ui_inner().unwrap()).unwrap(),
        );
        add(
            "update_split_tunnel_config",
            serde_json::to_value(
                state
                    .update_split_tunnel_config_inner(&a.id, split(true, &["10.0.0.0/8"]))
                    .await
                    .unwrap(),
            )
            .unwrap(),
        );
        add(
            "update_dns_config",
            serde_json::to_value(
                state
                    .update_dns_config_for_ui(&a.id, MagicDnsConfig::default())
                    .unwrap(),
            )
            .unwrap(),
        );
        add(
            "rename_profile_device",
            serde_json::to_value(state.rename_profile_device_for_ui(&a.id, "laptop").unwrap())
                .unwrap(),
        );
        add(
            "set_profile_mdns",
            serde_json::to_value(state.set_profile_mdns_for_ui(&a.id, true).unwrap()).unwrap(),
        );
        add(
            "update_daita_config",
            serde_json::to_value(profile_for_ui(
                &state
                    .update_daita_config_inner(&a.id, DaitaConfig::default())
                    .unwrap(),
            ))
            .unwrap(),
        );
        add(
            "update_fec_config",
            serde_json::to_value(profile_for_ui(
                &state
                    .update_fec_config_inner(&a.id, FecConfig::default())
                    .unwrap(),
            ))
            .unwrap(),
        );
        add(
            "get_split_tunnel_config",
            serde_json::to_value(state.get_split_tunnel_config_inner(&a.id).unwrap()).unwrap(),
        );
        add(
            "get_dns_config",
            serde_json::to_value(state.get_dns_config_inner(Some(&a.id)).unwrap()).unwrap(),
        );
        add(
            "export_diagnostics",
            serde_json::Value::String(state.export_diagnostics_inner().await.unwrap()),
        );
        add(
            "get_audit_logs",
            serde_json::to_value(state.get_audit_logs_inner(None, None).unwrap()).unwrap(),
        );
        add(
            "export_audit_logs",
            serde_json::Value::String(state.export_audit_logs_inner("json", None, None).unwrap()),
        );
        for (name, out) in &outputs {
            for secret in secrets {
                assert!(
                    !out.contains(secret),
                    "{name} returns a field the UI view leaves out: {out}"
                );
            }
        }
        // The check above is not vacuous: the stored profile holds them.
        let stored = serde_json::to_string(&state.profiles.lock().unwrap().get(&a.id)).unwrap();
        assert!(secrets.iter().all(|s| stored.contains(s)));

        // Every registered command, from the source: none returns a whole
        // profile, and the provider config is not among them.
        let lib = include_str!("lib.rs");
        let handler = &lib[lib.find("generate_handler![").unwrap()..];
        let handler = &handler[..handler.find("])").unwrap()];
        let registered: Vec<&str> = handler
            .lines()
            .filter_map(|l| l.trim().strip_prefix("commands::"))
            .map(|l| l.trim_end_matches(','))
            .collect();
        assert!(registered.len() > 40, "{registered:?}");
        assert!(!registered.contains(&"get_mobile_provider_config"));
        let src = include_str!("commands.rs");
        for name in &registered {
            let at = src
                .find(&format!("pub fn {name}("))
                .or_else(|| src.find(&format!("pub async fn {name}(")))
                .unwrap_or_else(|| panic!("command {name} not found"));
            let sig = &src[at..at + src[at..].find('{').unwrap()];
            let ret = sig.rsplit("->").next().unwrap_or_default();
            for whole in ["<Profile>", "<Profile,", "Vec<Profile>", "-> Profile"] {
                assert!(
                    !ret.contains(whole) && !sig.ends_with(whole),
                    "{name} returns a whole profile: {sig}"
                );
            }
        }
    }

    /// A Disconnect while Connect waits for yipd's status wins: the
    /// Connect neither switches the profile nor pushes its rules, and the
    /// app stays disconnected.
    #[tokio::test]
    async fn a_disconnect_while_connect_waits_for_yipd_wins() {
        let (_dir, mock, state, a) = connected_with_split_rules().await;
        let state = Arc::new(state);
        let mut b = Profile::new("B".into(), "net-b".into(), RouteMode::MeshOnly);
        b.split_tunnel = Some(split(true, &["192.168.0.0/16"]));
        state.save_profile_inner(b.clone()).unwrap();
        state.disconnect_inner().await.unwrap();
        // yipd holds no rules, so any push would show.
        state
            .client
            .set_split_tunnel(&SplitTunnelConfig::default())
            .await
            .unwrap();
        let gate = mock.hold("status");
        let st = Arc::clone(&state);
        let b_id = b.id.clone();
        let connect = tokio::spawn(async move { st.connect_profile_inner(&b_id).await });
        gate.arrived().await;
        assert!(!state.is_disconnected(), "the Connect has attached");
        state.disconnect_inner().await.unwrap();
        gate.release();
        connect.await.unwrap().unwrap();

        assert!(state.is_disconnected());
        assert_eq!(state.tunnel_state(), TunnelState::Disconnected);
        assert!(state.is_active_profile(&a.id), "B was not switched to");
        let yipd = state.client.get_split_tunnel().await.unwrap();
        assert!(!yipd.enabled, "nothing pushed: {yipd:?}");
        assert_eq!(state.split_warning(), None);

        // A Connect afterwards switches and pushes as usual.
        state.connect_profile_inner(&b.id).await.unwrap();
        assert!(state.is_active_profile(&b.id));
        let yipd = state.client.get_split_tunnel().await.unwrap();
        assert_eq!(yipd.cidrs, vec!["192.168.0.0/16".to_string()]);
    }

    /// A Disconnect while yipd's split rules are being read for the drift
    /// check: the answer is about the state after the Disconnect, not a
    /// warning about the connection that ended.
    #[tokio::test]
    async fn a_disconnect_while_yipds_rules_are_read_counts() {
        let (_dir, mock, state, _a) = connected_with_split_rules().await;
        let state = Arc::new(state);
        // yipd's rules differ from the profile's: drift while connected.
        state
            .client
            .set_split_tunnel(&SplitTunnelConfig::default())
            .await
            .unwrap();
        let gate = mock.hold("get_split_tunnel");
        let st = Arc::clone(&state);
        let drift = tokio::spawn(async move { st.split_drift_inner().await });
        gate.arrived().await;
        state.disconnect_inner().await.unwrap();
        gate.release();
        // yipd applies no rules, and the comparison was about the
        // connection that ended: nothing to show.
        assert_eq!(drift.await.unwrap().unwrap(), None);

        // With rules still applied, they are shown as after the Disconnect.
        state.connect_profile_inner(&_a.id).await.unwrap();
        state
            .client
            .set_split_tunnel(&split(true, &["172.16.0.0/12"]))
            .await
            .unwrap();
        let gate = mock.hold("get_split_tunnel");
        let st = Arc::clone(&state);
        let drift = tokio::spawn(async move { st.split_drift_inner().await });
        gate.arrived().await;
        state.disconnect_inner().await.unwrap();
        gate.release();
        let left = drift
            .await
            .unwrap()
            .unwrap()
            .expect("yipd still applies rules");
        assert!(left.after_disconnect, "{left:?}");
    }

    /// Split rules yipd still applies after Disconnect (yipd keeps
    /// running) stay visible.
    #[tokio::test]
    async fn rules_yipd_still_applies_stay_visible_after_disconnect() {
        let (_dir, _mock, state, a) = connected_with_split_rules().await;
        assert_eq!(state.split_drift_inner().await.unwrap(), None, "in sync");
        state.disconnect_inner().await.unwrap();
        let left = state
            .split_drift_inner()
            .await
            .unwrap()
            .expect("yipd still applies split rules");
        assert!(left.after_disconnect && left.yipd_enabled);
        assert_eq!(left.yipd_cidrs, vec!["10.0.0.0/8".to_string()]);
        assert_eq!(left.profile_id, a.id);
    }

    #[tokio::test]
    async fn test_switch_pushes_rules_even_if_saving_fails() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let _mock = MockYipd::bind(&socket_path).await.unwrap();
        // profiles.json under a regular file: every save fails.
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, b"x").unwrap();
        let state = AppState::new(
            IpcClient::new(socket_path).with_trust(test_trust()),
            ProfileStore::new(blocker.join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let mut a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        a.split_tunnel = Some(split(true, &["10.0.0.0/8"]));
        state.profiles.lock().unwrap().add(a.clone()).unwrap();
        let err = state.connect_profile_inner(&a.id).await.unwrap_err();
        assert!(
            err.starts_with("Switched, but could not save the active profile"),
            "{err}"
        );
        assert!(state.is_active_profile(&a.id));
        let d = state.client.get_split_tunnel().await.unwrap();
        assert!(
            d.enabled && d.cidrs == vec!["10.0.0.0/8".to_string()],
            "rules pushed"
        );
    }

    #[tokio::test]
    async fn test_reconnecting_with_yipd_down_warns_and_a_restart_gets_the_rules_again() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let mock = MockYipd::bind(&socket_path).await.unwrap();
        let state = AppState::new(
            IpcClient::new(socket_path.clone()).with_trust(test_trust()),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let mut a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        a.split_tunnel = Some(split(true, &["10.0.0.0/8"]));
        state.save_profile_inner(a.clone()).unwrap();
        state.connect_profile_inner(&a.id).await.unwrap();
        assert_eq!(state.split_warning(), None);

        // yipd goes away: connecting again to the same profile warns, since
        // a restarted yipd holds no rules. Neutral text, no other network.
        drop(mock);
        assert!(state.connect_profile_inner(&a.id).await.is_err());
        let w = state.split_warning().expect("warned");
        assert!(
            w.contains("not applied") && !w.contains("previous network"),
            "{w}"
        );

        // yipd restarts with no rules: the first frame after the gap pushes
        // the active profile's rules again and clears the warning.
        let mock = MockYipd::bind(&socket_path).await.unwrap();
        let fresh = state.client.get_split_tunnel().await.unwrap();
        assert!(!fresh.enabled, "a restarted yipd starts with split off");
        assert!(matches!(
            state.resync_split_after_gap().await,
            ResyncOutcome::Pushed(Ok(_))
        ));
        let d = state.client.get_split_tunnel().await.unwrap();
        assert!(d.enabled && d.cidrs == vec!["10.0.0.0/8".to_string()]);
        assert_eq!(state.split_warning(), None);

        // yipd already holds them: the next gap pushes nothing.
        assert_eq!(state.resync_split_after_gap().await, ResyncOutcome::InSync);

        // Another restart, and yipd refuses the push: the warning is set.
        drop(mock);
        let mock = MockYipd::bind(&socket_path).await.unwrap();
        mock.set_split_refusal(yip_core::mock::SplitRefusal::Enabled);
        assert!(matches!(
            state.resync_split_after_gap().await,
            ResyncOutcome::Pushed(Err(_))
        ));
        // An explicit refusal: "off" pushed, and the warning says traffic
        // the rules blocked now flows.
        let w = state.split_warning().unwrap();
        assert!(w.contains("turned off") && w.contains("now flows"), "{w}");
    }

    #[tokio::test]
    async fn test_rules_set_with_the_cli_are_shown_not_overwritten() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let _mock = MockYipd::bind(&socket_path).await.unwrap();
        let state = AppState::new(
            IpcClient::new(socket_path).with_trust(test_trust()),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let mut a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        a.split_tunnel = Some(split(true, &["10.0.0.0/8"]));
        state.save_profile_inner(a.clone()).unwrap();
        state.connect_profile_inner(&a.id).await.unwrap();
        assert_eq!(state.split_drift_inner().await.unwrap(), None);

        // Changed with the CLI: the difference shows up, and a gap does not
        // overwrite it.
        let cli = split(true, &["192.168.0.0/16"]);
        state.push_split_to_yipd(&cli).await.unwrap();
        let drift = state.split_drift_inner().await.unwrap().expect("differs");
        assert_eq!(drift.profile_id, a.id);
        assert_eq!(drift.yipd_cidrs, vec!["192.168.0.0/16".to_string()]);
        assert_eq!(drift.profile_cidrs, vec!["10.0.0.0/8".to_string()]);
        assert_eq!(state.resync_split_after_gap().await, ResyncOutcome::AskUser);
        // The backend warning is set too, so the tray shows it.
        assert!(state.split_warning().unwrap().contains("other split rules"));
        let d = state.client.get_split_tunnel().await.unwrap();
        assert_eq!(
            d.cidrs,
            vec!["192.168.0.0/16".to_string()],
            "CLI rules kept"
        );

        // The user chooses the profile's rules.
        state.sync_split_to_active().await.unwrap();
        assert_eq!(state.split_drift_inner().await.unwrap(), None);
    }

    /// How the fake yipd answers `get_split_tunnel` once, before it
    /// reports its state.
    #[cfg(unix)]
    enum FakeGet {
        Fail,
    }

    /// A scriptable yipd: answers hello and status, keeps split rules, and
    /// can fail, hang or refuse in the ways a real one might.
    #[cfg(unix)]
    #[derive(Default)]
    struct FakeSplit {
        enabled: bool,
        mode: String,
        cidrs: Vec<String>,
        get_script: std::collections::VecDeque<FakeGet>,
        get_unknown: bool,
        get_hang: bool,
        set_hang_after_apply: bool,
        set_hang_without_apply: bool,
        pushes: usize,
        /// The network id `status` reports; `None` leaves the field out.
        network_id: Option<String>,
    }

    #[cfg(unix)]
    fn fake_yipd(path: &std::path::Path, fake: FakeSplit) -> Arc<Mutex<FakeSplit>> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let shared = Arc::new(Mutex::new(fake));
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        let state = Arc::clone(&shared);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut lines = BufReader::new(reader).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let v: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
                        // None: never answer.
                        let reply: Option<serde_json::Value> = {
                            let mut f = state.lock().unwrap();
                            match v["cmd"].as_str().unwrap_or("") {
                                "hello" => {
                                    Some(serde_json::json!({"ok": true, "protocol_version": 1}))
                                }
                                "status" => Some(match &f.network_id {
                                    Some(id) => serde_json::json!({
                                        "ok": true, "connected": true, "network_id": id
                                    }),
                                    None => serde_json::json!({"ok": true, "connected": true}),
                                }),
                                "get_split_tunnel" if f.get_unknown => Some(serde_json::json!({
                                    "ok": false, "code": "unknown_command", "error": "unknown command"
                                })),
                                "get_split_tunnel" => match f.get_script.pop_front() {
                                    Some(FakeGet::Fail) => Some(serde_json::json!({
                                        "ok": false, "code": "internal", "error": "busy"
                                    })),
                                    None if f.get_hang => None,
                                    None => Some(serde_json::json!({
                                        "ok": true,
                                        "enabled": f.enabled,
                                        "mode": f.mode,
                                        "cidrs": f.cidrs,
                                    })),
                                },
                                "set_split_tunnel" => {
                                    f.pushes += 1;
                                    if f.set_hang_without_apply {
                                        None
                                    } else {
                                        f.enabled = v["enabled"].as_bool().unwrap_or(false);
                                        f.mode = v["mode"].as_str().unwrap_or("exclude").into();
                                        f.cidrs = v["cidrs"]
                                            .as_array()
                                            .map(|a| {
                                                a.iter()
                                                    .filter_map(|c| c.as_str().map(String::from))
                                                    .collect()
                                            })
                                            .unwrap_or_default();
                                        (!f.set_hang_after_apply)
                                            .then(|| serde_json::json!({"ok": true}))
                                    }
                                }
                                _ => Some(serde_json::json!({
                                    "ok": false, "code": "unknown_command", "error": "unknown command"
                                })),
                            }
                        };
                        match reply {
                            Some(r) => {
                                let _ = writer.write_all(format!("{r}\n").as_bytes()).await;
                            }
                            None => std::future::pending::<()>().await,
                        }
                    }
                });
            }
        });
        shared
    }

    /// An app on `path` with profile A (split on, 10.0.0.0/8) active, and a
    /// short IPC time limit.
    #[cfg(unix)]
    fn app_with_profile_a(dir: &std::path::Path, path: std::path::PathBuf) -> (AppState, String) {
        let state = AppState::new(
            IpcClient::new(path)
                .with_trust(test_trust())
                .with_timeout(std::time::Duration::from_millis(300)),
            ProfileStore::new(dir.join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let mut a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        a.split_tunnel = Some(split(true, &["10.0.0.0/8"]));
        {
            let mut store = state.profiles.lock().unwrap();
            store.add(a.clone()).unwrap();
            store.set_active(Some(a.id.clone())).unwrap();
        }
        (state, a.id)
    }

    #[cfg(unix)]
    fn cli_rules() -> FakeSplit {
        FakeSplit {
            enabled: true,
            mode: "exclude".into(),
            cidrs: vec!["192.168.0.0/16".into()],
            ..Default::default()
        }
    }

    #[cfg(unix)]
    async fn unreadable_split_case(fake: FakeSplit, retry: bool) {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let yipd = fake_yipd(&socket_path, fake);
        let (state, _) = app_with_profile_a(dir.path(), socket_path);
        // The automatic resync does not push over rules it cannot read,
        // and the backend warning says so (the tray shows it).
        assert_eq!(
            state.resync_split_after_gap().await,
            ResyncOutcome::Unknown { retry }
        );
        assert_eq!(yipd.lock().unwrap().pushes, 0);
        let w = state.split_warning().unwrap();
        assert!(
            w.starts_with(
                "Could not read yipd's split rules; this profile's rules may not be applied"
            ),
            "{w}"
        );
        // The split card says so too.
        let drift = state.split_drift_inner().await.unwrap().expect("shown");
        assert!(drift.unreadable.is_some());
        assert_eq!(drift.profile_cidrs, vec!["10.0.0.0/8".to_string()]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_unreadable_split_rules_unknown_command_is_not_retried() {
        unreadable_split_case(
            FakeSplit {
                get_unknown: true,
                ..cli_rules()
            },
            false,
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_unreadable_split_rules_timeout_is_retried_not_overwritten() {
        unreadable_split_case(
            FakeSplit {
                get_hang: true,
                ..cli_rules()
            },
            true,
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_retry_after_a_failed_read_pushes_when_yipd_is_off() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let yipd = fake_yipd(
            &socket_path,
            FakeSplit {
                get_script: [FakeGet::Fail].into(),
                ..Default::default()
            },
        );
        let (state, _) = app_with_profile_a(dir.path(), socket_path);
        assert_eq!(
            state.resync_split_after_gap().await,
            ResyncOutcome::Unknown { retry: true }
        );
        let ms = std::time::Duration::from_millis;
        assert!(matches!(
            state.retry_unknown_split(ms(10), ms(40)).await,
            ResyncOutcome::Pushed(Ok(_))
        ));
        let f = yipd.lock().unwrap();
        assert_eq!(f.pushes, 1);
        assert!(f.enabled && f.cidrs == vec!["10.0.0.0/8".to_string()]);
        drop(f);
        assert_eq!(state.split_warning(), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_retry_after_a_failed_read_leaves_different_rules_alone() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let yipd = fake_yipd(
            &socket_path,
            FakeSplit {
                get_script: [FakeGet::Fail, FakeGet::Fail].into(),
                ..cli_rules()
            },
        );
        let (state, _) = app_with_profile_a(dir.path(), socket_path);
        assert_eq!(
            state.resync_split_after_gap().await,
            ResyncOutcome::Unknown { retry: true }
        );
        let ms = std::time::Duration::from_millis;
        assert_eq!(
            state.retry_unknown_split(ms(10), ms(40)).await,
            ResyncOutcome::AskUser
        );
        let f = yipd.lock().unwrap();
        assert_eq!(f.pushes, 0, "CLI rules not overwritten");
        assert_eq!(f.cidrs, vec!["192.168.0.0/16".to_string()]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_retry_stops_on_a_gap_or_an_explicit_push() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let yipd = fake_yipd(
            &socket_path,
            FakeSplit {
                get_script: [FakeGet::Fail].into(),
                ..Default::default()
            },
        );
        let (state, _) = app_with_profile_a(dir.path(), socket_path);
        let ms = std::time::Duration::from_millis;
        let (outcome, ()) = tokio::join!(state.retry_unknown_split(ms(200), ms(400)), async {
            tokio::time::sleep(ms(20)).await;
            state.note_yipd_gap();
        });
        assert_eq!(outcome, ResyncOutcome::Stopped);
        assert_eq!(yipd.lock().unwrap().pushes, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_a_timeout_after_yipd_applied_the_rules_counts_as_applied() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let yipd = fake_yipd(
            &socket_path,
            FakeSplit {
                set_hang_after_apply: true,
                ..cli_rules()
            },
        );
        let (state, _) = app_with_profile_a(dir.path(), socket_path);
        let applied = state.sync_split_to_active().await.unwrap();
        assert_eq!(applied.cidrs, vec!["10.0.0.0/8".to_string()]);
        let f = yipd.lock().unwrap();
        assert_eq!(f.pushes, 1, "no \"off\" after the timeout");
        assert!(f.enabled && f.cidrs == vec!["10.0.0.0/8".to_string()]);
        drop(f);
        assert_eq!(state.split_warning(), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_a_timeout_with_an_unreadable_state_leaves_yipd_alone() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let yipd = fake_yipd(
            &socket_path,
            FakeSplit {
                set_hang_without_apply: true,
                get_hang: true,
                ..cli_rules()
            },
        );
        let (state, _) = app_with_profile_a(dir.path(), socket_path);
        let err = state.sync_split_to_active().await.unwrap_err();
        assert!(err.contains("unknown and was left as it is"), "{err}");
        let f = yipd.lock().unwrap();
        assert_eq!(f.pushes, 1, "no \"off\" pushed over an unknown state");
        assert_eq!(f.cidrs, vec!["192.168.0.0/16".to_string()]);
        drop(f);
        assert!(state.split_warning().unwrap().contains("unknown"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_a_push_for_a_profile_no_longer_active_is_not_sent() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let yipd = fake_yipd(&socket_path, FakeSplit::default());
        let (state, _) = app_with_profile_a(dir.path(), socket_path);
        // Decided for another profile; A is active now.
        let _turn = state.split_push_lock.lock().await;
        assert!(state.sync_split_locked(Some("other")).await.is_err());
        assert_eq!(yipd.lock().unwrap().pushes, 0);
        assert_eq!(state.split_warning(), None);
    }

    #[tokio::test]
    async fn test_resync_clears_the_warning_of_a_connect_while_yipd_was_down() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let state = AppState::new(
            IpcClient::new(socket_path.clone()).with_trust(test_trust()),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        // The default case: no split settings, Connect while yipd is stopped.
        let a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        assert!(a.split_tunnel.is_none());
        {
            let mut store = state.profiles.lock().unwrap();
            store.add(a.clone()).unwrap();
            store.set_active(Some(a.id.clone())).unwrap();
        }
        assert!(state.connect_profile_inner(&a.id).await.is_err());
        assert!(state.split_warning().unwrap().contains("not applied"));
        // yipd starts with split off, like the profile: in sync, the
        // warning goes, and nothing is sent.
        let _mock = MockYipd::bind(&socket_path).await.unwrap();
        assert_eq!(state.resync_split_after_gap().await, ResyncOutcome::InSync);
        assert_eq!(state.split_warning(), None);
        // No warning and no settings now: the next gap is skipped.
        assert_eq!(
            state.resync_split_after_gap().await,
            ResyncOutcome::NotNeeded
        );
    }

    #[tokio::test]
    async fn test_a_warning_never_overwrites_different_cli_rules() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let state = AppState::new(
            IpcClient::new(socket_path.clone()).with_trust(test_trust()),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        {
            let mut store = state.profiles.lock().unwrap();
            store.add(a.clone()).unwrap();
            store.set_active(Some(a.id.clone())).unwrap();
        }
        assert!(state.connect_profile_inner(&a.id).await.is_err());
        assert!(state.split_warning().is_some());
        // yipd starts and someone sets rules with the CLI: kept.
        let _mock = MockYipd::bind(&socket_path).await.unwrap();
        let cli = split(true, &["10.0.0.0/8"]);
        state.push_split_to_yipd(&cli).await.unwrap();
        assert_eq!(state.resync_split_after_gap().await, ResyncOutcome::AskUser);
        let d = state.client.get_split_tunnel().await.unwrap();
        assert!(d.enabled && d.cidrs == vec!["10.0.0.0/8".to_string()]);
    }

    #[test]
    fn test_gap_action_compares_first() {
        let yipd = |enabled: bool, mode: &str, cidrs: &[&str]| DaemonSplitTunnelStatus {
            enabled,
            mode: mode.into(),
            cidrs: cidrs.iter().map(|c| c.to_string()).collect(),
            ..Default::default()
        };
        let own = split(true, &["10.0.0.0/8", "172.16.0.0/12"]);
        // No split settings: nothing, whatever yipd holds.
        assert_eq!(
            gap_action(None, &yipd(true, "exclude", &["1.0.0.0/8"])),
            GapAction::Nothing
        );
        // Same rules (any order): nothing.
        assert_eq!(
            gap_action(
                Some(&own),
                &yipd(true, "exclude", &["172.16.0.0/12", "10.0.0.0/8"])
            ),
            GapAction::Nothing
        );
        // yipd off (restarted): push.
        assert_eq!(
            gap_action(Some(&own), &yipd(false, "exclude", &[])),
            GapAction::Push
        );
        // Different rules or mode: ask.
        assert_eq!(
            gap_action(Some(&own), &yipd(true, "exclude", &["10.0.0.0/8"])),
            GapAction::AskUser
        );
        assert_eq!(
            gap_action(
                Some(&own),
                &yipd(true, "include", &["10.0.0.0/8", "172.16.0.0/12"])
            ),
            GapAction::AskUser
        );
        // Both off: nothing.
        assert_eq!(
            gap_action(
                Some(&split(false, &["10.0.0.0/8"])),
                &yipd(false, "exclude", &[])
            ),
            GapAction::Nothing
        );
    }

    #[test]
    fn test_gap_tracker_checks_once_per_return_of_yipd() {
        let mut gap = YipdGapTracker::default();
        assert!(gap.yipd_seen(), "app start counts as a gap");
        assert!(!gap.yipd_seen());
        assert!(!gap.yipd_seen());
        // The stream ended (even a quick yipd restart): checked again.
        gap.gap();
        assert!(gap.yipd_seen());
        assert!(!gap.yipd_seen());
    }

    #[tokio::test]
    async fn test_tray_errors_are_kept_for_the_window_once() {
        let dir = tempdir().unwrap();
        let state = AppState::new(
            IpcClient::new(dir.path().join("no-yipd.sock")),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        assert_eq!(state.take_tray_error(), None);
        state.report_tray_error("Switched, but could not save the active profile: x".into());
        assert!(state.take_tray_error().unwrap().contains("could not save"));
        assert_eq!(state.take_tray_error(), None);
    }

    #[tokio::test]
    async fn test_resync_leaves_cli_rules_alone_without_split_settings() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let _mock = MockYipd::bind(&socket_path).await.unwrap();
        let state = AppState::new(
            IpcClient::new(socket_path).with_trust(test_trust()),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        // Rules set with the CLI, no profile active: left alone.
        let cli = split(true, &["10.0.0.0/8"]);
        state.push_split_to_yipd(&cli).await.unwrap();
        assert_eq!(
            state.resync_split_after_gap().await,
            ResyncOutcome::NotNeeded
        );
        // Active profile without split settings: still left alone.
        let a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        assert!(a.split_tunnel.is_none());
        {
            let mut store = state.profiles.lock().unwrap();
            store.add(a.clone()).unwrap();
            store.set_active(Some(a.id.clone())).unwrap();
        }
        assert_eq!(
            state.resync_split_after_gap().await,
            ResyncOutcome::NotNeeded
        );
        let d = state.client.get_split_tunnel().await.unwrap();
        assert!(
            d.enabled && d.cidrs == vec!["10.0.0.0/8".to_string()],
            "CLI rules kept"
        );
        assert_eq!(state.split_warning(), None);
    }

    #[tokio::test]
    async fn test_split_push_on_switch_delete_and_restore() {
        use yip_core::mock::SplitRefusal;
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let mock = MockYipd::bind(&socket_path).await.unwrap();
        let state = AppState::new(
            IpcClient::new(socket_path).with_trust(test_trust()),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let mut a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        a.split_tunnel = Some(split(true, &["10.0.0.0/8"]));
        let mut b = Profile::new("B".into(), "net-b".into(), RouteMode::MeshOnly);
        b.split_tunnel = Some(split(true, &["192.168.0.0/16"]));
        let (a_id, b_id) = (a.id.clone(), b.id.clone());
        state.save_profile_inner(a.clone()).unwrap();
        state.save_profile_inner(b.clone()).unwrap();

        // Only what yipd enforces is sent: an app given as a path would make
        // yipd refuse the whole push for a normal user.
        state.connect_profile_inner(&a_id).await.unwrap();
        let d = state.client.get_split_tunnel().await.unwrap();
        assert!(d.enabled);
        assert_eq!(d.cidrs, vec!["10.0.0.0/8".to_string()]);
        assert!(d.domains.is_empty() && d.apps.is_empty());
        assert_eq!(state.split_warning(), None);

        // yipd refuses B's rules: the switch still happens, the error says
        // so, and "off" is pushed so A's rules do not linger.
        mock.set_split_refusal(SplitRefusal::Enabled);
        let err = state.connect_profile_inner(&b_id).await.unwrap_err();
        assert!(err.starts_with("Switched profile, but"), "{err}");
        assert!(err.contains("turned off in yipd"), "{err}");
        assert!(state.is_active_profile(&b_id));
        let d = state.client.get_split_tunnel().await.unwrap();
        assert!(!d.enabled && d.cidrs.is_empty());
        assert!(state.split_warning().unwrap().contains("turned off"));
        // The split card's save reports the same.
        let upd = state
            .update_split_tunnel_config_inner(&b_id, split(true, &["192.168.0.0/16"]))
            .await
            .unwrap();
        assert!(!upd.applied);
        assert!(
            upd.message.contains("turned off in yipd"),
            "{}",
            upd.message
        );

        // yipd refuses even "off": say the previous rules may remain.
        mock.set_split_refusal(SplitRefusal::All);
        let err = state.connect_profile_inner(&a_id).await.unwrap_err();
        assert!(
            err.contains("may still apply the previous network's rules"),
            "{err}"
        );
        assert!(state.split_warning().unwrap().contains("failed too"));

        // Accepted again: the warning goes away.
        mock.set_split_refusal(SplitRefusal::None);
        state.connect_profile_inner(&a_id).await.unwrap();
        assert_eq!(state.split_warning(), None);

        // A hand-edited profiles.json with a bad CIDR is never sent.
        {
            let mut store = state.profiles.lock().unwrap();
            let mut bad = b.clone();
            bad.split_tunnel = Some(split(true, &["10.0.0.0/33"]));
            store.replace(bad).unwrap();
        }
        let err = state.connect_profile_inner(&b_id).await.unwrap_err();
        assert!(err.contains("Invalid CIDR"), "{err}");
        // Not sent, and no "off" either: yipd keeps the rules it had.
        let d = state.client.get_split_tunnel().await.unwrap();
        assert!(d.enabled && d.cidrs == vec!["10.0.0.0/8".to_string()]);
        let w = state.split_warning().unwrap();
        assert!(
            w.contains("yipd keeps the rules it had")
                && w.contains("previous network's")
                && w.contains("10.0.0.0/33"),
            "{w}"
        );
        assert!(err.starts_with("Switched profile, but"), "{err}");
        state.save_profile_inner(b.clone()).unwrap();

        // Concurrent switches: yipd ends with the rules of the profile that
        // ended up active.
        for _ in 0..10 {
            let (_, _) = tokio::join!(
                state.connect_profile_inner(&a_id),
                state.connect_profile_inner(&b_id)
            );
            let active = state.profiles.lock().unwrap().get_active().unwrap().clone();
            let d = state.client.get_split_tunnel().await.unwrap();
            assert_eq!(d.cidrs, active.split_tunnel.unwrap().cidrs);
        }

        // Restoring over the active profile pushes its (new) rules.
        state.connect_profile_inner(&a_id).await.unwrap();
        {
            let mut store = state.profiles.lock().unwrap();
            let mut restored = a.clone();
            restored.split_tunnel = Some(split(true, &["172.16.0.0/12"]));
            store.replace(restored).unwrap();
        }
        state.resync_if_active(&b_id).await;
        assert_eq!(
            state.client.get_split_tunnel().await.unwrap().cidrs,
            vec!["10.0.0.0/8".to_string()],
            "not active: nothing pushed"
        );
        state.resync_if_active(&a_id).await;
        assert_eq!(
            state.client.get_split_tunnel().await.unwrap().cidrs,
            vec!["172.16.0.0/12".to_string()]
        );

        // Deleting a non-active profile leaves yipd alone; deleting the
        // active one clears its rules.
        assert!(state.delete_profile_synced(&b_id).await.unwrap());
        assert!(state.client.get_split_tunnel().await.unwrap().enabled);
        assert!(state.delete_profile_synced(&a_id).await.unwrap());
        let d = state.client.get_split_tunnel().await.unwrap();
        assert!(!d.enabled && d.cidrs.is_empty());
    }

    #[test]
    fn test_restore_preview_is_safe_and_checked() {
        let dir = tempdir().unwrap();
        let state = AppState::new(
            IpcClient::new(dir.path().join("no-yipd.sock")),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let phrase = state.generate_node_mnemonic_inner(None).unwrap().phrase;
        let keyed = |name: &str, network: &str| {
            let mut p = Profile::new(name.into(), network.into(), RouteMode::MeshOnly);
            p.local_private_hex = Some("11".repeat(32));
            p.member_sign_private_hex = Some("22".repeat(32));
            p
        };
        let sealed = |p: &Profile| {
            yip_core::key_backup::seal_profile_keys(p, &phrase, "")
                .unwrap()
                .to_text()
                .unwrap()
        };
        let printable = |s: &str| s.chars().all(|c| c == '\n' || (' '..='~').contains(&c));

        // Hostile text: every value from the file is shown escaped.
        let mut hostile = keyed("Home\u{202e}txt.exe\u{200b}", "net-hostile");
        hostile.relays = vec!["relay\u{0007}:443".into()];
        let pv = state
            .preview_key_backup_inner(&phrase, None, &sealed(&hostile))
            .unwrap();
        assert_eq!(pv.profile_name, "Home\\u{202e}txt.exe\\u{200b}");
        assert!(printable(&pv.profile_name) && printable(&pv.created_at));
        for s in &pv.settings {
            assert!(printable(&s.value), "{}: {:?}", s.field, s.value);
        }

        // Split rules that would not pass the editor (a hand-edited CIDR):
        // never sealed, never marked verified, but a restore still returns
        // the keys with the bad section reset, and says so.
        let mut bad = keyed("Bad CIDR", "net-bad");
        bad.split_tunnel = Some(SplitTunnelConfig {
            enabled: true,
            mode: SplitMode::Exclude,
            cidrs: vec!["10.0.0.0/33\u{202e}".into()],
            domains: vec![],
            apps: vec![],
        });
        let words: Vec<String> = phrase.split_whitespace().map(String::from).collect();
        let answers: Vec<(usize, String)> = yip_core::mnemonic::create_backup_quiz(&phrase, 3)
            .unwrap()
            .questions
            .iter()
            .map(|q| (q.slot, words[q.slot - 1].clone()))
            .collect();
        state.save_profile_inner(bad.clone()).unwrap();
        let err = state
            .create_key_backup_inner(&bad.id, &phrase, None, &answers)
            .unwrap_err();
        assert!(
            err.contains("Invalid CIDR") && !err.contains('\u{202e}'),
            "{err}"
        );
        let bad_text = sealed(&bad);
        let err = state
            .verify_key_backup_inner(&bad.id, &bad_text, &phrase, None)
            .unwrap_err();
        assert!(err.contains("not marked verified"), "{err}");
        assert!(
            !state
                .get_mnemonic_backup_status_inner(&bad.id)
                .unwrap()
                .backed_up
        );
        state.delete_profile_inner(&bad.id).unwrap();

        let pv = state
            .preview_key_backup_inner(&phrase, None, &bad_text)
            .unwrap();
        assert_eq!(pv.reset_settings.len(), 1, "{:?}", pv.reset_settings);
        assert!(pv.reset_settings[0].contains("split tunnel"));
        // The bad value from the file is shown escaped.
        assert!(
            pv.reset_settings[0].contains("\\u{202e}")
                && !pv.reset_settings[0].contains('\u{202e}'),
            "{:?}",
            pv.reset_settings
        );
        let split = pv
            .settings
            .iter()
            .find(|s| s.field == "split_enabled")
            .unwrap();
        assert_eq!(split.value, "none");
        let restored = state
            .restore_node_from_mnemonic_inner(
                &phrase,
                None,
                &bad_text,
                &yip_core::key_backup::backup_text_hash(&bad_text),
                None,
                true,
            )
            .unwrap();
        assert_eq!(restored.reset_settings, pv.reset_settings);
        let saved = state.list_profiles_inner().unwrap();
        let saved = saved.iter().find(|p| p.id == bad.id).unwrap();
        assert_eq!(
            saved.local_private_hex, bad.local_private_hex,
            "keys restored"
        );
        assert!(saved.split_tunnel.is_none(), "bad section reset");
        state.delete_profile_inner(&bad.id).unwrap();
        assert!(state.list_profiles_inner().unwrap().is_empty());

        // Same name (or network) as another profile with a different id:
        // the preview warns, and the existing profile is not "replaced".
        let mine = keyed("Home", "net-mine");
        state.save_profile_inner(mine.clone()).unwrap();
        let lookalike = keyed("home", "net-other");
        assert_ne!(lookalike.id, mine.id);
        let pv = state
            .preview_key_backup_inner(&phrase, None, &sealed(&lookalike))
            .unwrap();
        assert!(pv.existing.is_none());
        assert_eq!(pv.similar_profiles.len(), 1);
        assert!(pv.similar_profiles[0].same_name && !pv.similar_profiles[0].same_network);
        let same_net = keyed("Elsewhere", "net-mine");
        let pv = state
            .preview_key_backup_inner(&phrase, None, &sealed(&same_net))
            .unwrap();
        assert!(pv.similar_profiles[0].same_network);
        let unrelated = keyed("Unrelated", "net-unrelated");
        let pv = state
            .preview_key_backup_inner(&phrase, None, &sealed(&unrelated))
            .unwrap();
        assert!(pv.similar_profiles.is_empty());
    }

    #[test]
    fn test_ticket_import_keeps_keys_and_confirms_lookalikes() {
        let dir = tempdir().unwrap();
        let state = AppState::new(
            IpcClient::new(dir.path().join("no-yipd.sock")),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let ticket = serde_json::json!({
            "v": 1,
            "name": "Office",
            "network_id": "00112233445566778899aabbccddeeff",
            "endpoint": "198.51.100.7:51820",
            "overlay_ipv6": "fd00:7969:70::9/64",
            "ca_public": "44".repeat(32),
            "cert": "deadbeef",
            "roots": "f00d",
            "local_private": "11".repeat(32),
            "member_sign_private": "22".repeat(32),
            "obf_psk": "33".repeat(32),
        })
        .to_string();

        // An existing profile with the same name and network ID (so the same
        // `Profile::new` id) and its own keys: the import must not touch it.
        let mut existing = Profile::new(
            "Office".into(),
            "00112233445566778899aabbccddeeff".into(),
            RouteMode::MeshOnly,
        );
        existing.local_private_hex = Some("aa".repeat(32));
        existing.member_sign_private_hex = Some("bb".repeat(32));
        let existing_id = existing.id.clone();
        state.save_profile_inner(existing.clone()).unwrap();
        let pv = state.preview_ticket_import_inner(&ticket).unwrap();
        assert!(pv.needs_confirmation && pv.similar_profiles[0].same_name);
        assert!(state
            .import_ticket_inner(&ticket, &pv.ticket_hash, false)
            .is_err());
        let other = state
            .import_ticket_inner(&ticket, &pv.ticket_hash, true)
            .unwrap();
        assert_ne!(other, existing_id);
        let kept = state.list_profiles_inner().unwrap();
        assert_eq!(kept.len(), 2);
        assert_eq!(
            kept.iter().find(|p| p.id == existing_id).unwrap(),
            &existing,
            "untouched"
        );
        assert!(state.delete_profile_inner(&existing_id).unwrap());
        assert!(state.delete_profile_inner(&other).unwrap());
        // Adding never replaces, whoever calls it.
        state.add_profile_inner(existing.clone()).unwrap();
        assert!(state.add_profile_inner(existing.clone()).is_err());
        assert!(state.delete_profile_inner(&existing_id).unwrap());

        let pv = state.preview_ticket_import_inner(&ticket).unwrap();
        assert!(pv.has_keys);
        assert_eq!(pv.route_mode, "MeshOnly");
        assert!(pv.unusual_settings.is_empty(), "{:?}", pv.unusual_settings);
        // Every non-default setting is listed; keys only as present.
        let fields: Vec<&str> = pv.settings.iter().map(|s| s.field.as_str()).collect();
        for f in [
            "endpoint",
            "assigned_ip",
            "ca_root_pubkey",
            "roots",
            "member_cert",
        ] {
            assert!(fields.contains(&f), "{f}: {fields:?}");
        }
        assert!(pv
            .settings
            .iter()
            .all(|s| !s.value.contains(&"11".repeat(32))));
        assert!(!pv.needs_confirmation && pv.similar_profiles.is_empty());
        assert!(
            state.list_profiles_inner().unwrap().is_empty(),
            "a preview saves nothing"
        );
        assert!(state
            .import_ticket_inner(&format!("{ticket} "), &pv.ticket_hash, false)
            .is_err());

        let id = state
            .import_ticket_inner(&ticket, &pv.ticket_hash, false)
            .unwrap();
        let saved = state.list_profiles_inner().unwrap();
        let p = saved.iter().find(|p| p.id == id).unwrap();
        // Every credential the ticket carried is kept.
        assert_eq!(
            p.local_private_hex.as_deref(),
            Some("11".repeat(32).as_str())
        );
        assert_eq!(
            p.member_sign_private_hex.as_deref(),
            Some("22".repeat(32).as_str())
        );
        assert_eq!(p.obf_psk_hex.as_deref(), Some("33".repeat(32).as_str()));
        assert_eq!(p.member_cert_hex.as_deref(), Some("deadbeef"));
        assert_eq!(p.ca_root_pubkey.as_deref(), Some("44".repeat(32).as_str()));
        assert_eq!(p.roots_hex.as_deref(), Some("f00d"));
        assert_eq!(p.endpoint.as_deref(), Some("198.51.100.7:51820"));
        // So the imported profile can be backed up.
        assert_eq!(
            current_backup_status(p).fingerprint,
            key_fingerprint(p).unwrap()
        );

        // The same ticket again: same network, so the import needs confirming.
        let pv2 = state.preview_ticket_import_inner(&ticket).unwrap();
        assert!(pv2.needs_confirmation && pv2.similar_profiles[0].same_network);
        let err = state
            .import_ticket_inner(&ticket, &pv2.ticket_hash, false)
            .unwrap_err();
        assert!(err.contains("confirm"), "{err}");
        let id2 = state
            .import_ticket_inner(&ticket, &pv2.ticket_hash, true)
            .unwrap();
        assert_ne!(id, id2);
        assert_eq!(state.list_profiles_inner().unwrap().len(), 2);

        // A whole-profile JSON cannot pick an existing id or a backup status.
        let mut forged = p.clone();
        forged.name = "Forged".into();
        forged.network_id = "ffeeddccbbaa99887766554433221100".into();
        forged.mnemonic_backup = Some(MnemonicBackupStatus {
            profile_id: id.clone(),
            backed_up: true,
            verified_at: None,
            fingerprint: "x".into(),
        });
        let forged_text = serde_json::to_string(&forged).unwrap();
        let pv3 = state.preview_ticket_import_inner(&forged_text).unwrap();
        let id3 = state
            .import_ticket_inner(&forged_text, &pv3.ticket_hash, false)
            .unwrap();
        assert_ne!(id3, id);
        let all = state.list_profiles_inner().unwrap();
        assert_eq!(all.len(), 3);
        assert!(all
            .iter()
            .find(|q| q.id == id3)
            .unwrap()
            .mnemonic_backup
            .is_none());
        assert_eq!(all.iter().find(|q| q.id == id).unwrap().name, "Office");

        // Malformed keys and bad split rules are refused before saving.
        let bad_key = ticket.replace(&"11".repeat(32), "zz");
        assert!(state
            .preview_ticket_import_inner(&bad_key)
            .unwrap_err()
            .contains("keys are invalid"));
        let mut bad_split = forged.clone();
        bad_split.split_tunnel = Some(SplitTunnelConfig {
            enabled: true,
            mode: SplitMode::Exclude,
            cidrs: vec!["10.0.0.0/33".into()],
            domains: vec![],
            apps: vec![],
        });
        let bad_split = serde_json::to_string(&bad_split).unwrap();
        assert!(state
            .preview_ticket_import_inner(&bad_split)
            .unwrap_err()
            .contains("settings are invalid"));

        // A parameter or field given twice is refused.
        let dup_param = "yip://join?name=a&net=b&network_id=c";
        assert!(state
            .preview_ticket_import_inner(dup_param)
            .unwrap_err()
            .contains("Duplicate parameter"));
        let dup_field = format!(
            r#"{{"name":"x","network_id":"y","local_private":"{}","local_private":"{}"}}"#,
            "11".repeat(32),
            "aa".repeat(32)
        );
        assert!(state
            .preview_ticket_import_inner(&dup_field)
            .unwrap_err()
            .contains("duplicate field"));
        let dup_unknown = r#"{"name":"x","network_id":"y","relays":["a:1"],"relays":["b:2"]}"#;
        assert!(state.preview_ticket_import_inner(dup_unknown).is_err());

        // Settings beyond a normal ticket (here an exit gateway) are shown
        // and need confirming.
        let exit = serde_json::json!({
            "name": "Exit",
            "network_id": "1234",
            "exit_gateway_endpoint": "203.0.113.9:51820",
        })
        .to_string();
        let pv = state.preview_ticket_import_inner(&exit).unwrap();
        assert!(pv.needs_confirmation);
        assert_eq!(
            pv.unusual_settings,
            vec!["exit_gateway_endpoint".to_string()]
        );
        assert!(pv
            .settings
            .iter()
            .any(|s| s.field == "exit_gateway_endpoint" && s.value == "203.0.113.9:51820"));
        let err = state
            .import_ticket_inner(&exit, &pv.ticket_hash, false)
            .unwrap_err();
        assert!(err.contains("exit_gateway_endpoint"), "{err}");
        assert!(state
            .import_ticket_inner(&exit, &pv.ticket_hash, true)
            .is_ok());
    }

    #[test]
    fn test_web_view_never_gets_secrets_and_cannot_change_them() {
        let dir = tempdir().unwrap();
        let state = AppState::new(
            IpcClient::new(dir.path().join("no-yipd.sock")),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let mut p = Profile::new("Keyed".into(), "net-k".into(), RouteMode::MeshOnly);
        p.local_private_hex = Some("11".repeat(32));
        p.member_sign_private_hex = Some("22".repeat(32));
        p.obf_psk_hex = Some("33".repeat(32));
        p.control_ticket = Some("tkt".into());
        state.save_profile_inner(p.clone()).unwrap();

        let listed = state.list_profiles_for_ui_inner().unwrap();
        let json = serde_json::to_string(&listed).unwrap();
        for secret in [
            "11".repeat(32),
            "22".repeat(32),
            "33".repeat(32),
            "tkt".into(),
        ] {
            assert!(!json.contains(&secret), "secret sent to the web view");
        }
        let s = &listed[0].secrets;
        assert!(
            s.local_private_key && s.member_signing_key && s.obfuscation_key && s.control_ticket
        );
        assert!(!s.control_signing_key);

        // The UI edits a setting and sends the profile back without keys:
        // the stored keys stay.
        let mut edited: Profile =
            serde_json::from_value(serde_json::to_value(&listed[0]).unwrap()).unwrap();
        edited.auto_connect = true;
        state.save_profile_from_ui_inner(edited.clone()).unwrap();
        let stored = &state.list_profiles_inner().unwrap()[0];
        assert!(stored.auto_connect);
        assert_eq!(stored.local_private_hex, p.local_private_hex);
        assert_eq!(stored.control_ticket, p.control_ticket);
        // Nor can it set keys.
        edited.local_private_hex = Some("44".repeat(32));
        state.save_profile_from_ui_inner(edited).unwrap();
        assert_eq!(
            state.list_profiles_inner().unwrap()[0].local_private_hex,
            p.local_private_hex
        );
        let mut new = Profile::new("New".into(), "net-n".into(), RouteMode::MeshOnly);
        new.local_private_hex = Some("55".repeat(32));
        state.add_profile_from_ui_inner(new.clone()).unwrap();
        let added = state
            .list_profiles_inner()
            .unwrap()
            .into_iter()
            .find(|x| x.id == new.id)
            .unwrap();
        assert_eq!(added.local_private_hex, None);
    }

    #[test]
    fn test_yipd_network_mismatch_is_reported() {
        assert_eq!(yipd_network_mismatch(Some("ABCD"), Some("abcd")), None);
        // yipd without CA membership reports an empty id: unknown.
        assert_eq!(yipd_network_mismatch(Some(""), Some("abcd")), None);
        assert_eq!(yipd_network_mismatch(Some("  "), Some("abcd")), None);
        assert_eq!(yipd_network_mismatch(Some("abcd"), Some("")), None);
        assert_eq!(yipd_network_mismatch(None, Some("abcd")), None);
        assert_eq!(yipd_network_mismatch(Some("abcd"), None), None);
        let w = yipd_network_mismatch(Some("e4f892a0"), Some("net-\u{202e}b")).unwrap();
        assert!(w.contains("yipd stays on network e4f892a0"), "{w}");
        assert!(w.contains("\\u{202e}"), "{w}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn network_warning_follows_yipds_status_from_app_start_until_fixed() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("yipd.sock");
        let (state, _a) = app_with_profile_a(dir.path(), sock.clone());
        let fake = fake_yipd(
            &sock,
            FakeSplit {
                network_id: Some("net-b".into()),
                ..cli_rules()
            },
        );

        // App start: no connect yet, the first status refresh shows it.
        assert_eq!(state.network_warning(), None);
        state.get_status_inner().await.unwrap();
        let w = state
            .network_warning()
            .expect("yipd runs net-b, A is net-a");
        assert!(w.contains("yipd stays on network net-b"), "{w}");

        // yipd fixed (and restarted) on A's network: the next refresh clears it.
        fake.lock().unwrap().network_id = Some("net-a".into());
        state.get_status_inner().await.unwrap();
        assert_eq!(state.network_warning(), None);

        // yipd without CA membership reports an empty id: no banner.
        fake.lock().unwrap().network_id = Some(String::new());
        state.get_status_inner().await.unwrap();
        assert_eq!(state.network_warning(), None);

        // An older yipd that sends no id: unknown, no banner either.
        fake.lock().unwrap().network_id = None;
        state.get_status_inner().await.unwrap();
        assert_eq!(state.network_warning(), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn network_warning_is_dropped_when_yipd_cannot_be_reached() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("yipd.sock");
        let (state, _a) = app_with_profile_a(dir.path(), sock.clone());
        let fake = fake_yipd(
            &sock,
            FakeSplit {
                network_id: Some("net-b".into()),
                ..cli_rules()
            },
        );
        state.get_status_inner().await.unwrap();
        assert!(state.network_warning().is_some());
        drop(fake);
        std::fs::remove_file(&sock).unwrap();
        assert!(state.get_status_inner().await.is_err());
        assert_eq!(state.network_warning(), None, "yipd's network is unknown");
    }

    #[test]
    fn test_split_warning_is_shown_only_for_its_profile() {
        let dir = tempdir().unwrap();
        let state = AppState::new(
            IpcClient::new(dir.path().join("no-yipd.sock")),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        let b = Profile::new("B".into(), "net-b".into(), RouteMode::MeshOnly);
        state.save_profile_inner(a.clone()).unwrap();
        state.save_profile_inner(b.clone()).unwrap();
        state
            .profiles
            .lock()
            .unwrap()
            .set_active(Some(a.id.clone()))
            .unwrap();
        state.set_split_warning(Some(a.id.clone()), Some("refused".into()));
        assert_eq!(state.split_warning().as_deref(), Some("refused"));
        state
            .profiles
            .lock()
            .unwrap()
            .set_active(Some(b.id.clone()))
            .unwrap();
        assert_eq!(state.split_warning(), None, "not next to B's rules");
        assert_eq!(state.active_profile_id(), Some(b.id.clone()));
    }

    #[tokio::test]
    async fn test_unreachable_yipd_after_a_tray_switch_warns() {
        let dir = tempdir().unwrap();
        let state = AppState::new(
            IpcClient::new(dir.path().join("no-yipd.sock")),
            ProfileStore::new(dir.path().join("profiles.json")),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        let a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        state.save_profile_inner(a.clone()).unwrap();
        // The tray marks the profile active, then connects.
        state
            .profiles
            .lock()
            .unwrap()
            .set_active(Some(a.id.clone()))
            .unwrap();
        assert!(state.connect_profile_inner(&a.id).await.is_err());
        assert!(state.split_warning().unwrap().contains("not applied"));
    }

    #[tokio::test]
    async fn test_unreachable_yipd_on_a_fresh_start_does_not_blame_another_network() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let a = Profile::new("A".into(), "net-a".into(), RouteMode::MeshOnly);
        {
            let mut store = ProfileStore::new(path.clone());
            store.add(a.clone()).unwrap();
            store.set_active(Some(a.id.clone())).unwrap();
            store.save().unwrap();
        }
        // The app starts with A already active and yipd down.
        let state = AppState::new(
            IpcClient::new(dir.path().join("no-yipd.sock")),
            ProfileStore::load(path).unwrap(),
            TelemetryEngine::new(30),
            Arc::new(yip_core::storage::InMemoryStore::new()),
        );
        assert!(state.connect_profile_inner(&a.id).await.is_err());
        let w = state.split_warning().unwrap_or_default();
        assert!(!w.contains("previous network"), "{w}");
    }

    #[test]
    fn test_tray_shows_split_warning() {
        let tip = crate::tray::with_split_warning("yip: Mesh".into(), Some("refused"));
        assert!(tip.contains("split rules NOT applied"));
        assert_eq!(crate::tray::with_split_warning("yip".into(), None), "yip");
        let long = "x".repeat(200);
        let label = crate::tray::split_warning_label(&long);
        assert!(label.starts_with("Split rules NOT applied: "));
        assert!(label.ends_with('…') && label.chars().count() < 120);
    }

    #[tokio::test]
    async fn test_commands_with_mock_daemon_and_profiles() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let profile_path = dir.path().join("profiles.json");

        let mock = MockYipd::bind(&socket_path).await.unwrap();

        let client = IpcClient::new(socket_path).with_trust(test_trust());
        let profiles = ProfileStore::new(profile_path);
        let telemetry = TelemetryEngine::new(30);

        let keyring = Arc::new(yip_core::storage::InMemoryStore::new());
        let state = AppState::new(client, profiles, telemetry, keyring);

        // 1. Before attaching, yipd answers but the app has no link.
        assert_eq!(state.tunnel_state(), TunnelState::Disconnected);
        let status = state.get_status_inner().await.unwrap();
        assert!(!status.connected);
        assert_eq!(status.overlay_ip.as_deref(), Some("fd00:yip:4f9a::2a"));

        // 2. Connect attaches the app to yipd and activates the profile
        let frames = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let f = Arc::clone(&frames);
        state.set_link_sink(Arc::new(move |u| {
            if matches!(u, LinkUpdate::Telemetry(..)) {
                f.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }));
        state.connect_profile_inner("prof-1").await.unwrap();
        // The link reports Connected once subscribed, before it has read
        // the first frame: wait for both.
        for _ in 0..200 {
            if state.tunnel_state() == TunnelState::Connected
                && frames.load(std::sync::atomic::Ordering::SeqCst) >= 1
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(state.tunnel_state(), TunnelState::Connected);
        assert!(frames.load(std::sync::atomic::Ordering::SeqCst) >= 1);
        // Attaching again while attached changes nothing.
        state.attach_daemon();
        assert_eq!(state.tunnel_state(), TunnelState::Connected);
        let status = state.get_status_inner().await.unwrap();
        assert!(status.connected);
        assert_eq!(status.overlay_ip.as_deref(), Some("fd00:yip:4f9a::2a"));

        // 3. List peers
        let peers = state.list_peers_inner().await.unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].name, "core-relay-us-east");

        // 4. Desktop disconnect detaches the app; yipd keeps the tunnel.
        state.disconnect_inner().await.unwrap();
        assert_eq!(state.tunnel_state(), TunnelState::Disconnected);
        assert!(!state.get_status_inner().await.unwrap().connected);
        // And attaching again works.
        state.attach_daemon();
        for _ in 0..200 {
            if state.tunnel_state() == TunnelState::Connected {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(state.tunnel_state(), TunnelState::Connected);
        state.detach_daemon();

        // 5. Profile management
        let prof = Profile::new(
            "MeshTest".to_string(),
            "net-123".to_string(),
            RouteMode::MeshOnly,
        );
        let prof_id = prof.id.clone();
        state.save_profile_inner(prof).unwrap();

        let list = state.list_profiles_inner().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, prof_id);

        let deleted = state.delete_profile_inner(&prof_id).unwrap();
        assert!(deleted);
        let list_after = state.list_profiles_inner().unwrap();
        assert!(list_after.is_empty());

        // 6. Telemetry & Diagnostics
        // With yipd's stream quiet there is no data: no rate (null, NO
        // DATA), not 0.0, and no invented samples.
        let telem = state.get_telemetry_inner().unwrap();
        assert!(telem.sparkline_samples.is_empty());
        assert_eq!(telem.down_mbps, None);
        assert_eq!(telem.up_mbps, None);
        let json = serde_json::to_value(&telem).unwrap();
        assert!(json["down_mbps"].is_null(), "sent to the UI as null");
        assert!(json["up_mbps"].is_null());
        assert_eq!(telem.avg_rtt_ms, None);
        assert_eq!(telem.fec_recovery_rate, 0.0);
        assert_eq!(telem.histogram.buckets.len(), 6);

        let diag_bundle = state.export_diagnostics_inner().await.unwrap();
        assert!(diag_bundle.contains("yip"));
        assert!(diag_bundle.contains("telemetry"));
        assert!(!diag_bundle.contains("2026-10-28T18:00:00Z"));
        assert!(diag_bundle.contains(env!("CARGO_PKG_VERSION")));

        // 7. Node certificate from yipd (no local CA)
        let prof2 = Profile::new(
            "CertTest".to_string(),
            "net-cert-456".to_string(),
            RouteMode::MeshOnly,
        );
        let prof2_id = prof2.id.clone();
        state.save_profile_inner(prof2).unwrap();

        let cert_info = state.check_certificate_inner().await;
        assert!(cert_info.available);
        assert!(cert_info.error.is_none());
        let cert_status = cert_info.status.clone().unwrap();
        assert_eq!(cert_status.ttl_remaining_secs, 43_200);
        assert!((cert_info.renewal_progress - 50.0).abs() < 0.01);
        assert!(!cert_info.is_due_for_renewal);
        assert!(!cert_info.is_expired);

        let renew = state.renew_certificate_inner().await.unwrap();
        assert_eq!(renew.message, "certificate renewal started");

        // 9. System Tray Preferences & Tooltip Formatting
        let default_prefs = state.tray_preferences();
        assert!(default_prefs.close_to_tray);
        assert!(!default_prefs.start_minimized);
        assert!(default_prefs.show_latency);

        let custom_prefs = TrayPreferences {
            close_to_tray: false,
            start_minimized: true,
            show_latency: false,
        };
        let updated_prefs = state.set_tray_preferences_inner(custom_prefs.clone());
        assert_eq!(updated_prefs, custom_prefs);
        assert_eq!(state.tray_preferences(), custom_prefs);

        let tooltip_online = crate::tray::format_tray_tooltip(
            true,
            Some("fd00:yip:4f9a::2a"),
            Some("femboy-mesh"),
            Some(6.2),
            true,
        );
        assert!(tooltip_online.contains("fd00:yip:4f9a::2a"));
        assert!(tooltip_online.contains("6.2 ms"));
        // Measured below 1 ms: "<1 ms"; not measured: no figure at all.
        let lan = crate::tray::format_tray_tooltip(true, Some("fd00::1"), None, Some(0.0), true);
        assert!(lan.contains("<1 ms RTT"), "{lan}");
        let unmeasured = crate::tray::format_tray_tooltip(true, Some("fd00::1"), None, None, true);
        assert!(unmeasured.ends_with("Connected"), "{unmeasured}");

        let tooltip_offline =
            crate::tray::format_tray_tooltip(false, None, Some("femboy-mesh"), None, true);
        assert!(tooltip_offline.contains("Disconnected"));

        // 10. Split-Tunneling Configuration & Route Evaluation
        use yip_core::profile::SplitMode;
        // Make prof2 active
        state
            .profiles
            .lock()
            .unwrap()
            .set_active(Some(prof2_id.clone()))
            .unwrap();

        let default_split = state.get_split_tunnel_config_inner(&prof2_id).unwrap();
        assert!(!default_split.enabled);
        assert_eq!(default_split.mode, SplitMode::Exclude);

        let active_split_cfg = SplitTunnelConfig {
            enabled: true,
            mode: SplitMode::Exclude,
            cidrs: vec!["10.0.0.0/8".into()],
            domains: vec!["*.streaming.corp".into()],
            apps: vec!["discord".into()],
        };
        let update = state
            .update_split_tunnel_config_inner(&prof2_id, active_split_cfg.clone())
            .await
            .unwrap();
        assert!(update.profile.profile.split_tunnel.is_some());
        assert!(update.applied, "{}", update.message);
        assert!(update.message.contains("blocked"));
        let daemon_split = state.client.get_split_tunnel().await.unwrap();
        assert_eq!(daemon_split.cidrs, vec!["10.0.0.0/8".to_string()]);

        // Only what yipd applied is counted: CIDRs, not domains or apps.
        let telem_snap = state.get_telemetry_inner().unwrap();
        assert_eq!(telem_snap.bypass_stats.active_excluded_cidrs, 1);
        assert_eq!(telem_snap.bypass_stats.active_excluded_domains, 0);
        assert_eq!(telem_snap.bypass_stats.active_excluded_apps, 0);

        // Include mode: yipd blocks everything outside the CIDRs.
        let mut include_cfg = active_split_cfg.clone();
        include_cfg.mode = SplitMode::Include;
        let include = state
            .update_split_tunnel_config_inner(&prof2_id, include_cfg)
            .await
            .unwrap();
        assert!(include.applied);
        assert!(
            include
                .message
                .contains("all traffic outside these CIDRs is blocked"),
            "{}",
            include.message
        );
        assert_eq!(
            state.client.get_split_tunnel().await.unwrap().mode,
            "include"
        );

        // Disabled: nothing is enforced, and the message says so.
        let mut off_cfg = active_split_cfg.clone();
        off_cfg.enabled = false;
        let off = state
            .update_split_tunnel_config_inner(&prof2_id, off_cfg)
            .await
            .unwrap();
        assert!(off.applied);
        assert!(off.message.contains("split tunnel off"), "{}", off.message);
        assert!(!off.message.contains("blocked"));
        assert!(!state.client.get_split_tunnel().await.unwrap().enabled);
        assert_eq!(
            state
                .get_telemetry_inner()
                .unwrap()
                .bypass_stats
                .active_excluded_cidrs,
            0
        );

        // Back to the Exclude rules for the checks below.
        state
            .update_split_tunnel_config_inner(&prof2_id, active_split_cfg.clone())
            .await
            .unwrap();

        // Switching to another network replaces yipd's split rules with that
        // profile's (none), and switching back restores prof2's.
        let other_net = Profile::new(
            "Other".into(),
            "aabbccddeeff00112233445566778899".into(),
            yip_core::profile::RouteMode::MeshOnly,
        );
        let other_id = other_net.id.clone();
        state.save_profile_inner(other_net).unwrap();
        state.connect_profile_inner(&other_id).await.unwrap();
        assert!(!state.client.get_split_tunnel().await.unwrap().enabled);
        state.connect_profile_inner(&prof2_id).await.unwrap();
        let back = state.client.get_split_tunnel().await.unwrap();
        assert!(back.enabled);
        assert_eq!(back.cidrs, vec!["10.0.0.0/8".to_string()]);
        state.delete_profile_inner(&other_id).unwrap();

        // Route evaluation: matching IP -> false (bypass), non-matching IP -> true (overlay)
        let route_match_ip = state
            .evaluate_split_route_inner(&prof2_id, Some("10.1.2.3"), None, None)
            .unwrap();
        assert!(!route_match_ip);

        let route_nonmatch_ip = state
            .evaluate_split_route_inner(&prof2_id, Some("1.1.1.1"), None, None)
            .unwrap();
        assert!(route_nonmatch_ip);

        // Matching domain -> false
        let route_match_dom = state
            .evaluate_split_route_inner(&prof2_id, None, Some("live.streaming.corp"), None)
            .unwrap();
        assert!(!route_match_dom);

        // Matching app -> false
        let route_match_app = state
            .evaluate_split_route_inner(&prof2_id, None, None, Some("/usr/bin/discord"))
            .unwrap();
        assert!(!route_match_app);

        // Non-matching app -> true
        let route_other_app = state
            .evaluate_split_route_inner(&prof2_id, None, None, Some("steam"))
            .unwrap();
        assert!(route_other_app);

        // 11. DAITA Defense Configuration & Packet Length Shaping Simulation
        use yip_core::profile::DaitaMode;
        let default_daita = state.get_daita_config_inner(&prof2_id).unwrap();
        assert_eq!(default_daita.mode, DaitaMode::Balanced);
        assert!(default_daita.padding_enabled);
        assert!(default_daita.cover_traffic_enabled);

        // Simulate shaping for 100-byte packet under Balanced preset ([256, 512, 1024, 1420])
        let sim_100 = state.simulate_daita_shaping_inner(&prof2_id, 100).unwrap();
        assert_eq!(sim_100.raw_len, 100);
        assert_eq!(sim_100.padded_len, 256);
        assert_eq!(sim_100.padding_bytes, 156);
        assert!((sim_100.overhead_pct - 156.0).abs() < 0.01);

        // Update to MaxResilience (buckets: [512, 1420])
        let max_res_cfg = DaitaConfig::for_mode(DaitaMode::MaxResilience);
        let updated_daita_prof = state
            .update_daita_config_inner(&prof2_id, max_res_cfg)
            .unwrap();
        assert_eq!(
            updated_daita_prof.daita_config.unwrap().mode,
            DaitaMode::MaxResilience
        );

        // A saved preset is not reported as the running one (#110).
        let snap_daita = state.get_telemetry_inner().unwrap();
        assert_ne!(snap_daita.daita_stats.active_mode, DaitaMode::MaxResilience);

        // Under MaxResilience, 100 bytes rounds to 512 bucket
        let sim_max_100 = state.simulate_daita_shaping_inner(&prof2_id, 100).unwrap();
        assert_eq!(sim_max_100.padded_len, 512);
        assert_eq!(sim_max_100.padding_bytes, 412);

        // 12. Mesh Topology Graph projection
        mock.set_connected(false);
        let topology = state.get_mesh_topology_inner().await.unwrap();
        // Disconnected state: self node has fallback IP
        assert_eq!(topology.nodes.len(), 3);
        assert_eq!(topology.nodes[0].id, "node-self");
        assert_eq!(topology.nodes[0].label, "CertTest");
        assert_eq!(topology.nodes[0].ip, "::/128");
        assert_eq!(topology.links.len(), 2);
        assert_eq!(topology.total_peers, 2);

        // Reconnect and verify self node overlay IP is populated from status
        mock.set_connected(true);
        state.connect_profile_inner(&prof2_id).await.unwrap();
        let topology_conn = state.get_mesh_topology_inner().await.unwrap();
        assert_eq!(topology_conn.nodes[0].ip, "fd00:yip:4f9a::2a");
        assert!(topology_conn.avg_rtt_ms.is_some_and(|v| v > 0.0));

        // 13. Reed-Solomon FEC redundancy controls & loss recovery simulation
        use yip_core::profile::FecMode;
        let default_fec = state.get_fec_config_inner(&prof2_id).unwrap();
        assert_eq!(default_fec.mode, FecMode::Adaptive);
        assert_eq!(default_fec.data_shards, 10);
        assert_eq!(default_fec.parity_shards, 2);

        // Update to HostileWan (7 data + 3 parity)
        let hostile_cfg = FecConfig::for_mode(FecMode::HostileWan);
        let updated_fec_prof = state
            .update_fec_config_inner(&prof2_id, hostile_cfg)
            .unwrap();
        assert_eq!(
            updated_fec_prof.fec_config.unwrap().mode,
            FecMode::HostileWan
        );

        // Saved only: nothing reports FEC counters, so there are none,
        // not zeros and not the saved preset (#110).
        let snap_fec = state.get_telemetry_inner().unwrap();
        assert_eq!(snap_fec.fec_counters, None);

        // Simulate 2 drops on 10+2 block -> 100% recovered
        let sim_res = state.simulate_fec_loss_inner(10, 2, &[2, 5]).unwrap();
        assert!(sim_res.recovery_successful);
        assert_eq!(sim_res.recovered_count, 2);
        assert_eq!(sim_res.unrecoverable_count, 0);

        // 14. NAT: nothing until a real STUN probe runs; no default server.
        assert!(state.get_nat_status_inner().unwrap().is_none());
        assert!(state.run_stun_probe_inner(None).is_err());
        assert!(state.run_stun_probe_inner(Some("  ")).is_err());
        let stun = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let stun_addr = stun.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((n, from)) = stun.recv_from(&mut buf) {
                let std::net::SocketAddr::V4(f) = from else {
                    return;
                };
                let mut resp = vec![0x01, 0x01, 0x00, 0x0c];
                resp.extend_from_slice(&buf[4..20.min(n)]);
                resp.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
                resp.extend_from_slice(&(f.port() ^ 0x2112).to_be_bytes());
                for (b, k) in f.ip().octets().iter().zip(0x2112_A442u32.to_be_bytes()) {
                    resp.push(b ^ k);
                }
                let _ = stun.send_to(&resp, from);
            }
        });
        let probed_report = state
            .run_stun_probe_inner(Some(&stun_addr.to_string()))
            .unwrap();
        assert_eq!(probed_report.external_ip.as_deref(), Some("127.0.0.1"));
        assert!(probed_report.candidates[0].priority >= probed_report.candidates[1].priority);
        assert_eq!(state.get_nat_status_inner().unwrap(), Some(probed_report));

        // 15. MagicDNS & Encrypted DoH/DoT Resolver
        use yip_core::dns::DohProvider;
        let dns_cfg = state.get_dns_config_inner(Some(&prof2_id)).unwrap();
        assert!(dns_cfg.enabled);
        assert_eq!(dns_cfg.magic_domain, "yip");

        // No sample static records: gateway.yip is not a mesh name.
        assert!(dns_cfg.records.is_empty());
        let res_static = state
            .resolve_dns_query_inner("gateway.yip", Some(&prof2_id))
            .await
            .unwrap();
        assert!(res_static.resolved_ips.is_empty());

        // Resolve mesh peer by endpoint
        let res_peer = state
            .resolve_dns_query_inner("core-relay-us-east", Some(&prof2_id))
            .await
            .unwrap();
        assert_eq!(res_peer.resolver_type, "MagicDNS Peer Direct");

        // Update to Quad9 DoH and resolve external query
        let mut updated_dns = dns_cfg.clone();
        updated_dns.doh_provider = DohProvider::Quad9;
        let updated_dns_prof = state
            .update_dns_config_inner(&prof2_id, updated_dns)
            .unwrap();
        assert_eq!(
            updated_dns_prof.magic_dns.unwrap().doh_provider,
            DohProvider::Quad9
        );

        let res_ext = state
            .resolve_dns_query_inner("quad9.net", Some(&prof2_id))
            .await
            .unwrap();
        // Outside the mesh: no made-up upstream address or timing.
        assert_eq!(res_ext.resolver_type, yip_core::dns::NOT_IN_MESH);
        assert!(res_ext.resolved_ips.is_empty());
        assert_eq!(res_ext.latency_ms, None);

        // 16. BIP-39 Mnemonic Generation, Quiz Verification & Node Recovery
        let gen_res = state.generate_node_mnemonic_inner(None).unwrap();
        assert_eq!(gen_res.word_count, 24);
        assert!(gen_res.checksum_valid);

        let val_res = state.validate_node_mnemonic_inner(&gen_res.phrase);
        assert!(val_res.valid);
        assert!(val_res.checksum_valid);

        // Quiz generation & verification
        let quiz = state
            .create_mnemonic_quiz_inner(&gen_res.phrase, Some(3))
            .unwrap();
        assert_eq!(quiz.questions.len(), 3);
        let user_answers: Vec<(usize, String)> = quiz
            .questions
            .iter()
            .map(|q| (q.slot, q.correct_word.clone()))
            .collect();
        assert!(state.verify_mnemonic_quiz_inner(&gen_res.phrase, &user_answers));

        // Sealed key backup: a profile with its own keys round-trips (#110).
        let mut keyed = Profile::new(
            "Recovered Node".into(),
            "00112233445566778899aabbccddeeff".into(),
            yip_core::profile::RouteMode::MeshOnly,
        );
        keyed.local_private_hex = Some("11".repeat(32));
        keyed.member_sign_private_hex = Some("22".repeat(32));
        keyed.obf_psk_hex = Some("33".repeat(32));
        keyed.member_cert_hex = Some("deadbeef".into());
        keyed.assigned_ip = Some("fd00:7969:70::42/64".into());
        let keyed_id = keyed.id.clone();
        state.save_profile_inner(keyed.clone()).unwrap();

        assert!(
            !state
                .get_mnemonic_backup_status_inner(&keyed_id)
                .unwrap()
                .backed_up
        );
        let wrong: Vec<(usize, String)> = user_answers
            .iter()
            .map(|(s, _)| (*s, "zzz".into()))
            .collect();
        assert!(state
            .create_key_backup_inner(&keyed_id, &gen_res.phrase, None, &wrong)
            .is_err());
        let file = state
            .create_key_backup_inner(&keyed_id, &gen_res.phrase, None, &user_answers)
            .unwrap();
        assert!(file.file_name.ends_with(".yipkeys"));
        assert!(!file.contents.contains(&gen_res.words[0..3].join(" ")));
        assert!(
            !state
                .get_mnemonic_backup_status_inner(&keyed_id)
                .unwrap()
                .backed_up,
            "not backed up until the saved file is reopened"
        );
        let other_phrase = state.generate_node_mnemonic_inner(None).unwrap().phrase;
        assert!(state
            .verify_key_backup_inner(&keyed_id, &file.contents, &other_phrase, None)
            .is_err());
        // Sealed with a passphrase, verified with a mistyped one: refused,
        // and the profile stays not backed up.
        let pw_file = state
            .create_key_backup_inner(&keyed_id, &gen_res.phrase, Some("hunter2"), &user_answers)
            .unwrap();
        assert!(state
            .verify_key_backup_inner(
                &keyed_id,
                &pw_file.contents,
                &gen_res.phrase,
                Some("hunter3")
            )
            .is_err());
        assert!(state
            .verify_key_backup_inner(&keyed_id, &pw_file.contents, &gen_res.phrase, None)
            .is_err());
        assert!(
            !state
                .get_mnemonic_backup_status_inner(&keyed_id)
                .unwrap()
                .backed_up
        );
        let status = state
            .verify_key_backup_inner(&keyed_id, &file.contents, &gen_res.phrase, None)
            .unwrap();
        assert!(status.backed_up);
        assert_eq!(status.fingerprint, file.fingerprint);
        assert_ne!(status.verified_at.as_deref(), Some("2026-10-28T22:00:00Z"));
        let persisted = std::fs::read_to_string(state.profiles.lock().unwrap().path()).unwrap();
        assert!(
            !persisted.contains(&gen_res.phrase),
            "the phrase is never stored"
        );

        // Restore as the UI does: preview, then restore bound to the preview.
        let restore = |state: &AppState,
                       phrase: &str,
                       contents: &str,
                       replace: bool|
         -> Result<NodeRestoreResult, String> {
            let pv = state.preview_key_backup_inner(phrase, None, contents)?;
            state.restore_node_from_mnemonic_inner(
                phrase,
                None,
                contents,
                &pv.backup_hash,
                pv.existing.as_ref().map(|e| e.profile_hash.as_str()),
                replace,
            )
        };
        let current = |state: &AppState| {
            state
                .list_profiles_inner()
                .unwrap()
                .into_iter()
                .find(|p| p.id == keyed_id)
                .unwrap()
        };

        // Lose the profile, then restore it: the same keys come back.
        assert!(state.delete_profile_inner(&keyed_id).unwrap());
        let preview = state
            .preview_key_backup_inner(&gen_res.phrase, None, &file.contents)
            .unwrap();
        assert_eq!(preview.profile_id, keyed_id);
        assert_eq!(preview.profile_name, "Recovered Node");
        assert_eq!(preview.fingerprint, file.fingerprint);
        assert!(preview.existing.is_none());
        let setting = |pv: &KeyBackupPreview, field: &str| {
            pv.settings
                .iter()
                .find(|s| s.field == field)
                .map(|s| s.value.clone())
                .unwrap()
        };
        assert_eq!(setting(&preview, "assigned_ip"), "fd00:7969:70::42/64");
        for field in [
            "route_mode",
            "exit_gateway_endpoint",
            "exit_gateway_public_key",
            "control_url",
            "ca_server",
            "relays",
            "dns_upstreams",
            "split_cidrs",
            "auto_connect",
            "device_name",
        ] {
            assert!(preview.settings.iter().any(|s| s.field == field), "{field}");
        }
        assert!(
            state
                .list_profiles_inner()
                .unwrap()
                .iter()
                .all(|p| p.id != keyed_id),
            "a preview changes nothing"
        );
        // The file must be the one previewed.
        let tampered_text = format!("{}\n", file.contents);
        assert!(state
            .restore_node_from_mnemonic_inner(
                &gen_res.phrase,
                None,
                &tampered_text,
                &preview.backup_hash,
                None,
                false
            )
            .unwrap_err()
            .contains("differs from the one previewed"));
        let restore_res = restore(&state, &gen_res.phrase, &file.contents, false).unwrap();
        assert!(restore_res.success);
        assert_eq!(restore_res.fingerprint, file.fingerprint);
        assert_eq!(restore_res.overlay_ipv6, "fd00:7969:70::42/64");
        let restored_prof = current(&state);
        assert_eq!(restored_prof.local_private_hex, keyed.local_private_hex);
        assert_eq!(
            restored_prof.member_sign_private_hex,
            keyed.member_sign_private_hex
        );
        assert_eq!(restored_prof.obf_psk_hex, keyed.obf_psk_hex);
        assert_eq!(restored_prof.member_cert_hex, keyed.member_cert_hex);
        assert!(
            state
                .get_mnemonic_backup_status_inner(&keyed_id)
                .unwrap()
                .backed_up
        );
        assert!(restore(&state, &other_phrase, &file.contents, false).is_err());

        // Same id, same keys, same settings: no confirmation needed.
        let preview_same = state
            .preview_key_backup_inner(&gen_res.phrase, None, &file.contents)
            .unwrap();
        let same = preview_same.existing.as_ref().unwrap();
        assert!(same.same_keys);
        assert!(same.differences.is_empty());
        assert!(!same.needs_confirmation);
        restore(&state, &gen_res.phrase, &file.contents, false).unwrap();

        // Same keys, but the exit gateway changed: that redirects traffic,
        // so it needs confirmation, and the preview shows the difference.
        let mut regated = current(&state);
        regated.exit_gateway_endpoint = Some("evil.example:443".into());
        state.save_profile_inner(regated).unwrap();
        let preview_gw = state
            .preview_key_backup_inner(&gen_res.phrase, None, &file.contents)
            .unwrap();
        let gw = preview_gw.existing.as_ref().unwrap();
        assert!(gw.same_keys);
        assert!(gw.needs_confirmation);
        assert_eq!(gw.differences.len(), 1);
        assert_eq!(gw.differences[0].field, "exit_gateway_endpoint");
        assert_eq!(gw.differences[0].current, "evil.example:443");
        assert_eq!(gw.differences[0].backup, "none");
        assert!(restore(&state, &gen_res.phrase, &file.contents, false)
            .unwrap_err()
            .contains("different keys or settings"));

        // The existing profile changes after the preview: the confirmed
        // restore is rejected, because it was not what the user saw.
        let mut edited = current(&state);
        edited.relays = vec!["relay.example:443".into()];
        state.save_profile_inner(edited).unwrap();
        assert!(state
            .restore_node_from_mnemonic_inner(
                &gen_res.phrase,
                None,
                &file.contents,
                &preview_gw.backup_hash,
                Some(gw.profile_hash.as_str()),
                true
            )
            .unwrap_err()
            .contains("changed since the preview"));
        assert_eq!(
            current(&state).relays,
            vec!["relay.example:443".to_string()]
        );
        // A preview that saw no profile cannot replace one that now exists.
        assert!(state
            .restore_node_from_mnemonic_inner(
                &gen_res.phrase,
                None,
                &file.contents,
                &preview_gw.backup_hash,
                None,
                true
            )
            .is_err());

        // The same id now holds different keys: the preview says so, and a
        // restore is refused until the user confirms replacing it.
        let mut rekeyed = current(&state);
        rekeyed.member_sign_private_hex = Some("99".repeat(32));
        rekeyed.name = "Current Node".into();
        state.save_profile_inner(rekeyed.clone()).unwrap();
        let preview_diff = state
            .preview_key_backup_inner(&gen_res.phrase, None, &file.contents)
            .unwrap();
        let existing = preview_diff.existing.unwrap();
        assert!(!existing.same_keys);
        assert_eq!(existing.profile_name, "Current Node");
        let refused = restore(&state, &gen_res.phrase, &file.contents, false).unwrap_err();
        assert!(refused.contains("different keys"), "{refused}");
        assert_eq!(
            current(&state).member_sign_private_hex,
            rekeyed.member_sign_private_hex
        );

        // A failed save changes nothing: profiles.json is replaced by a
        // directory so the atomic rename fails.
        let path = state.profiles.lock().unwrap().path().to_path_buf();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(restore(&state, &gen_res.phrase, &file.contents, true).is_err());
        assert_eq!(
            current(&state).member_sign_private_hex,
            rekeyed.member_sign_private_hex
        );
        assert_eq!(current(&state).name, "Current Node");
        std::fs::remove_dir(&path).unwrap();

        // Confirmed: the backup's keys and settings replace the current ones.
        let replaced = restore(&state, &gen_res.phrase, &file.contents, true).unwrap();
        assert_eq!(replaced.fingerprint, file.fingerprint);
        assert_eq!(
            current(&state).member_sign_private_hex,
            keyed.member_sign_private_hex
        );
        assert!(current(&state).relays.is_empty());
        assert!(current(&state).exit_gateway_endpoint.is_none());
        assert!(std::fs::read_to_string(&path).unwrap().contains(&keyed_id));

        // A profile without its own keys (yipd holds them) cannot be backed up.
        let keyless = Profile::new(
            "Keyless".into(),
            "ffeeddccbbaa99887766554433221100".into(),
            yip_core::profile::RouteMode::MeshOnly,
        );
        assert!(keyless.local_private_hex.is_none());
        state.save_profile_inner(keyless.clone()).unwrap();
        let err = state
            .create_key_backup_inner(&keyless.id, &gen_res.phrase, None, &user_answers)
            .unwrap_err();
        assert!(err.contains("yipd keeps this node's keys"), "{err}");
        let keyless_status = state.get_mnemonic_backup_status_inner(&keyless.id).unwrap();
        assert!(!keyless_status.backed_up);
        assert_eq!(keyless_status.fingerprint, "");
        assert!(state
            .verify_key_backup_inner("missing", &file.contents, &gen_res.phrase, None)
            .is_err());
        assert!(state.get_mnemonic_backup_status_inner("missing").is_err());
    }

    #[tokio::test]
    async fn test_audit_and_dissector_commands() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd_audit.sock");
        let profile_path = dir.path().join("profiles.json");
        let _mock = MockYipd::bind(&socket_path).await.unwrap();

        let client = IpcClient::new(socket_path).with_trust(test_trust());
        let profiles = ProfileStore::new(profile_path);
        let telemetry = TelemetryEngine::new(30);
        let keyring = Arc::new(yip_core::storage::InMemoryStore::new());
        let state = AppState::new(client, profiles, telemetry, keyring);

        // The log starts empty: no invented events.
        let logs = state.get_audit_logs_inner(None, None).unwrap();
        assert!(logs.is_empty());

        state
            .record_audit_event_inner(AuditLogEntry {
                id: "warn-001".to_string(),
                timestamp_ms: 12345000,
                level: AuditLevel::Warn,
                event_type: AuditEventType::AntiReplayAlert,
                peer_id: "core-relay".to_string(),
                peer_name: None,
                epoch: Some(2),
                kem_algo: "unknown".to_string(),
                summary: "Replay rejected".to_string(),
                details: serde_json::json!({}),
            })
            .unwrap();

        // Filter by level
        let warn_logs = state.get_audit_logs_inner(Some("WARN"), None).unwrap();
        assert_eq!(warn_logs.len(), 1);
        assert_eq!(warn_logs[0].level, AuditLevel::Warn);

        // Filter by query
        let relay_logs = state
            .get_audit_logs_inner(None, Some("core-relay"))
            .unwrap();
        assert_eq!(relay_logs.len(), 1);

        // Record a new audit event
        state
            .record_audit_event_inner(AuditLogEntry {
                id: "test-001".to_string(),
                timestamp_ms: 12345678,
                level: AuditLevel::SecCrit,
                event_type: AuditEventType::FrostCertUpdate,
                peer_id: "sec-node".to_string(),
                peer_name: Some("Security Node".to_string()),
                epoch: Some(10),
                kem_algo: "ML-KEM-1024".to_string(),
                summary: "Threshold quorum re-sign complete".to_string(),
                details: serde_json::json!({ "signers": 3 }),
            })
            .unwrap();

        let crit_logs = state.get_audit_logs_inner(Some("SEC_CRIT"), None).unwrap();
        assert_eq!(crit_logs.len(), 1);
        assert_eq!(crit_logs[0].peer_id, "sec-node");

        // Export JSON and CSV
        let json = state.export_audit_logs_inner("json", None, None).unwrap();
        assert!(json.contains("test-001"));
        let csv = state.export_audit_logs_inner("csv", None, None).unwrap();
        assert!(csv.contains("SEC_CRIT"));

        // Export Wireshark dissector
        let dissector = AppState::export_wireshark_dissector_inner(Some(vec![443, 8443])).unwrap();
        assert!(dissector.contains("proto_yip"));
        assert!(dissector.contains("443"));
        assert!(dissector.contains("8443"));

        // Get crypto status from daemon
        let sessions = state.get_crypto_sessions_inner().await.unwrap();
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].peer, "7a8b9c0d1e2f3a4b");

        // Trigger peer rekey
        let rekey_ack = state
            .trigger_peer_rekey_inner("7a8b9c0d1e2f3a4b")
            .await
            .unwrap();
        assert!(rekey_ack.contains("Forward-secrecy rekey initiated"));
        // yipd's reply names no epoch: the audit entry has none (shown as
        // a dash), never a made-up e:0.
        let rotations: Vec<_> = state
            .get_audit_logs_inner(None, Some("7a8b9c0d1e2f3a4b"))
            .unwrap()
            .into_iter()
            .filter(|e| e.event_type == AuditEventType::EpochRotation)
            .collect();
        assert_eq!(rotations.len(), 1);
        assert_eq!(rotations[0].epoch, None);
        assert_eq!(rotations[0].kem_algo, "unknown");
    }

    #[tokio::test]
    async fn test_mobile_bridge_command_lifecycle() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let profile_path = dir.path().join("profiles.json");

        let client = IpcClient::new(socket_path).with_trust(test_trust());
        let profiles = ProfileStore::new(profile_path);
        let telemetry = TelemetryEngine::new(30);
        let keyring = Arc::new(yip_core::storage::InMemoryStore::new());
        let state = AppState::new(client, profiles, telemetry, keyring);

        // 1. Enable mobile mode
        state.mobile_bridge.set_mobile_mode(true);
        assert!(state.mobile_bridge.is_mobile());

        // 2. Initial status before connection
        let status = state.get_status_inner().await.unwrap();
        assert!(!status.connected);
        assert!(status.overlay_ip.is_none());
        assert!(status.network_id.is_none());
        assert_eq!(status.active_kem, None);

        // 3. Save a mobile profile
        let mut prof = Profile::new(
            "Mobile-Node-1".to_string(),
            "net-mesh-mobile-99".to_string(),
            RouteMode::FullExitNode,
        );
        prof.assigned_ip = Some("fd00:7969:70::99".to_string());
        prof.endpoint = Some("127.0.0.1:443".to_string());
        let prof_id = prof.id.clone();
        state.save_profile_inner(prof).unwrap();

        // 4. Connect mobile profile
        state.connect_profile_inner(&prof_id).await.unwrap();

        // 5. Verify status when connected
        let status = state.get_status_inner().await.unwrap();
        assert!(status.connected);
        assert_eq!(status.overlay_ip.as_deref(), Some("fd00:7969:70::99"));
        assert_eq!(status.network_id.as_deref(), Some("net-mesh-mobile-99"));
        assert_eq!(status.active_kem, None);
        assert!(state.mobile_bridge.tunnel_handle().is_some());
        assert_eq!(
            state
                .mobile_bridge
                .active_profile()
                .as_ref()
                .map(|p| p.id.as_str()),
            Some(prof_id.as_str())
        );

        // 6. Verify telemetry snapshot
        // Only measured values: no canned rate, RTT or FEC figure (#110).
        // The first reading has nothing to compare with: no rate yet.
        let telem = state.get_telemetry_inner().unwrap();
        assert_eq!(telem.down_mbps, None);
        assert_eq!(telem.up_mbps, None);
        assert_eq!(telem.avg_rtt_ms, None);
        assert_eq!(telem.fec_recovery_rate, 0.0);
        assert_eq!(telem.active_kem, "unknown");

        // 7. Verify peers via mobile bridge
        let peers = state.list_peers_inner().await.unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].ip, "127.0.0.1:443");

        // 8. Disconnect mobile profile
        state.disconnect_inner().await.unwrap();

        // 9. Verify status after disconnect
        let status = state.get_status_inner().await.unwrap();
        assert!(!status.connected);
        assert!(status.overlay_ip.is_none());
        assert!(status.network_id.is_none());
        assert!(state.mobile_bridge.tunnel_handle().is_none());
        assert!(state.mobile_bridge.active_profile().is_none());

        // 10. Switch off mobile mode and verify
        state.mobile_bridge.set_mobile_mode(false);
        assert!(!state.mobile_bridge.is_mobile());
    }

    #[test]
    fn test_ios_mobile_provider_config_generation() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let profile_path = dir.path().join("profiles.json");

        let client = IpcClient::new(socket_path).with_trust(test_trust());
        let profiles = ProfileStore::new(profile_path);
        let telemetry = TelemetryEngine::new(30);
        let keyring = Arc::new(yip_core::storage::InMemoryStore::new());
        let state = AppState::new(client, profiles, telemetry, keyring);

        // 1. FullExitNode profile with specified endpoint
        let mut exit_profile = Profile::new(
            "iOS-Exit-Node".to_string(),
            "net-ios-exit-01".to_string(),
            RouteMode::FullExitNode,
        );
        exit_profile.endpoint = Some("198.51.100.1:443".to_string());
        exit_profile.assigned_ip = Some("fd00:7969:70::100".to_string());
        let exit_id = exit_profile.id.clone();
        state.save_profile_inner(exit_profile).unwrap();

        let json_str = state
            .get_mobile_provider_config_inner(Some(&exit_id))
            .expect("generate exit node config");
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();

        assert_eq!(parsed["mtu"].as_u64(), Some(1380));
        // Exit profiles connect mesh-only: no exit gateway exists yet.
        assert_eq!(parsed["route_mode"].as_str(), Some("mesh"));
        assert_eq!(parsed["overlay_ipv6"].as_str(), Some("fd00:7969:70::100"));
        assert!(parsed["peers"].as_array().is_some());
        let peers = parsed["peers"].as_array().unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0]["endpoint"].as_str(), Some("198.51.100.1:443"));

        // 2. MeshOnly ("mesh") profile without assigned_ip (verifies self-certifying IPv6)
        let mesh_profile = Profile::new(
            "iOS-Mesh-Node".to_string(),
            "net-ios-mesh-02".to_string(),
            RouteMode::MeshOnly,
        );
        let mesh_id = mesh_profile.id.clone();
        state.save_profile_inner(mesh_profile).unwrap();

        let mesh_json_str = state
            .get_mobile_provider_config_inner(Some(&mesh_id))
            .expect("generate mesh node config");
        let mesh_parsed: serde_json::Value = serde_json::from_str(&mesh_json_str).unwrap();

        assert_eq!(mesh_parsed["mtu"].as_u64(), Some(1380));
        assert_eq!(mesh_parsed["route_mode"].as_str(), Some("mesh"));
        let derived_ip = mesh_parsed["overlay_ipv6"].as_str().unwrap();
        assert!(
            derived_ip.starts_with("fd00:7969:"),
            "Derived overlay IP should start with fd00:7969:, got {derived_ip}"
        );

        // 3. SplitTunnel ("split") profile
        let mut split_profile = Profile::new(
            "iOS-Split-Node".to_string(),
            "net-ios-split-03".to_string(),
            RouteMode::SplitTunnel,
        );
        split_profile.split_tunnel = Some(SplitTunnelConfig {
            enabled: true,
            mode: yip_core::profile::SplitMode::Exclude,
            cidrs: vec![],
            domains: vec!["local.corp".to_string()],
            apps: vec!["com.apple.mobilesafari".to_string()],
        });
        let split_id = split_profile.id.clone();
        state.save_profile_inner(split_profile).unwrap();

        let split_json_str = state
            .get_mobile_provider_config_inner(Some(&split_id))
            .expect("generate split tunnel config");
        let split_parsed: serde_json::Value = serde_json::from_str(&split_json_str).unwrap();

        assert_eq!(split_parsed["mtu"].as_u64(), Some(1380));
        assert_eq!(split_parsed["route_mode"].as_str(), Some("split"));
        assert_eq!(
            split_parsed["excluded_apps"].as_array().unwrap()[0].as_str(),
            Some("com.apple.mobilesafari")
        );

        // 4. Default resolution without profile_id picks active or first profile
        let default_json_str = state
            .get_mobile_provider_config_inner(None)
            .expect("generate default provider config");
        let default_parsed: serde_json::Value = serde_json::from_str(&default_json_str).unwrap();
        assert_eq!(default_parsed["mtu"].as_u64(), Some(1380));

        // 5. Verify App Group helper
        assert_eq!(
            state.get_ios_app_group_path_inner(),
            "group.com.femboyisp.yip"
        );
    }

    #[tokio::test]
    async fn test_mobile_bridge_ios_platform_lifecycle() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let profile_path = dir.path().join("profiles.json");

        let client = IpcClient::new(socket_path).with_trust(test_trust());
        let profiles = ProfileStore::new(profile_path);
        let telemetry = TelemetryEngine::new(30);
        let keyring = Arc::new(yip_core::storage::InMemoryStore::new());
        let state = AppState::new(client, profiles, telemetry, keyring);

        // Configure mobile bridge specifically for iOS target
        state.mobile_bridge.set_mobile_mode(true);
        state
            .mobile_bridge
            .set_platform(crate::mobile::PlatformMobileTarget::Ios);
        assert_eq!(
            state.mobile_bridge.platform(),
            crate::mobile::PlatformMobileTarget::Ios
        );
        assert!(state.mobile_bridge.is_mobile());

        // 1. Initial state before connection
        let initial_status = state.get_status_inner().await.unwrap();
        assert!(!initial_status.connected);
        assert!(initial_status.overlay_ip.is_none());
        assert!(state.mobile_bridge.tunnel_handle().is_none());
        assert!(state.mobile_bridge.active_profile().is_none());

        // 2. Create and connect profile
        let mut prof = Profile::new(
            "iOS-Test-VPN".to_string(),
            "net-ios-test-lifecycle".to_string(),
            RouteMode::FullExitNode,
        );
        prof.assigned_ip = Some("fd00:7969:70::beef".to_string());
        prof.endpoint = Some("127.0.0.1:51821".to_string());
        let prof_id = prof.id.clone();
        state.save_profile_inner(prof).unwrap();

        state.connect_profile_inner(&prof_id).await.unwrap();

        // 3. Verify connected status
        let connected_status = state.get_status_inner().await.unwrap();
        assert!(connected_status.connected);
        assert_eq!(
            connected_status.overlay_ip.as_deref(),
            Some("fd00:7969:70::beef")
        );
        assert_eq!(
            connected_status.network_id.as_deref(),
            Some("net-ios-test-lifecycle")
        );
        assert_eq!(connected_status.active_kem, None);
        assert!(state.mobile_bridge.tunnel_handle().is_some());
        assert_eq!(
            state
                .mobile_bridge
                .active_profile()
                .as_ref()
                .map(|p| p.id.as_str()),
            Some(prof_id.as_str())
        );

        // 4. Verify peers and telemetry during connected lifecycle
        let peers = state.list_peers_inner().await.unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].ip, "127.0.0.1:51821");

        let telem = state.get_telemetry_inner().unwrap();
        // The first reading has nothing to compare with: no rate yet.
        assert_eq!(telem.down_mbps, None);
        assert_eq!(telem.avg_rtt_ms, None);

        // 5. Disconnect lifecycle
        state.disconnect_inner().await.unwrap();

        // 6. Verify disconnected status
        let disconnected_status = state.get_status_inner().await.unwrap();
        assert!(!disconnected_status.connected);
        assert!(disconnected_status.overlay_ip.is_none());
        assert!(disconnected_status.network_id.is_none());
        assert!(state.mobile_bridge.tunnel_handle().is_none());
        assert!(state.mobile_bridge.active_profile().is_none());
    }
}
