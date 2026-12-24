use crate::mobile::MobileVpnBridge;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use tauri::State;
use yip_core::audit::{
    AuditEventType, AuditLevel, AuditLogEntry, CryptoAuditStore, WiresharkDissectorExporter,
};
use yip_core::certificate::hex_encode;
use yip_core::control::{DaemonLink, LinkOptions, LinkUpdate};
use yip_core::dns::{DnsResolutionResult, MagicDnsConfig};
use yip_core::ipc::{
    DaemonCertRenew, DaemonCertStatus, DaemonStatus, IpcClient, PeerCryptoStatus, PeerInfo,
};
use yip_core::mnemonic::{
    create_backup_quiz, generate_node_mnemonic_full, validate_mnemonic_phrase, verify_quiz_answers,
    BackupQuiz, MnemonicBackupStatus, MnemonicGenerationResult, MnemonicValidationResult,
    NodeRestoreResult,
};
use yip_core::nat::NatTraversalReport;
use yip_core::profile::{DaitaConfig, FecConfig, Profile, ProfileStore, SplitTunnelConfig};
use yip_core::storage::SecretStore;
use yip_core::telemetry::{
    build_mesh_topology, simulate_fec_recovery, FecSimulationResult, MeshTopologyGraph,
    TelemetryEngine, TelemetrySnapshot,
};
use yip_core::tunnel::{TunnelState, TunnelStateMachine};

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct DaitaShapingResult {
    pub raw_len: usize,
    pub padded_len: usize,
    pub padding_bytes: usize,
    pub bucket: usize,
    pub overhead_pct: f64,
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
    /// The desktop's tunnel state: the app's link to yipd (see
    /// [`DaemonLink`]). Mobile keeps its own in the engine.
    pub tunnel: TunnelStateMachine,
    link: Mutex<Option<RunningLink>>,
    link_sink: Mutex<Option<LinkSink>>,
}

/// Receives each status and telemetry frame the yipd link reads.
pub type LinkSink = Arc<dyn Fn(LinkUpdate) + Send + Sync>;

/// A running [`DaemonLink`]: how to stop it, and its task.
struct RunningLink {
    stop: tokio::sync::watch::Sender<bool>,
    task: tauri::async_runtime::JoinHandle<()>,
}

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
            tunnel: TunnelStateMachine::new(),
            link: Mutex::new(None),
            link_sink: Mutex::new(None),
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
    /// the `yip` group, ...) arrive as tunnel states.
    pub fn attach_daemon(&self) {
        if self.mobile_bridge.is_mobile() {
            return;
        }
        let Ok(mut slot) = self.link.lock() else {
            return;
        };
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

    /// Desktop: stop watching yipd. The tunnel keeps running under yipd.
    pub fn detach_daemon(&self) {
        let Ok(mut slot) = self.link.lock() else {
            self.tunnel.disconnect();
            return;
        };
        if let Some(running) = slot.take() {
            let _ = running.stop.send(true);
            running.task.abort();
        }
        self.tunnel.disconnect();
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
            let mut status = self.client.status().await.map_err(|e| e.to_string())?;
            status.connected = status.connected && self.tunnel.state() == TunnelState::Connected;
            Ok(status)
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
            // attaches the app to yipd. The status check returns at once with
            // the reason (not running, not in the `yip` group, ...) while the
            // link reports the same through the tunnel state.
            self.attach_daemon();
            let _ = self.client.status().await.map_err(|e| e.to_string())?;
            if let Ok(mut store) = self.profiles.lock() {
                let _ = store.set_active(Some(profile_id.to_string()));
            }
            Ok(())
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
            // tunnel keeps running under its service manager.
            self.detach_daemon();
            if let Ok(mut store) = self.profiles.lock() {
                let _ = store.set_active(None);
            }
            Ok(())
        }
    }

    pub fn list_profiles_inner(&self) -> Result<Vec<Profile>, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        Ok(store.list())
    }

    pub fn save_profile_inner(&self, profile: Profile) -> Result<(), String> {
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        store.add(profile).map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_profile_inner(&self, profile_id: &str) -> Result<bool, String> {
        let _ = self.keyring.delete_secret(profile_id);
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let removed = store.remove(profile_id).map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())?;
        Ok(removed)
    }

    pub async fn list_peers_inner(&self) -> Result<Vec<PeerInfo>, String> {
        if self.mobile_bridge.is_mobile() {
            Ok(self.mobile_bridge.list_mobile_peers())
        } else {
            self.client.list_peers().await.map_err(|e| e.to_string())
        }
    }

    pub fn get_telemetry_inner(&self) -> Result<TelemetrySnapshot, String> {
        if self.mobile_bridge.is_mobile() {
            self.mobile_bridge.get_mobile_telemetry()
        } else {
            let mut telem = self.telemetry.lock().map_err(|e| e.to_string())?;
            telem.record_sample(24.8, 100.0);
            telem.record_rtt_sample(6.2);
            Ok(telem.snapshot(24.8, 6.2, 6.2))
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
            "client_version": "0.2.1",
            "app": "yip",
            "timestamp": "2026-10-28T18:00:00Z",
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

    pub fn update_split_tunnel_config_inner(
        &self,
        profile_id: &str,
        config: SplitTunnelConfig,
    ) -> Result<Profile, String> {
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let updated = store
            .update_split_tunnel(profile_id, config)
            .map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())?;

        // Synchronize active excluded telemetry counts
        if let Some(active) = store.get_active() {
            if active.id == profile_id {
                if let Ok(mut telem) = self.telemetry.lock() {
                    let mut stats = telem.bypass_stats().clone();
                    if let Some(ref st) = active.split_tunnel {
                        if st.enabled {
                            stats.active_excluded_cidrs = st.cidrs.len() as u32;
                            stats.active_excluded_domains = st.domains.len() as u32;
                            stats.active_excluded_apps = st.apps.len() as u32;
                        } else {
                            stats.active_excluded_cidrs = 0;
                            stats.active_excluded_domains = 0;
                            stats.active_excluded_apps = 0;
                        }
                    }
                    telem.set_bypass_stats(stats);
                }
            }
        }

        Ok(updated)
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

        // Update active telemetry DAITA mode if active profile
        if let Some(active) = store.get_active() {
            if active.id == profile_id {
                if let Ok(mut telem) = self.telemetry.lock() {
                    let mut stats = telem.daita_stats().clone();
                    stats.active_mode = config.mode;
                    telem.set_daita_stats(stats);
                }
            }
        }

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
            telem.snapshot(0.0, 0.0, 0.0).routes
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

        if let Some(active) = store.get_active() {
            if active.id == profile_id {
                if let Ok(mut telem) = self.telemetry.lock() {
                    let mut counters = telem.snapshot(0.0, 0.0, 0.0).fec_counters;
                    counters.current_redundancy_pct = config.redundancy_pct;
                    telem.set_fec_counters(counters);
                }
            }
        }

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

    pub fn get_nat_status_inner(&self) -> Result<NatTraversalReport, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        let active_ep = store.get_active().and_then(|p| p.endpoint.as_deref());
        Ok(NatTraversalReport::probe_environment(active_ep, None, 0.0))
    }

    pub fn run_stun_probe_inner(
        &self,
        stun_server: Option<&str>,
    ) -> Result<NatTraversalReport, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        let active_ep = store.get_active().and_then(|p| p.endpoint.as_deref());
        let _ = stun_server;
        let mut report = NatTraversalReport::probe_environment(active_ep, None, 1.2);
        report.sort_candidates_by_priority();
        Ok(report)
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

    pub fn restore_node_from_mnemonic_inner(
        &self,
        phrase: &str,
        passphrase: Option<&str>,
        pin: Option<&str>,
        profile_name: Option<&str>,
        network_id: Option<&str>,
    ) -> Result<NodeRestoreResult, String> {
        let validation = validate_mnemonic_phrase(phrase);
        if !validation.valid {
            return Err(validation
                .error
                .unwrap_or_else(|| "Invalid mnemonic phrase".into()));
        }

        let (ipv6, ed25519_pub, mlkem_seed) =
            yip_core::mnemonic::restore_node_identity(phrase, passphrase)
                .map_err(|e| e.to_string())?;

        let name = profile_name.unwrap_or("Restored Node").to_string();
        let net_id = network_id.unwrap_or("yip-mesh-global").to_string();

        let mut profile = Profile::new(
            name.clone(),
            net_id.clone(),
            yip_core::profile::RouteMode::MeshOnly,
        );
        profile.assigned_ip = Some(ipv6.to_string());
        profile.mnemonic_backup = Some(MnemonicBackupStatus {
            profile_id: profile.id.clone(),
            backed_up: true,
            verified_at: Some("2026-10-28T22:00:00Z".to_string()),
            fingerprint: hex_encode(&ed25519_pub[0..8]),
        });

        if let Some(pin_code) = pin {
            if !pin_code.trim().is_empty() {
                let _ = self
                    .keyring
                    .set_secret(&format!("yip:node:pin:{}", profile.id), pin_code.trim());
            }
        }

        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        store.add(profile).map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())?;

        Ok(NodeRestoreResult {
            success: true,
            overlay_ipv6: ipv6.to_string(),
            ed25519_pubkey: hex_encode(&ed25519_pub),
            mlkem768_fingerprint: hex_encode(&mlkem_seed[0..8]),
            profile_name: name,
            network_id: net_id,
        })
    }

    pub fn get_mnemonic_backup_status_inner(
        &self,
        profile_id: &str,
    ) -> Result<MnemonicBackupStatus, String> {
        let store = self.profiles.lock().map_err(|e| e.to_string())?;
        let profile = store
            .get(profile_id)
            .ok_or_else(|| format!("Profile {profile_id} not found"))?;

        if let Some(ref status) = profile.mnemonic_backup {
            Ok(status.clone())
        } else {
            Ok(MnemonicBackupStatus {
                profile_id: profile_id.to_string(),
                backed_up: false,
                verified_at: None,
                fingerprint: "unverified".into(),
            })
        }
    }

    pub fn set_mnemonic_backup_status_inner(
        &self,
        profile_id: &str,
        verified: bool,
    ) -> Result<MnemonicBackupStatus, String> {
        let mut store = self.profiles.lock().map_err(|e| e.to_string())?;
        let status = MnemonicBackupStatus {
            profile_id: profile_id.to_string(),
            backed_up: verified,
            verified_at: if verified {
                Some("2026-10-28T22:00:00Z".to_string())
            } else {
                None
            },
            fingerprint: "verified-bip39".to_string(),
        };

        store
            .update_mnemonic_backup_status(profile_id, status.clone())
            .map_err(|e| e.to_string())?;
        store.save().map_err(|e| e.to_string())?;

        Ok(status)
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
                0,
                "ML-KEM-768",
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

#[tauri::command]
pub async fn connect_profile(profile_id: String, state: State<'_, AppState>) -> Result<(), String> {
    state.connect_profile_inner(&profile_id).await
}

#[tauri::command]
pub async fn disconnect(state: State<'_, AppState>) -> Result<(), String> {
    state.disconnect_inner().await
}

#[tauri::command]
pub fn list_profiles(state: State<'_, AppState>) -> Result<Vec<Profile>, String> {
    state.list_profiles_inner()
}

#[tauri::command]
pub fn save_profile(profile: Profile, state: State<'_, AppState>) -> Result<(), String> {
    state.save_profile_inner(profile)
}

#[tauri::command]
pub fn delete_profile(profile_id: String, state: State<'_, AppState>) -> Result<bool, String> {
    state.delete_profile_inner(&profile_id)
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
    state: State<'_, AppState>,
    profile_id: String,
    config: SplitTunnelConfig,
) -> Result<Profile, String> {
    state.update_split_tunnel_config_inner(&profile_id, config)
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
) -> Result<Profile, String> {
    state.update_daita_config_inner(&profile_id, config)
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
) -> Result<Profile, String> {
    state.update_fec_config_inner(&profile_id, config)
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
pub async fn get_nat_status(state: State<'_, AppState>) -> Result<NatTraversalReport, String> {
    state.get_nat_status_inner()
}

#[tauri::command]
pub async fn run_stun_probe(
    state: State<'_, AppState>,
    stun_server: Option<String>,
) -> Result<NatTraversalReport, String> {
    state.run_stun_probe_inner(stun_server.as_deref())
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
) -> Result<Profile, String> {
    state.update_dns_config_inner(&profile_id, config)
}

#[tauri::command]
pub async fn rename_profile_device(
    state: State<'_, AppState>,
    profile_id: String,
    device_name: String,
) -> Result<Profile, String> {
    state.rename_profile_device_inner(&profile_id, &device_name)
}

#[tauri::command]
pub async fn set_profile_mdns(
    state: State<'_, AppState>,
    profile_id: String,
    enabled: bool,
) -> Result<Profile, String> {
    state.set_profile_mdns_inner(&profile_id, enabled)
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
pub async fn restore_node_from_mnemonic(
    state: State<'_, AppState>,
    phrase: String,
    passphrase: Option<String>,
    pin: Option<String>,
    profile_name: Option<String>,
    network_id: Option<String>,
) -> Result<NodeRestoreResult, String> {
    state.restore_node_from_mnemonic_inner(
        &phrase,
        passphrase.as_deref(),
        pin.as_deref(),
        profile_name.as_deref(),
        network_id.as_deref(),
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
pub fn set_mnemonic_backup_status(
    state: State<'_, AppState>,
    profile_id: String,
    verified: bool,
) -> Result<MnemonicBackupStatus, String> {
    state.set_mnemonic_backup_status_inner(&profile_id, verified)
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
            if matches!(u, LinkUpdate::Telemetry(_)) {
                f.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }));
        state.connect_profile_inner("prof-1").await.unwrap();
        for _ in 0..200 {
            if state.tunnel_state() == TunnelState::Connected {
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
        let telem = state.get_telemetry_inner().unwrap();
        assert_eq!(telem.sparkline_samples.len(), 1);
        assert_eq!(telem.fec_recovery_rate, 100.0);
        assert_eq!(telem.histogram.buckets.len(), 6);

        let diag_bundle = state.export_diagnostics_inner().await.unwrap();
        assert!(diag_bundle.contains("yip"));
        assert!(diag_bundle.contains("telemetry"));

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
            6.2,
            true,
        );
        assert!(tooltip_online.contains("fd00:yip:4f9a::2a"));
        assert!(tooltip_online.contains("6.2 ms"));

        let tooltip_offline =
            crate::tray::format_tray_tooltip(false, None, Some("femboy-mesh"), 0.0, true);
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
        let updated_p2 = state
            .update_split_tunnel_config_inner(&prof2_id, active_split_cfg)
            .unwrap();
        assert!(updated_p2.split_tunnel.is_some());

        // Since prof2 is active, telemetry bypass counts should be updated
        let telem_snap = state.get_telemetry_inner().unwrap();
        assert_eq!(telem_snap.bypass_stats.active_excluded_cidrs, 1);
        assert_eq!(telem_snap.bypass_stats.active_excluded_domains, 1);
        assert_eq!(telem_snap.bypass_stats.active_excluded_apps, 1);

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

        // Verify telemetry active mode synchronized
        let snap_daita = state.get_telemetry_inner().unwrap();
        assert_eq!(snap_daita.daita_stats.active_mode, DaitaMode::MaxResilience);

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
        assert!(topology_conn.avg_rtt_ms > 0.0);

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

        // Telemetry redundancy percent should be synchronized (30%)
        let snap_fec = state.get_telemetry_inner().unwrap();
        assert_eq!(snap_fec.fec_counters.current_redundancy_pct, 30);

        // Simulate 2 drops on 10+2 block -> 100% recovered
        let sim_res = state.simulate_fec_loss_inner(10, 2, &[2, 5]).unwrap();
        assert!(sim_res.recovery_successful);
        assert_eq!(sim_res.recovered_count, 2);
        assert_eq!(sim_res.unrecoverable_count, 0);

        // 14. NAT Traversal & STUN Candidate Diagnostics
        use yip_core::nat::NatType;
        let nat_report = state.get_nat_status_inner().unwrap();
        assert_eq!(nat_report.nat_type, NatType::FullCone);
        assert!(nat_report.candidates.len() >= 4);

        let probed_report = state
            .run_stun_probe_inner(Some("stun.l.google.com:19302"))
            .unwrap();
        assert_eq!(probed_report.nat_type, NatType::FullCone);
        assert!(probed_report.candidates[0].priority >= probed_report.candidates[1].priority);

        // 15. MagicDNS & Encrypted DoH/DoT Resolver
        use yip_core::dns::DohProvider;
        let dns_cfg = state.get_dns_config_inner(Some(&prof2_id)).unwrap();
        assert!(dns_cfg.enabled);
        assert_eq!(dns_cfg.magic_domain, "yip");

        // Resolve static record
        let res_static = state
            .resolve_dns_query_inner("gateway.yip", Some(&prof2_id))
            .await
            .unwrap();
        assert_eq!(res_static.resolved_ips, vec!["fd00:yip:4f9a::1"]);
        assert_eq!(res_static.resolver_type, "MagicDNS Static Record");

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
        assert_eq!(res_ext.resolver_type, "Quad9 9.9.9.9 (DoH / DNSSEC)");
        assert_eq!(res_ext.resolved_ips, vec!["216.21.3.9"]);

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

        // Restore node from mnemonic with PIN
        let restore_res = state
            .restore_node_from_mnemonic_inner(
                &gen_res.phrase,
                None,
                Some("123456"),
                Some("Recovered Node"),
                Some("yip-mesh-global"),
            )
            .unwrap();
        assert!(restore_res.success);
        assert_eq!(restore_res.overlay_ipv6, gen_res.overlay_ipv6);
        assert_eq!(restore_res.ed25519_pubkey, gen_res.node_ed25519_pubkey);

        // Verify PIN was saved in keyring
        let profiles_list = state.list_profiles_inner().unwrap();
        let restored_prof = profiles_list
            .iter()
            .find(|p| p.name == "Recovered Node")
            .unwrap();
        let saved_pin = state
            .keyring
            .get_secret(&format!("yip:node:pin:{}", restored_prof.id))
            .unwrap();
        assert_eq!(saved_pin, "123456");

        // Verify mnemonic backup status
        let status = state
            .get_mnemonic_backup_status_inner(&restored_prof.id)
            .unwrap();
        assert!(status.backed_up);

        let updated_status = state
            .set_mnemonic_backup_status_inner(&restored_prof.id, true)
            .unwrap();
        assert!(updated_status.backed_up);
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
                epoch: 2,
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
                epoch: 10,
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
        let telem = state.get_telemetry_inner().unwrap();
        assert!(telem.down_mbps > 0.0);
        assert!(telem.up_mbps > 0.0);
        assert!(!telem.sparkline_samples.is_empty());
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
        assert!(telem.down_mbps > 0.0);
        assert!(telem.up_mbps > 0.0);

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
