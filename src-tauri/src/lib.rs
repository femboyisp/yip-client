#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![deny(unsafe_code)]

pub mod commands;
pub mod mobile;
pub mod netguard;
#[cfg(desktop)]
pub mod tray;

use commands::AppState;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(desktop)]
use tauri::Emitter;
use tauri::Manager;
use yip_core::ipc::IpcClient;
use yip_core::profile::ProfileStore;
use yip_core::storage::KeyringStore;
use yip_core::telemetry::TelemetryEngine;

#[cfg(desktop)]
#[derive(Debug, Clone, serde::Serialize)]
struct TelemetryStreamEvent {
    seq: u64,
    /// `None` (shown as NO DATA) until a rate is measured: the first frame
    /// has no earlier reading to compare with.
    down_mbps: Option<f64>,
    up_mbps: Option<f64>,
    /// `None` (shown as NO DATA) until yipd has recovered or lost something.
    fec_recovery_rate: Option<f64>,
    /// `None` until a peer's RTT is measured.
    avg_rtt_ms: Option<f64>,
    peers: Option<Vec<yip_core::ipc::PeerInfo>>,
}

#[cfg(desktop)]
fn normalize_telemetry_frame(
    frame: &yip_core::ipc::TelemetryFrame,
    fec_rate: Option<f64>,
    prev_bytes: &mut Option<(u64, u64, std::time::Instant)>,
    names: &commands::PeerNames,
) -> TelemetryStreamEvent {
    let now = std::time::Instant::now();
    let rx = frame.snapshot.traffic.rx_bytes;
    let tx = frame.snapshot.traffic.tx_bytes;
    // A rate needs an earlier reading, some time between the two, and
    // counters that did not go back (yipd restarted). Otherwise there is
    // no measurement: `None`, never a made-up 0.0.
    let (down_mbps, up_mbps) = match *prev_bytes {
        Some((prev_rx, prev_tx, prev_at)) => {
            let dt = now.saturating_duration_since(prev_at).as_secs_f64();
            if dt > 0.05 && rx >= prev_rx && tx >= prev_tx {
                let mbps =
                    |delta: u64| ((delta as f64 * 8.0) / (dt * 1_000_000.0) * 10.0).round() / 10.0;
                (Some(mbps(rx - prev_rx)), Some(mbps(tx - prev_tx)))
            } else {
                (None, None)
            }
        }
        None => (None, None),
    };
    *prev_bytes = Some((rx, tx, now));

    let fec_recovery_rate = fec_recovery_percent(
        frame.snapshot.fec.recovered_symbols,
        frame.snapshot.fec.unrecoverable_bursts,
        fec_rate,
    );
    let rtt_samples: Vec<f64> = frame
        .peers
        .as_ref()
        .map(|list| {
            list.iter()
                .filter_map(|p| p.rtt_ms.map(|v| v as f64))
                .collect()
        })
        .unwrap_or_default();
    let avg_rtt_ms = (!rtt_samples.is_empty()).then(|| {
        ((rtt_samples.iter().sum::<f64>() / rtt_samples.len() as f64) * 10.0).round() / 10.0
    });

    let peers = frame_peers(frame, names).map(|(peers, _)| peers);

    TelemetryStreamEvent {
        seq: frame.seq,
        down_mbps,
        up_mbps,
        fec_recovery_rate,
        avg_rtt_ms,
        peers,
    }
}

/// The frame's peers with their figures, named from `names` (the last
/// `list_peers` reply, by node address). The frame carries at most the
/// alias, so without that every peer without an alias would flip between
/// its name in the peer list and a key-based name. The flag is true when
/// a peer is missing from `names` or its alias changed: the names are then
/// out of date and `list_peers` should be read again. A peer that is gone
/// is simply not in the frame.
#[cfg(desktop)]
fn frame_peers(
    frame: &yip_core::ipc::TelemetryFrame,
    names: &commands::PeerNames,
) -> Option<(Vec<yip_core::ipc::PeerInfo>, bool)> {
    let list = frame.peers.as_ref()?;
    let mut stale = false;
    let peers = list
        .iter()
        .map(|p| {
            let direct = p.endpoint.is_some()
                && !p.transport.eq_ignore_ascii_case("relay")
                && !p.transport.eq_ignore_ascii_case("relayed");
            let mut peer = yip_core::ipc::PeerInfo {
                name: yip_core::ipc::key_peer_name(&p.public_key),
                id: yip_core::certificate::hex_encode(&p.public_key),
                ip: p.node_addr.to_string(),
                rtt_ms: p.rtt_ms.map(f64::from),
                rx_bytes: Some(p.rx_bytes),
                tx_bytes: Some(p.tx_bytes),
                direct,
                endpoint: p.endpoint.map(|addr| addr.to_string()),
                // yipd's session state: only `established` counts as online.
                state: Some(p.state.clone()),
                alias: p.alias.clone().filter(|s| !s.trim().is_empty()),
                ..yip_core::ipc::PeerInfo::default()
            };
            match names.get(&peer.ip) {
                Some(known) if known.alias == peer.alias => peer.take_names_from(known),
                _ => {
                    stale = true;
                    peer.relabel();
                }
            }
            peer
        })
        .collect();
    Some((peers, stale))
}

/// The FEC recovery rate in percent, or `None` when there is nothing to
/// report: yipd sent no ratio, or nothing was recovered or lost (yipd then
/// sends 1.0, which is not a measurement).
#[cfg(desktop)]
fn fec_recovery_percent(recovered: u64, bursts: u64, ratio: Option<f64>) -> Option<f64> {
    if recovered.saturating_add(bursts) == 0 {
        return None;
    }
    ratio
        .filter(|r| r.is_finite())
        .map(|r| (r * 100.0).clamp(0.0, 100.0))
}

/// yipd is back after a gap: check its split rules against the active
/// profile's (see `AppState::resync_split_after_gap`), then refresh the tray
/// and the window. Rules that could not be read are read again in the
/// background, with a backoff, until the state is known.
#[cfg(desktop)]
async fn resync_split_after_gap(app: &tauri::AppHandle) {
    let state = app.state::<AppState>();
    let outcome = state.resync_split_after_gap().await;
    if outcome.changed_state() {
        refresh_split_status(app).await;
    }
    if matches!(outcome, commands::ResyncOutcome::Unknown { retry: true }) {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            let state = app.state::<AppState>();
            let outcome = state
                .retry_unknown_split(
                    std::time::Duration::from_secs(1),
                    std::time::Duration::from_secs(30),
                )
                .await;
            if outcome.changed_state() {
                refresh_split_status(&app).await;
            }
        });
    }
}

#[cfg(desktop)]
async fn refresh_split_status(app: &tauri::AppHandle) {
    tray::update_tray_async(app.clone()).await;
    let _ = app.emit("status-changed", ());
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Before anything loads a DLL by name: System32 only, never the
    // current directory, the exe's directory or PATH (wintun.dll itself is
    // loaded by its checked path).
    #[cfg(windows)]
    if let Err(e) = yip_core::wintun_dll::harden_dll_search() {
        eprintln!("yip: could not restrict the DLL search order: {e}");
    }
    let start_minimized = std::env::args().any(|arg| arg == "--minimized" || arg == "-m");
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    let socket_path = IpcClient::default_socket_path();
    let profile_path = std::env::var("YIP_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(format!("{home}/.config/yip/profiles.json")));

    let keyring = Arc::new(KeyringStore::new("yip-mesh"));

    let state = AppState::new(
        IpcClient::new(socket_path),
        ProfileStore::load(profile_path)
            .unwrap_or_else(|_| ProfileStore::new(PathBuf::from("profiles.json"))),
        TelemetryEngine::new(30),
        keyring,
    );

    tauri::Builder::default()
        .setup(move |app| {
            #[cfg(desktop)]
            {
                let _ = tray::setup_tray(app.handle());
                // One link to yipd drives the tunnel state (#52) and streams
                // normalized telemetry frames to the Status UI (#88).
                let state = app.state::<AppState>();
                let state_app = app.handle().clone();
                state.tunnel.subscribe(Arc::new(move |s| {
                    let _ = state_app.emit("tunnel-state", s);
                    tray::update_tray(&state_app);
                }));
                let stream_app = app.handle().clone();
                let prev_bytes = std::sync::Mutex::new(None);
                // yipd keeps split rules in memory only: each time the link
                // reaches it again (app start, after the link dropped, even
                // for a quick restart) they are checked once.
                let gap = std::sync::Mutex::new(commands::YipdGapTracker::default());
                let last_names_read = std::sync::Mutex::new(None::<std::time::Instant>);
                state.set_link_sink(Arc::new(move |update| match update {
                    // A new session (after a drop, or a Disconnect and
                    // Connect): its first frame is not compared with the
                    // last one before it, so it has no rate (NO DATA).
                    yip_core::control::LinkUpdate::Status(_) => {
                        if let Ok(mut prev) = prev_bytes.lock() {
                            *prev = None;
                        }
                        if gap.lock().is_ok_and(|mut g| g.yipd_seen()) {
                            let app = stream_app.clone();
                            tauri::async_runtime::spawn(async move {
                                resync_split_after_gap(&app).await;
                            });
                        }
                    }
                    yip_core::control::LinkUpdate::Telemetry(frame, fec_rate) => {
                        let state = stream_app.state::<AppState>();
                        let names = state.peer_names();
                        let ev = {
                            let Ok(mut prev) = prev_bytes.lock() else {
                                return;
                            };
                            normalize_telemetry_frame(&frame, fec_rate, &mut prev, &names)
                        };
                        let _ = stream_app.emit("yip-telemetry", &ev);
                        // A peer appeared or was renamed: read the names
                        // again (at most every few seconds) for the next
                        // frames.
                        let stale = frame_peers(&frame, &names).is_some_and(|(_, stale)| stale);
                        let due = stale
                            && last_names_read.lock().is_ok_and(|mut at| {
                                let due = at.is_none_or(|at: std::time::Instant| {
                                    at.elapsed() >= std::time::Duration::from_secs(3)
                                });
                                if due {
                                    *at = Some(std::time::Instant::now());
                                }
                                due
                            });
                        if due {
                            let app = stream_app.clone();
                            tauri::async_runtime::spawn(async move {
                                let _ = app.state::<AppState>().list_peers_inner().await;
                            });
                        }
                    }
                    // Why the link is still connecting (yipd not up yet, ...),
                    // or why it dropped: yipd may be restarting.
                    yip_core::control::LinkUpdate::Retrying(err) => {
                        if let Ok(mut g) = gap.lock() {
                            g.gap();
                        }
                        if let Ok(mut prev) = prev_bytes.lock() {
                            *prev = None;
                        }
                        stream_app.state::<AppState>().note_yipd_gap();
                        let _ = stream_app.emit("yip-link-retry", err.to_string());
                    }
                }));
                state.attach_daemon();
            }

            if let Some(window) = app.get_webview_window("main") {
                let state = app.state::<AppState>();
                let prefs = state.tray_preferences();
                if start_minimized || prefs.start_minimized {
                    let _ = window.hide();
                }

                #[cfg(desktop)]
                {
                    let app_handle = app.handle().clone();
                    let win_clone = window.clone();
                    window.on_window_event(move |event| {
                        if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                            let state = app_handle.state::<AppState>();
                            if state.tray_preferences().close_to_tray {
                                api.prevent_close();
                                let _ = win_clone.hide();
                            }
                        }
                    });
                }
            }

            Ok(())
        })
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            commands::get_status,
            commands::get_tunnel_state,
            commands::connect_profile,
            commands::disconnect,
            commands::list_profiles,
            commands::save_profile,
            commands::delete_profile,
            commands::list_peers,
            commands::get_telemetry,
            commands::export_diagnostics,
            commands::check_certificate,
            commands::get_windows_service_status,
            commands::renew_certificate,
            commands::get_tray_preferences,
            commands::set_tray_preferences,
            commands::update_tray_menu,
            commands::get_split_tunnel_config,
            commands::update_split_tunnel_config,
            commands::evaluate_split_route,
            commands::get_daita_config,
            commands::update_daita_config,
            commands::simulate_daita_shaping,
            commands::get_mesh_topology,
            commands::get_fec_config,
            commands::update_fec_config,
            commands::simulate_fec_loss,
            commands::get_nat_status,
            commands::run_stun_probe,
            commands::get_dns_config,
            commands::update_dns_config,
            commands::resolve_dns_query,
            commands::generate_node_mnemonic,
            commands::validate_node_mnemonic,
            commands::create_mnemonic_quiz,
            commands::verify_mnemonic_quiz,
            commands::restore_node_from_mnemonic,
            commands::preview_key_backup,
            commands::get_split_push_warning,
            commands::get_active_profile_id,
            commands::get_yipd_network_warning,
            commands::get_split_drift,
            commands::apply_active_split_rules,
            commands::take_tray_error,
            commands::preview_ticket_import,
            commands::import_ticket,
            commands::add_profile,
            commands::get_mnemonic_backup_status,
            commands::create_key_backup,
            commands::verify_key_backup,
            commands::get_audit_logs,
            commands::record_audit_event,
            commands::export_audit_logs,
            commands::export_wireshark_dissector,
            commands::get_crypto_sessions,
            commands::trigger_peer_rekey,
            // Not `get_mobile_provider_config`: it is for the mobile
            // bridge only.
            commands::get_ios_app_group_path,
            commands::derive_node_ipv6,
            commands::set_crypto_workers,
            commands::rename_profile_device,
            commands::set_profile_mdns,
            netguard::netguard_killswitch_status,
            netguard::netguard_killswitch_arm,
            netguard::netguard_killswitch_disarm,
            netguard::netguard_dns_apply,
            netguard::netguard_dns_revert,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(all(test, desktop))]
mod tests {
    use super::*;
    use yip_core::ipc::telemetry_frame_from_json;

    fn frame_json(
        recovered: u64,
        bursts: u64,
        ratio: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let frame = yip_core::ipc::TelemetryFrame {
            seq: 0,
            snapshot: Default::default(),
            peers: None,
        };
        let mut v = serde_json::to_value(frame).unwrap();
        let fec = v["snapshot"]["fec"].as_object_mut().unwrap();
        fec.insert("recovered_symbols".into(), recovered.into());
        fec.insert("unrecoverable_bursts".into(), bursts.into());
        match ratio {
            Some(r) => {
                fec.insert("recovery_rate_ratio".into(), r);
            }
            None => {
                fec.remove("recovery_rate_ratio");
            }
        }
        v
    }

    fn rate(v: serde_json::Value) -> Option<f64> {
        let (frame, ratio) = telemetry_frame_from_json(v).unwrap();
        normalize_telemetry_frame(&frame, ratio, &mut None, &Default::default()).fec_recovery_rate
    }

    fn stats(key: u8, alias: Option<&str>, rx: u64) -> serde_json::Value {
        let public_key = vec![key; 32];
        serde_json::json!({
            "public_key": public_key,
            "alias": alias,
            "endpoint": "198.51.100.1:443",
            "node_addr": format!("fd00::{key}"),
            "state": "Established",
            "last_activity_ms": 1,
            "tx_bytes": 1,
            "rx_bytes": rx,
            "tx_packets": 1,
            "rx_packets": 1,
            "fec_recovered": 0,
            "transport": "udp",
            "rtt_ms": 7,
            "fec_ratio_pct": 0
        })
    }

    fn peers_of(
        list: Vec<serde_json::Value>,
        names: &commands::PeerNames,
    ) -> (Vec<(String, String, u64)>, bool) {
        let mut v = frame_json(0, 0, None);
        v["peers"] = serde_json::Value::Array(list);
        let (frame, _) = telemetry_frame_from_json(v).unwrap();
        let (peers, stale) = frame_peers(&frame, names).unwrap();
        let named = peers
            .into_iter()
            .map(|p| {
                let rx = p.rx_bytes.expect("frame peers carry yipd's counts");
                (p.ip, p.name, rx)
            })
            .collect();
        (named, stale)
    }

    fn listed(v: serde_json::Value) -> yip_core::ipc::PeerInfo {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn frame_rtt_null_is_not_measured_and_zero_is_below_one_ms() {
        let mut unmeasured = stats(1, Some("a"), 1);
        unmeasured["rtt_ms"] = serde_json::Value::Null;
        let mut lan = stats(2, Some("b"), 1);
        lan["rtt_ms"] = serde_json::json!(0);
        let mut v = frame_json(0, 0, None);
        v["peers"] = serde_json::Value::Array(vec![unmeasured.clone()]);
        let (frame, _) = telemetry_frame_from_json(v).unwrap();
        let ev = normalize_telemetry_frame(&frame, None, &mut None, &Default::default());
        assert_eq!(ev.avg_rtt_ms, None, "nothing measured: no average");
        assert_eq!(ev.peers.unwrap()[0].rtt_ms, None);

        let mut v = frame_json(0, 0, None);
        v["peers"] = serde_json::Value::Array(vec![unmeasured, lan]);
        let (frame, _) = telemetry_frame_from_json(v).unwrap();
        let ev = normalize_telemetry_frame(&frame, None, &mut None, &Default::default());
        assert_eq!(ev.avg_rtt_ms, Some(0.0), "below 1 ms counts");
        let peers = ev.peers.unwrap();
        assert_eq!(peers[0].rtt_ms, None);
        assert_eq!(peers[1].rtt_ms, Some(0.0));
    }

    #[test]
    fn stream_frames_keep_the_peer_list_names_and_take_the_figures() {
        // The last list_peers reply: A has yipd's resolved name and no
        // alias, B has an alias.
        let names: commands::PeerNames = [
            listed(serde_json::json!({
                "node_addr": "fd00::1", "name": "laptop", "name_source": "ca_pinned"
            })),
            listed(serde_json::json!({"node_addr": "fd00::2", "alias": "nas"})),
        ]
        .into_iter()
        .map(|p| (p.ip.clone(), p))
        .collect();

        // Frame after frame, A keeps its name instead of a key-based one,
        // and the figures are the frame's.
        for rx in [10, 20] {
            let (peers, stale) =
                peers_of(vec![stats(1, None, rx), stats(2, Some("nas"), rx)], &names);
            assert!(!stale);
            assert_eq!(
                peers,
                vec![
                    ("fd00::1".into(), "laptop".into(), rx),
                    ("fd00::2".into(), "nas".into(), rx),
                ]
            );
        }

        // A peer that is gone is not shown.
        let (peers, stale) = peers_of(vec![stats(1, None, 30)], &names);
        assert!(!stale);
        assert_eq!(peers, vec![("fd00::1".into(), "laptop".into(), 30)]);

        // A new peer is shown at once, with the key-based name the peer list
        // also uses, and the names are marked out of date.
        let (peers, stale) = peers_of(vec![stats(1, None, 40), stats(3, None, 40)], &names);
        assert!(stale);
        assert_eq!(peers[1], ("fd00::3".into(), "peer-03030303".into(), 40));
        assert_eq!(
            yip_core::ipc::key_peer_name(&[3; 32]),
            "peer-03030303",
            "same as list_peers"
        );

        // A new peer with an alias shows it; an alias changed since the
        // peer list was read is shown and marks the names out of date.
        let (peers, stale) = peers_of(vec![stats(4, Some("printer"), 1)], &names);
        assert!(stale);
        assert_eq!(peers[0].1, "printer");
        let (peers, stale) = peers_of(vec![stats(2, Some("backup"), 1)], &names);
        assert!(stale);
        assert_eq!(peers[0].1, "backup");
    }

    fn traffic_frame(rx: u64, tx: u64) -> yip_core::ipc::TelemetryFrame {
        let mut v = frame_json(0, 0, None);
        v["snapshot"]["traffic"]["rx_bytes"] = rx.into();
        v["snapshot"]["traffic"]["tx_bytes"] = tx.into();
        telemetry_frame_from_json(v).unwrap().0
    }

    #[test]
    fn the_first_frame_has_no_throughput_not_zero() {
        let mut prev = None;
        let ev = normalize_telemetry_frame(
            &traffic_frame(5_000_000, 1_000_000),
            None,
            &mut prev,
            &Default::default(),
        );
        assert_eq!(ev.down_mbps, None, "nothing to compare with: NO DATA");
        assert_eq!(ev.up_mbps, None);
        assert!(prev.is_some(), "the reading is kept for the next frame");
        let json = serde_json::to_value(&ev).unwrap();
        assert!(json["down_mbps"].is_null(), "sent to the UI as null");
        assert!(json["up_mbps"].is_null());
    }

    #[test]
    fn a_counter_reset_has_no_throughput_and_a_later_frame_has_a_rate() {
        let at = std::time::Instant::now() - std::time::Duration::from_secs(2);
        // yipd restarted: its counters are below the last reading.
        let mut prev = Some((9_000_000, 9_000_000, at));
        let ev =
            normalize_telemetry_frame(&traffic_frame(10, 10), None, &mut prev, &Default::default());
        assert_eq!(ev.down_mbps, None, "a reset is not a 0 Mbps reading");
        assert_eq!(ev.up_mbps, None);

        // 2 s after a reading, 1 MB more down and none up: a real rate,
        // and a measured 0.0 up stays a measurement.
        let mut prev = Some((1_000_000, 500, at));
        let ev = normalize_telemetry_frame(
            &traffic_frame(2_000_000, 500),
            None,
            &mut prev,
            &Default::default(),
        );
        let down = ev.down_mbps.expect("measured");
        assert!((3.5..=4.0).contains(&down), "about 4 Mbit/s, got {down}");
        assert_eq!(ev.up_mbps, Some(0.0));
    }

    #[test]
    fn frame_peers_carry_yipd_state_and_an_idle_peer_is_not_connected() {
        let established = stats(1, Some("a"), 1);
        let mut idle_no_endpoint = stats(2, Some("b"), 1);
        idle_no_endpoint["state"] = "Idle".into();
        idle_no_endpoint["endpoint"] = serde_json::Value::Null;
        let mut idle_with_endpoint = stats(3, Some("c"), 1);
        idle_with_endpoint["state"] = "idle".into();
        let mut relayed = stats(4, Some("d"), 1);
        relayed["transport"] = "Relay".into();
        let mut v = frame_json(0, 0, None);
        v["peers"] = serde_json::Value::Array(vec![
            established,
            idle_no_endpoint,
            idle_with_endpoint,
            relayed,
        ]);
        let (frame, _) = telemetry_frame_from_json(v).unwrap();
        let (peers, _) = frame_peers(&frame, &Default::default()).unwrap();
        assert_eq!(peers[0].state.as_deref(), Some("Established"));
        assert!(peers[0].is_connected());
        assert!(peers[0].direct);
        // Never reached, with or without an endpoint: not connected, so
        // neither online nor shown as a relay hop.
        assert_eq!(peers[1].state.as_deref(), Some("Idle"));
        assert!(!peers[1].is_connected());
        assert!(!peers[2].is_connected());
        // An established peer over a relay is connected and relayed.
        assert!(peers[3].is_connected());
        assert!(!peers[3].direct);
    }

    #[test]
    fn nothing_recovered_or_lost_is_no_data_not_100_percent() {
        // Older yipd sends 1.0 with nothing to report.
        assert_eq!(rate(frame_json(0, 0, Some(1.0.into()))), None);
    }

    #[test]
    fn recovered_only_and_dropped_only_are_reported() {
        assert_eq!(rate(frame_json(5, 0, Some(1.0.into()))), Some(100.0));
        assert_eq!(rate(frame_json(0, 3, Some(0.0.into()))), Some(0.0));
        assert_eq!(rate(frame_json(1, 1, Some(0.5.into()))), Some(50.0));
    }

    #[test]
    fn a_null_or_missing_ratio_is_accepted_as_no_data() {
        // Newer yipd (yip #579) sends null with no data; the frame still
        // parses, so the live figures keep working.
        assert_eq!(rate(frame_json(0, 0, Some(serde_json::Value::Null))), None);
        assert_eq!(rate(frame_json(0, 0, None)), None);
        assert_eq!(rate(frame_json(2, 1, Some(serde_json::Value::Null))), None);
        assert_eq!(rate(frame_json(2, 1, None)), None);
        let (frame, ratio) = telemetry_frame_from_json(frame_json(0, 0, None)).unwrap();
        assert_eq!(ratio, None);
        assert_eq!(frame.snapshot.fec.recovery_rate_ratio, 0.0);
    }
}
