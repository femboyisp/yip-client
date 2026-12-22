#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![deny(unsafe_code)]

pub mod commands;
pub mod mobile;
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
    down_mbps: f64,
    up_mbps: f64,
    fec_recovery_rate: f64,
    avg_rtt_ms: f64,
    peers: Option<Vec<yip_core::ipc::PeerInfo>>,
}

#[cfg(desktop)]
fn normalize_telemetry_frame(
    frame: &yip_core::ipc::TelemetryFrame,
    prev_bytes: &mut Option<(u64, u64, std::time::Instant)>,
) -> TelemetryStreamEvent {
    let now = std::time::Instant::now();
    let rx = frame.snapshot.traffic.rx_bytes;
    let tx = frame.snapshot.traffic.tx_bytes;
    let (down_mbps, up_mbps) = if let Some((prev_rx, prev_tx, prev_at)) = *prev_bytes {
        let dt = now.saturating_duration_since(prev_at).as_secs_f64();
        if dt > 0.05 {
            let drx = rx.saturating_sub(prev_rx) as f64;
            let dtx = tx.saturating_sub(prev_tx) as f64;
            (
                ((drx * 8.0) / (dt * 1_000_000.0) * 10.0).round() / 10.0,
                ((dtx * 8.0) / (dt * 1_000_000.0) * 10.0).round() / 10.0,
            )
        } else {
            (0.0, 0.0)
        }
    } else {
        (0.0, 0.0)
    };
    *prev_bytes = Some((rx, tx, now));

    let fec_recovery_rate = (frame.snapshot.fec.recovery_rate_ratio * 100.0).clamp(0.0, 100.0);
    let rtt_samples: Vec<f64> = frame
        .peers
        .as_ref()
        .map(|list| {
            list.iter()
                .filter_map(|p| p.rtt_ms.map(|v| v as f64))
                .collect()
        })
        .unwrap_or_default();
    let avg_rtt_ms = if rtt_samples.is_empty() {
        0.0
    } else {
        ((rtt_samples.iter().sum::<f64>() / rtt_samples.len() as f64) * 10.0).round() / 10.0
    };

    let peers = frame.peers.as_ref().map(|list| {
        list.iter()
            .map(|p| {
                let name = p
                    .alias
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        let mut hex = String::with_capacity(12);
                        for b in &p.public_key[..6] {
                            hex.push_str(&format!("{b:02x}"));
                        }
                        hex
                    });
                let direct = p.endpoint.is_some()
                    && !p.transport.eq_ignore_ascii_case("relay")
                    && !p.transport.eq_ignore_ascii_case("relayed");
                yip_core::ipc::PeerInfo {
                    name,
                    ip: p.node_addr.to_string(),
                    rtt_ms: p.rtt_ms.unwrap_or(0) as f64,
                    rx_bytes: p.rx_bytes,
                    tx_bytes: p.tx_bytes,
                    direct,
                    endpoint: p.endpoint.map(|addr| addr.to_string()),
                    ..yip_core::ipc::PeerInfo::default()
                }
            })
            .collect()
    });

    TelemetryStreamEvent {
        seq: frame.seq,
        down_mbps,
        up_mbps,
        fec_recovery_rate,
        avg_rtt_ms,
        peers,
    }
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
                state.set_link_sink(Arc::new(move |update| match update {
                    yip_core::control::LinkUpdate::Telemetry(frame) => {
                        let Ok(mut prev) = prev_bytes.lock() else {
                            return;
                        };
                        let ev = normalize_telemetry_frame(&frame, &mut prev);
                        let _ = stream_app.emit("yip-telemetry", &ev);
                    }
                    // Why the link is still connecting (yipd not up yet, ...).
                    yip_core::control::LinkUpdate::Retrying(err) => {
                        let _ = stream_app.emit("yip-link-retry", err.to_string());
                    }
                    yip_core::control::LinkUpdate::Status(_) => {}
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
            commands::get_mnemonic_backup_status,
            commands::set_mnemonic_backup_status,
            commands::get_audit_logs,
            commands::record_audit_event,
            commands::export_audit_logs,
            commands::export_wireshark_dissector,
            commands::get_crypto_sessions,
            commands::trigger_peer_rekey,
            commands::get_mobile_provider_config,
            commands::get_ios_app_group_path,
            commands::derive_node_ipv6,
            commands::set_crypto_workers,
            commands::rename_profile_device,
            commands::set_profile_mdns,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
