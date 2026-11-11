#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![deny(unsafe_code)]

pub mod commands;
pub mod mobile;
#[cfg(desktop)]
pub mod tray;

use commands::AppState;
use std::path::PathBuf;
use std::sync::Arc;
use tauri::Manager;
use yip_core::ipc::IpcClient;
use yip_core::profile::ProfileStore;
use yip_core::storage::KeyringStore;
use yip_core::telemetry::TelemetryEngine;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let start_minimized = std::env::args().any(|arg| arg == "--minimized" || arg == "-m");
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    let socket_path = std::env::var("YIP_SOCKET")
        .or_else(|_| std::env::var("YIPD_SOCKET"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(format!("{home}/.yip/yipd.sock")));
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
            let _ = tray::setup_tray(app.handle());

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
            commands::connect_profile,
            commands::disconnect,
            commands::list_profiles,
            commands::save_profile,
            commands::delete_profile,
            commands::list_peers,
            commands::get_telemetry,
            commands::export_diagnostics,
            commands::check_certificate,
            commands::renew_certificate,
            commands::revoke_certificate,
            commands::negotiate_hybrid_handshake,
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
            commands::export_session_keylog,
            commands::export_wireshark_dissector,
            commands::export_pcapng_capture,
            commands::get_crypto_sessions,
            commands::trigger_peer_rekey,
            commands::get_mobile_provider_config,
            commands::get_ios_app_group_path,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
