#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod tray;

use commands::AppState;
use std::path::PathBuf;
use std::sync::Arc;
use yip_core::ipc::IpcClient;
use yip_core::profile::ProfileStore;
use yip_core::storage::KeyringStore;
use yip_core::telemetry::TelemetryEngine;

fn main() {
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
        .setup(|app| {
            let _ = tray::setup_tray(app.handle());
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
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
