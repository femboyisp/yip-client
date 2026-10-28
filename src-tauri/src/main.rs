#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod tray;

use commands::AppState;
use std::path::PathBuf;
use yip_core::ipc::IpcClient;
use yip_core::profile::ProfileStore;
use yip_core::telemetry::TelemetryEngine;

fn main() {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let socket_path = PathBuf::from(format!("{home}/.yip/yipd.sock"));
    let profile_path = PathBuf::from(format!("{home}/.config/yip/profiles.json"));

    let state = AppState::new(
        IpcClient::new(socket_path),
        ProfileStore::load(profile_path)
            .unwrap_or_else(|_| ProfileStore::new(PathBuf::from("profiles.json"))),
        TelemetryEngine::new(30),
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
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
