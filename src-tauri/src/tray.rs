use crate::commands::AppState;
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, Runtime,
};
use yip_core::profile::Profile;

pub const TRAY_ID: &str = "yip-tray";

/// Formats the native tray tooltip string reflecting active connection, profile, and RTT.
pub fn format_tray_tooltip(
    connected: bool,
    overlay_ip: Option<&str>,
    profile_name: Option<&str>,
    avg_rtt_ms: f64,
    show_latency: bool,
) -> String {
    if connected {
        let ip_str = overlay_ip.unwrap_or("::");
        let name_str = profile_name.unwrap_or("Mesh");
        if show_latency && avg_rtt_ms > 0.0 {
            format!("yip: {name_str} ({ip_str}) • {avg_rtt_ms:.1} ms RTT")
        } else {
            format!("yip: {name_str} ({ip_str}) • Connected")
        }
    } else {
        let name_str = profile_name.map(|n| format!(" [{n}]")).unwrap_or_default();
        format!("yip: Disconnected{name_str}")
    }
}

/// Builds the system tray context menu reflecting the current daemon and profile state.
pub fn build_tray_menu<R: Runtime>(
    app: &AppHandle<R>,
    connected: bool,
    active_profile: Option<&Profile>,
    profiles: &[Profile],
    overlay_ip: Option<&str>,
) -> Result<Menu<R>, tauri::Error> {
    let active_name = active_profile.map(|p| p.name.as_str()).unwrap_or("Default");
    let active_id = active_profile.map(|p| p.id.as_str());

    // 1. Status Indicator Item (Disabled informative header)
    let status_text = if connected {
        let ip_str = overlay_ip.unwrap_or("::");
        format!("● ONLINE: {active_name} [{ip_str}]")
    } else {
        format!("○ DISCONNECTED [{active_name}]")
    };
    let status_item = MenuItem::with_id(app, "tray_status", &status_text, false, None::<&str>)?;

    // 2. Click-to-connect / disconnect action item
    let toggle_item = if connected {
        MenuItem::with_id(
            app,
            "toggle_disconnect",
            "Disconnect Mesh",
            true,
            None::<&str>,
        )?
    } else {
        let label = format!("Connect to {active_name}");
        MenuItem::with_id(app, "toggle_connect", &label, true, None::<&str>)?
    };

    let sep1 = PredefinedMenuItem::separator(app)?;

    // 3. Profile Quick-Switcher Submenu
    let mut profile_menu_items: Vec<MenuItem<R>> = Vec::new();
    for p in profiles {
        let is_active = active_id == Some(p.id.as_str());
        let prefix = if is_active { "●" } else { "○" };
        let item_title = format!("{prefix} {}", p.name);
        let item_id = format!("profile:{}", p.id);
        let item = MenuItem::with_id(app, item_id, item_title, true, None::<&str>)?;
        profile_menu_items.push(item);
    }
    let profile_items_refs: Vec<&dyn tauri::menu::IsMenuItem<R>> = profile_menu_items
        .iter()
        .map(|item| item as &dyn tauri::menu::IsMenuItem<R>)
        .collect();

    let profiles_submenu = Submenu::with_items(
        app,
        "Mesh Profiles",
        !profiles.is_empty(),
        &profile_items_refs,
    )?;

    let sep2 = PredefinedMenuItem::separator(app)?;

    // 4. Window management items
    let show_item = MenuItem::with_id(app, "show", "Show Yip Window", true, None::<&str>)?;
    let hide_item = MenuItem::with_id(app, "hide", "Minimize to Tray", true, None::<&str>)?;

    let sep3 = PredefinedMenuItem::separator(app)?;

    // 5. Exit application
    let quit_item = MenuItem::with_id(app, "quit", "Quit Yip", true, None::<&str>)?;

    Menu::with_items(
        app,
        &[
            &status_item,
            &toggle_item,
            &sep1,
            &profiles_submenu,
            &sep2,
            &show_item,
            &hide_item,
            &sep3,
            &quit_item,
        ],
    )
}

/// Dynamically updates the tray icon's tooltip and context menu from
/// AppState. Called on every tunnel state change.
pub fn update_tray<R: Runtime>(app: &AppHandle<R>) {
    let state = app.state::<AppState>();

    let connected = state.tunnel_state() == yip_core::tunnel::TunnelState::Connected;
    let (active, profiles, prefs, avg_rtt) = {
        let store = match state.profiles.lock() {
            Ok(s) => s,
            Err(_) => return,
        };
        let active = store.get_active().cloned();
        let profiles = store.list();
        let prefs = state.tray_preferences();

        let avg_rtt = if let Ok(telem) = state.telemetry.lock() {
            let snap = telem.snapshot(0.0, 0.0, 0.0);
            snap.avg_rtt_ms
        } else {
            0.0
        };
        (active, profiles, prefs, avg_rtt)
    };

    let tooltip = format_tray_tooltip(
        connected,
        None,
        active.as_ref().map(|p| p.name.as_str()),
        avg_rtt,
        prefs.show_latency,
    );

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(tooltip));
        if let Ok(menu) = build_tray_menu(app, connected, active.as_ref(), &profiles, None) {
            let _ = tray.set_menu(Some(menu));
        }
    }
}

/// Asynchronous tray updater that queries live daemon status and builds the accurate menu.
pub async fn update_tray_async<R: Runtime>(app: AppHandle<R>) {
    let state = app.state::<AppState>();

    let status = state
        .get_status_inner()
        .await
        .unwrap_or(yip_core::ipc::DaemonStatus {
            connected: false,
            overlay_ip: None,
            network_id: None,
            active_kem: None,
            crypto_workers: 0,
        });

    let (active_profile, profiles, prefs) = {
        let store = match state.profiles.lock() {
            Ok(s) => s,
            Err(_) => return,
        };
        (
            store.get_active().cloned(),
            store.list(),
            state.tray_preferences(),
        )
    };

    let avg_rtt = if let Ok(telem) = state.telemetry.lock() {
        telem.snapshot(0.0, 0.0, 0.0).avg_rtt_ms
    } else {
        0.0
    };

    let tooltip = format_tray_tooltip(
        status.connected,
        status.overlay_ip.as_deref(),
        active_profile.as_ref().map(|p| p.name.as_str()),
        avg_rtt,
        prefs.show_latency,
    );

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(tooltip));
        if let Ok(menu) = build_tray_menu(
            &app,
            status.connected,
            active_profile.as_ref(),
            &profiles,
            status.overlay_ip.as_deref(),
        ) {
            let _ = tray.set_menu(Some(menu));
        }
    }
}

/// Dispatches tray menu item click events.
pub fn handle_menu_event<R: Runtime>(app: &AppHandle<R>, event_id: &str) {
    match event_id {
        "show" => {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }
        "hide" => {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.hide();
            }
        }
        "toggle_disconnect" => {
            let app_clone = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_clone.state::<AppState>();
                let _ = state.disconnect_inner().await;
                update_tray_async(app_clone.clone()).await;
                let _ = app_clone.emit("status-changed", ());
            });
        }
        "toggle_connect" => {
            let app_clone = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_clone.state::<AppState>();
                let active_id = {
                    let store = state.profiles.lock().ok();
                    store.and_then(|s| s.get_active().map(|p| p.id.clone()))
                };
                if let Some(id) = active_id {
                    let _ = state.connect_profile_inner(&id).await;
                    update_tray_async(app_clone.clone()).await;
                    let _ = app_clone.emit("status-changed", ());
                }
            });
        }
        id if id.starts_with("profile:") => {
            let profile_id = id["profile:".len()..].to_string();
            let app_clone = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_clone.state::<AppState>();
                let should_reconnect = {
                    let mut store = match state.profiles.lock() {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    let _ = store.set_active(Some(profile_id.clone()));
                    let _ = store.save();
                    true
                };

                if should_reconnect {
                    let _ = state.connect_profile_inner(&profile_id).await;
                }
                update_tray_async(app_clone.clone()).await;
                let _ = app_clone.emit("profile-changed", profile_id);
                let _ = app_clone.emit("status-changed", ());
            });
        }
        "quit" => {
            app.exit(0);
        }
        _ => {}
    }
}

/// Sets up the initial system tray icon, menu, left-click toggle, and event listeners.
pub fn setup_tray<R: Runtime>(app: &AppHandle<R>) -> Result<TrayIcon<R>, tauri::Error> {
    let state = app.state::<AppState>();
    let (active, profiles, prefs) = {
        let store = state.profiles.lock().unwrap();
        (
            store.get_active().cloned(),
            store.list(),
            state.tray_preferences(),
        )
    };

    let tooltip = format_tray_tooltip(
        false,
        None,
        active.as_ref().map(|p| p.name.as_str()),
        0.0,
        prefs.show_latency,
    );

    let menu = build_tray_menu(app, false, active.as_ref(), &profiles, None)?;

    TrayIconBuilder::with_id(TRAY_ID)
        .tooltip(&tooltip)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                if let Some(window) = tray.app_handle().get_webview_window("main") {
                    if window.is_visible().unwrap_or(false) {
                        let _ = window.hide();
                    } else {
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                }
            }
        })
        .on_menu_event(|app, event| {
            handle_menu_event(app, event.id.as_ref());
        })
        .build(app)
}
