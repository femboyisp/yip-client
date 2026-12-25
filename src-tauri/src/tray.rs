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
    avg_rtt_ms: Option<f64>,
    show_latency: bool,
) -> String {
    if connected {
        let ip_str = overlay_ip.unwrap_or("::");
        let name_str = profile_name.unwrap_or("Mesh");
        if let Some(rtt) = avg_rtt_ms.filter(|_| show_latency) {
            format!(
                "yip: {name_str} ({ip_str}) • {} RTT",
                yip_core::ipc::format_rtt(rtt)
            )
        } else {
            format!("yip: {name_str} ({ip_str}) • Connected")
        }
    } else {
        let name_str = profile_name.map(|n| format!(" [{n}]")).unwrap_or_default();
        format!("yip: Disconnected{name_str}")
    }
}

/// Tooltip suffix while yipd is not applying the active profile's split
/// rules (see `AppState::split_warning`).
pub fn with_split_warning(tooltip: String, split_warning: Option<&str>) -> String {
    match split_warning {
        Some(_) => format!("{tooltip} • split rules NOT applied"),
        None => tooltip,
    }
}

/// Menu line for a split warning: kept short, the full text is on the split
/// card.
pub fn split_warning_label(warning: &str) -> String {
    const MAX: usize = 80;
    let short: String = warning.chars().take(MAX).collect();
    let ellipsis = if warning.chars().count() > MAX {
        "…"
    } else {
        ""
    };
    format!("Split rules NOT applied: {short}{ellipsis}")
}

/// Builds the system tray context menu reflecting the current daemon and profile state.
pub fn build_tray_menu<R: Runtime>(
    app: &AppHandle<R>,
    connected: bool,
    active_profile: Option<&Profile>,
    profiles: &[Profile],
    overlay_ip: Option<&str>,
    split_warning: Option<&str>,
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
    let warning_item = split_warning
        .map(|w| {
            MenuItem::with_id(
                app,
                "split_warning",
                split_warning_label(w),
                false,
                None::<&str>,
            )
        })
        .transpose()?;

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

    let mut items: Vec<&dyn tauri::menu::IsMenuItem<R>> = vec![&status_item];
    if let Some(w) = &warning_item {
        items.push(w);
    }
    items.push(&toggle_item);
    items.push(&sep1);
    items.push(&profiles_submenu);
    items.push(&sep2);
    items.push(&show_item);
    items.push(&hide_item);
    items.push(&sep3);
    items.push(&quit_item);
    Menu::with_items(app, &items)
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
            let snap = telem.snapshot(None, None, None);
            snap.avg_rtt_ms
        } else {
            None
        };
        (active, profiles, prefs, avg_rtt)
    };

    let split_warning = state.split_warning();
    let tooltip = with_split_warning(
        format_tray_tooltip(
            connected,
            None,
            active.as_ref().map(|p| p.name.as_str()),
            avg_rtt,
            prefs.show_latency,
        ),
        split_warning.as_deref(),
    );

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(tooltip));
        if let Ok(menu) = build_tray_menu(
            app,
            connected,
            active.as_ref(),
            &profiles,
            None,
            split_warning.as_deref(),
        ) {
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
        telem.snapshot(None, None, None).avg_rtt_ms
    } else {
        None
    };

    let split_warning = state.split_warning();
    let tooltip = with_split_warning(
        format_tray_tooltip(
            status.connected,
            status.overlay_ip.as_deref(),
            active_profile.as_ref().map(|p| p.name.as_str()),
            avg_rtt,
            prefs.show_latency,
        ),
        split_warning.as_deref(),
    );

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(tooltip));
        if let Ok(menu) = build_tray_menu(
            &app,
            status.connected,
            active_profile.as_ref(),
            &profiles,
            status.overlay_ip.as_deref(),
            split_warning.as_deref(),
        ) {
            let _ = tray.set_menu(Some(menu));
        }
    }
}

/// A tray action failed: kept for the window and sent to it, so it is not
/// only on stderr.
fn report_tray_error<R: Runtime>(app: &AppHandle<R>, message: String) {
    eprintln!("yip tray: {message}");
    app.state::<AppState>().report_tray_error(message.clone());
    let _ = app.emit("tray-error", message);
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
                    // A refused split push is kept in split_warning, which
                    // the tray and the split card show.
                    if let Err(e) = state.connect_profile_inner(&id).await {
                        report_tray_error(&app_clone, e);
                    }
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
                let save_error = {
                    let mut store = match state.profiles.lock() {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    let _ = store.set_active(Some(profile_id.clone()));
                    store.save().err().map(|e| e.to_string())
                };
                // A successful connect saves the active profile again, and
                // reports its own save failure.
                if let Err(e) = state.connect_profile_inner(&profile_id).await {
                    let message = match save_error {
                        Some(save) => {
                            format!("{e}; the active profile could not be saved either: {save}")
                        }
                        None => e,
                    };
                    report_tray_error(&app_clone, message);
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
        None,
        prefs.show_latency,
    );

    let menu = build_tray_menu(app, false, active.as_ref(), &profiles, None, None)?;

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
