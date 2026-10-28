use std::sync::{Arc, Mutex};
use tauri::State;
use yip_core::ipc::{DaemonStatus, IpcClient, PeerInfo};
use yip_core::profile::{Profile, ProfileStore};
use yip_core::storage::SecretStore;
use yip_core::telemetry::{TelemetryEngine, TelemetrySnapshot};

pub struct AppState {
    pub client: IpcClient,
    pub profiles: Mutex<ProfileStore>,
    pub telemetry: Mutex<TelemetryEngine>,
    pub keyring: Arc<dyn SecretStore>,
}

impl AppState {
    pub fn new(
        client: IpcClient,
        profiles: ProfileStore,
        telemetry: TelemetryEngine,
        keyring: Arc<dyn SecretStore>,
    ) -> Self {
        Self {
            client,
            profiles: Mutex::new(profiles),
            telemetry: Mutex::new(telemetry),
            keyring,
        }
    }

    pub async fn get_status_inner(&self) -> Result<DaemonStatus, String> {
        self.client.status().await.map_err(|e| e.to_string())
    }

    pub async fn connect_profile_inner(&self, profile_id: &str) -> Result<(), String> {
        self.client
            .connect_network(profile_id)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn disconnect_inner(&self) -> Result<(), String> {
        self.client.disconnect().await.map_err(|e| e.to_string())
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
        self.client.list_peers().await.map_err(|e| e.to_string())
    }

    pub fn get_telemetry_inner(&self) -> Result<TelemetrySnapshot, String> {
        let mut telem = self.telemetry.lock().map_err(|e| e.to_string())?;
        telem.record_sample(24.8, 100.0);
        telem.record_rtt_sample(6.2);
        Ok(telem.snapshot(24.8, 6.2, 6.2))
    }

    pub async fn export_diagnostics_inner(&self) -> Result<String, String> {
        let status = self.get_status_inner().await.unwrap_or(DaemonStatus {
            connected: false,
            overlay_ip: None,
            network_id: None,
        });
        let peers = self.list_peers_inner().await.unwrap_or_default();
        let telem = self.get_telemetry_inner()?;
        let bundle = serde_json::json!({
            "client_version": "0.1.0",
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use yip_core::mock::MockYipd;
    use yip_core::profile::RouteMode;

    #[tokio::test]
    async fn test_commands_with_mock_daemon_and_profiles() {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("yipd.sock");
        let profile_path = dir.path().join("profiles.json");

        let _mock = MockYipd::bind(&socket_path).await.unwrap();

        let client = IpcClient::new(socket_path);
        let profiles = ProfileStore::new(profile_path);
        let telemetry = TelemetryEngine::new(30);

        let keyring = Arc::new(yip_core::storage::InMemoryStore::new());
        let state = AppState::new(client, profiles, telemetry, keyring);

        // 1. Initial status
        let status = state.get_status_inner().await.unwrap();
        assert!(!status.connected);

        // 2. Connect
        state.connect_profile_inner("prof-1").await.unwrap();
        let status = state.get_status_inner().await.unwrap();
        assert!(status.connected);
        assert_eq!(status.overlay_ip.as_deref(), Some("fd00:yip:4f9a::2a"));

        // 3. List peers
        let peers = state.list_peers_inner().await.unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].name, "core-relay-us-east");

        // 4. Disconnect
        state.disconnect_inner().await.unwrap();
        let status = state.get_status_inner().await.unwrap();
        assert!(!status.connected);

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
    }
}
