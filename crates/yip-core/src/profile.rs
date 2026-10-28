use crate::errors::YipError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub enum RouteMode {
    MeshOnly,
    #[serde(alias = "ExitNode")]
    FullExitNode,
    SplitTunnel,
}

fn default_route_mode() -> RouteMode {
    RouteMode::MeshOnly
}

fn default_true() -> bool {
    true
}

fn default_created_at() -> String {
    "2026-10-27T20:00:00Z".to_string()
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub network_id: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub assigned_ip: Option<String>,
    #[serde(default = "default_route_mode")]
    pub route_mode: RouteMode,
    #[serde(default = "default_true")]
    pub daita_enabled: bool,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub certificate: Option<crate::certificate::MeshCertificate>,
    #[serde(default)]
    pub ca_server: Option<String>,
    #[serde(default)]
    pub ca_root_pubkey: Option<String>,
    #[serde(default = "default_created_at")]
    pub created_at: String,
}

impl Profile {
    pub fn new(name: String, network_id: String, route_mode: RouteMode) -> Self {
        Self {
            id: blake3::hash(format!("{}:{}", name, network_id).as_bytes())
                .to_hex()
                .to_string(),
            name,
            network_id,
            endpoint: None,
            assigned_ip: None,
            route_mode,
            daita_enabled: true,
            auto_connect: false,
            certificate: None,
            ca_server: None,
            ca_root_pubkey: None,
            created_at: "2026-10-27T20:00:00Z".to_string(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq)]
struct ProfileData {
    active_profile_id: Option<String>,
    profiles: Vec<Profile>,
}

#[derive(Debug, Clone)]
pub struct ProfileStore {
    path: PathBuf,
    data: ProfileData,
}

impl ProfileStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            data: ProfileData::default(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(path: PathBuf) -> Result<Self, YipError> {
        if !path.exists() {
            return Ok(Self::new(path));
        }
        let content = fs::read_to_string(&path)?;
        let data: ProfileData = serde_json::from_str(&content)
            .map_err(|e| YipError::Profile(format!("JSON parse error: {e}")))?;
        Ok(Self { path, data })
    }

    pub fn save(&self) -> Result<(), YipError> {
        let parent = self.path.parent().unwrap_or_else(|| Path::new(""));
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&self.data)
            .map_err(|e| YipError::Profile(format!("Serialization error: {e}")))?;

        let file_stem = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("profile");
        let tmp_path = if parent.as_os_str().is_empty() {
            PathBuf::from(format!(".{file_stem}.{}.tmp", std::process::id()))
        } else {
            parent.join(format!(".{file_stem}.{}.tmp", std::process::id()))
        };

        fs::write(&tmp_path, json.as_bytes())?;
        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }

    pub fn add(&mut self, profile: Profile) -> Result<(), YipError> {
        self.data.profiles.retain(|p| p.id != profile.id);
        self.data.profiles.push(profile);
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Result<bool, YipError> {
        let prev_len = self.data.profiles.len();
        self.data.profiles.retain(|p| p.id != id);
        if self.data.active_profile_id.as_deref() == Some(id) {
            self.data.active_profile_id = None;
        }
        Ok(self.data.profiles.len() < prev_len)
    }

    pub fn list(&self) -> Vec<Profile> {
        self.data.profiles.clone()
    }

    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.data.profiles.iter().find(|p| p.id == id)
    }

    pub fn set_active(&mut self, id: Option<String>) -> Result<(), YipError> {
        if let Some(ref target_id) = id {
            if !self.data.profiles.iter().any(|p| &p.id == target_id) {
                return Err(YipError::Profile(format!(
                    "Profile {target_id} does not exist"
                )));
            }
        }
        self.data.active_profile_id = id;
        Ok(())
    }

    pub fn get_active(&self) -> Option<&Profile> {
        let active_id = self.data.active_profile_id.as_ref()?;
        self.get(active_id)
    }

    /// Evaluates all profiles' certificates and performs background renewal on any
    /// certificate meeting or exceeding the 70% elapsed TTL threshold.
    pub fn check_and_renew_certificates(
        &mut self,
        now_secs: u64,
        coordinator: &crate::certificate::ThresholdCaCoordinator,
        ttl_secs: u64,
    ) -> Vec<String> {
        let mut renewed_ids = Vec::new();
        for profile in &mut self.data.profiles {
            if let Some(ref cert) = profile.certificate {
                if !cert.is_revoked && cert.is_due_for_renewal(now_secs) {
                    if let Ok(new_cert) = coordinator.renew(cert, now_secs, ttl_secs) {
                        profile.certificate = Some(new_cert);
                        renewed_ids.push(profile.id.clone());
                    }
                }
            }
        }
        renewed_ids
    }

    /// Mark a profile's certificate as revoked with a descriptive reason.
    pub fn revoke_profile_certificate(
        &mut self,
        profile_id: &str,
        reason: String,
    ) -> Result<bool, YipError> {
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            if let Some(ref mut cert) = profile.certificate {
                cert.revoke(reason);
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Attach a newly enrolled certificate to a specific profile.
    pub fn attach_certificate(
        &mut self,
        profile_id: &str,
        cert: crate::certificate::MeshCertificate,
    ) -> Result<bool, YipError> {
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            profile.certificate = Some(cert);
            return Ok(true);
        }
        Ok(false)
    }
}
