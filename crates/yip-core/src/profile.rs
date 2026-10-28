use crate::errors::YipError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::IpAddr;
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

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
pub enum SplitMode {
    #[default]
    Exclude,
    Include,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct SplitTunnelConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: SplitMode,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub apps: Vec<String>,
}

fn parse_cidr(cidr_str: &str) -> Result<(IpAddr, u8), String> {
    let parts: Vec<&str> = cidr_str.trim().split('/').collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err(format!("Invalid CIDR syntax: '{cidr_str}'"));
    }
    let ip: IpAddr = parts[0]
        .parse()
        .map_err(|e| format!("Invalid IP address '{}': {e}", parts[0]))?;
    let prefix = if parts.len() == 2 {
        let p: u8 = parts[1]
            .parse()
            .map_err(|e| format!("Invalid prefix '{}': {e}", parts[1]))?;
        match ip {
            IpAddr::V4(_) if p > 32 => {
                return Err(format!("IPv4 prefix /{p} must be <= 32"));
            }
            IpAddr::V6(_) if p > 128 => {
                return Err(format!("IPv6 prefix /{p} must be <= 128"));
            }
            _ => p,
        }
    } else {
        match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    };
    Ok((ip, prefix))
}

fn ip_in_cidr(target: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (target, net) {
        (IpAddr::V4(t), IpAddr::V4(n)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 32 {
                return false;
            }
            let mask = !0u32 << (32 - prefix);
            (u32::from(t) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(t), IpAddr::V6(n)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 128 {
                return false;
            }
            let mask = !0u128 << (128 - prefix);
            (u128::from(t) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

fn domain_matches(target: &str, pattern: &str) -> bool {
    let target = target.trim().to_lowercase();
    let mut pattern = pattern.trim().to_lowercase();
    if pattern.starts_with("*.") {
        pattern = pattern[2..].to_string();
    } else if pattern.starts_with('.') {
        pattern = pattern[1..].to_string();
    }
    if target == pattern {
        return true;
    }
    target.ends_with(&format!(".{pattern}"))
}

fn app_matches(target: &str, pattern: &str) -> bool {
    let target = target.trim().to_lowercase();
    let pattern = pattern.trim().to_lowercase();
    if target == pattern {
        return true;
    }
    if target.ends_with(&format!("/{pattern}")) || target.ends_with(&format!("\\{pattern}")) {
        return true;
    }
    if pattern.ends_with(&format!("/{target}")) || pattern.ends_with(&format!("\\{target}")) {
        return true;
    }
    false
}

impl SplitTunnelConfig {
    pub fn validate(&self) -> Result<(), YipError> {
        for cidr in &self.cidrs {
            parse_cidr(cidr)
                .map_err(|e| YipError::Profile(format!("Invalid CIDR '{cidr}': {e}")))?;
        }
        for domain in &self.domains {
            let trimmed = domain.trim();
            if trimmed.is_empty() || trimmed.contains(' ') {
                return Err(YipError::Profile(format!(
                    "Invalid domain pattern '{domain}': cannot be empty or contain whitespace"
                )));
            }
        }
        for app in &self.apps {
            let trimmed = app.trim();
            if trimmed.is_empty() {
                return Err(YipError::Profile(
                    "Application rule cannot be empty or whitespace".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Evaluates routing policy for a flow.
    /// Returns `true` if traffic should route over the overlay mesh, or `false` to bypass.
    pub fn should_route_overlay(
        &self,
        ip: Option<&str>,
        domain: Option<&str>,
        app: Option<&str>,
    ) -> bool {
        if !self.enabled {
            return true;
        }

        let mut matched = false;

        if let Some(ip_str) = ip {
            if let Ok(parsed_ip) = ip_str.trim().parse::<IpAddr>() {
                for cidr in &self.cidrs {
                    if let Ok((net, prefix)) = parse_cidr(cidr) {
                        if ip_in_cidr(parsed_ip, net, prefix) {
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }

        if !matched {
            if let Some(dom) = domain {
                for pattern in &self.domains {
                    if domain_matches(dom, pattern) {
                        matched = true;
                        break;
                    }
                }
            }
        }

        if !matched {
            if let Some(target_app) = app {
                for pattern in &self.apps {
                    if app_matches(target_app, pattern) {
                        matched = true;
                        break;
                    }
                }
            }
        }

        match self.mode {
            SplitMode::Exclude => !matched,
            SplitMode::Include => matched,
        }
    }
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
    #[serde(default)]
    pub split_tunnel: Option<SplitTunnelConfig>,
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
            split_tunnel: None,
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

    /// Update or configure split-tunneling settings for a specific profile.
    pub fn update_split_tunnel(
        &mut self,
        profile_id: &str,
        config: SplitTunnelConfig,
    ) -> Result<Profile, YipError> {
        config.validate()?;
        if let Some(profile) = self.data.profiles.iter_mut().find(|p| p.id == profile_id) {
            profile.split_tunnel = Some(config);
            Ok(profile.clone())
        } else {
            Err(YipError::Profile(format!("Profile {profile_id} not found")))
        }
    }
}
