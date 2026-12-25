//! A world-readable summary of the kill switch, so the desktop app can show
//! it without running the helper (and without a password prompt just to
//! look).
//!
//! The helper writes `status.json` in its runtime directory
//! (`/run/yip-netguard`, mode 0755) after every arm, disarm, restore and
//! status, and the watch service on every pass. It holds no addresses: no
//! peers, relays or cgroup paths, only what the card shows.

use crate::ops::StatusReport;
use crate::{fsutil, NetguardError, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// The runtime directory.
pub const DEFAULT_RUN_DIR: &str = "/run/yip-netguard";
/// The summary's file name in it.
pub const STATUS_FILE: &str = "status.json";

/// The kernel part of the summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKernel {
    /// The kill-switch table is installed.
    pub nft_table: bool,
    /// Packets dropped by the output chain since arming, if readable.
    pub blocked_packets: Option<u64>,
}

/// The saved settings, without addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicSettings {
    /// yipd's tunnel interface.
    pub tunnel_ifname: String,
    /// Saved for an exit node (refused for now; see the error).
    pub exit_node: bool,
    /// The local-network exception.
    pub allow_lan: bool,
    /// The forwarding exception.
    pub allow_forward: bool,
}

/// `{ "config": ... }`, the shape the app reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicSaved {
    /// The saved settings.
    pub config: PublicSettings,
}

/// What `status.json` holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicStatus {
    /// The kill switch is armed.
    pub armed: bool,
    /// The kernel state.
    pub status: PublicKernel,
    /// The saved settings, if any.
    pub saved: Option<PublicSaved>,
    /// The saved settings are not applied yet.
    pub pending: bool,
    /// What the kill switch holds back for now.
    pub warnings: Vec<String>,
    /// Why the state cannot be trusted, if so.
    pub error: Option<String>,
    /// When this was written (seconds since the Unix epoch).
    pub updated_unix: u64,
}

impl PublicStatus {
    /// The summary of `report`, stamped now.
    pub fn from_report(report: &StatusReport) -> Self {
        Self {
            armed: report.armed,
            status: PublicKernel {
                nft_table: report.status.nft_table,
                blocked_packets: report.status.blocked_packets,
            },
            saved: report.saved.as_ref().map(|st| PublicSaved {
                config: PublicSettings {
                    tunnel_ifname: st.config.tunnel_ifname.clone(),
                    exit_node: st.config.exit_node,
                    allow_lan: st.config.allow_lan,
                    allow_forward: st.config.allow_forward,
                },
            }),
            pending: report.pending,
            warnings: report.warnings.clone(),
            error: report.error.clone(),
            updated_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        }
    }
}

/// Writes the summary of `report` to `dir/status.json` (0644), creating
/// `dir` (0755) if needed. Refuses a directory others can write to.
pub fn write(dir: &Path, report: &StatusReport) -> Result<()> {
    if !dir.exists() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o755);
        }
        b.create(dir)?;
    }
    fsutil::check_dir_private(dir)?;
    let json = serde_json::to_string(&PublicStatus::from_report(report))
        .map_err(|e| NetguardError::State(e.to_string()))?;
    fsutil::replace(dir, STATUS_FILE, json.as_bytes(), 0o644)
}

/// Reads `dir/status.json`. `Ok(None)` when it is not there.
pub fn read(dir: &Path) -> Result<Option<PublicStatus>> {
    match std::fs::read_to_string(dir.join(STATUS_FILE)) {
        Ok(s) => serde_json::from_str(&s)
            .map(Some)
            .map_err(|e| NetguardError::State(format!("{STATUS_FILE}: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::killswitch::{ArmedState, KillSwitchStatus};
    use crate::nft::KillSwitchConfig;

    #[test]
    fn the_summary_holds_no_addresses_and_is_world_readable() {
        let report = StatusReport {
            armed: true,
            status: KillSwitchStatus {
                nft_table: true,
                blocked_packets: Some(3),
            },
            saved: Some(ArmedState {
                config: KillSwitchConfig {
                    underlay: vec!["203.0.113.7:4500".parse().unwrap()],
                    yipd_cgroup: Some("system.slice/yipd.service".into()),
                    allow_lan: true,
                    ..KillSwitchConfig::new("yip0")
                },
                cgroup_id: Some(9),
                mesh: Vec::new(),
                mesh4_known: true,
                mesh6_known: true,
                pending: false,
            }),
            pending: false,
            error: None,
            warnings: vec!["w".into()],
        };
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run");
        write(&run, &report).unwrap();
        let text = std::fs::read_to_string(run.join(STATUS_FILE)).unwrap();
        assert!(!text.contains("203.0.113.7"), "{text}");
        assert!(!text.contains("yipd.service"), "{text}");
        let back = read(&run).unwrap().unwrap();
        assert!(back.armed && back.status.nft_table);
        assert_eq!(back.status.blocked_packets, Some(3));
        assert!(back.saved.unwrap().config.allow_lan);
        assert_eq!(back.warnings, vec!["w".to_string()]);
        assert!(back.updated_unix > 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&run.join(STATUS_FILE)), 0o644);
            assert_eq!(mode(&run), 0o755);
        }
        assert_eq!(read(&dir.path().join("none")).unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_directory_others_can_write() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let report = StatusReport {
            armed: false,
            status: KillSwitchStatus::default(),
            saved: None,
            pending: false,
            error: None,
            warnings: Vec::new(),
        };
        assert!(write(dir.path(), &report).is_err());
    }
}
