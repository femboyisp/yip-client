//! Windows Wintun virtual adapter configuration and Windows Service (SCM) lifecycle.

use crate::errors::YipError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const DEFAULT_WINTUN_RING_CAPACITY: u32 = 0x40_0000; // 4 MiB
pub const DEFAULT_WINDOWS_SERVICE_NAME: &str = "YipMeshService";
pub const DEFAULT_WINDOWS_DISPLAY_NAME: &str = "YipMesh Post-Quantum VPN Service";
pub const DEFAULT_WINDOWS_PIPE: &str = r"\\.\pipe\yipd";

/// Routing policy applied to the Windows Wintun interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum WindowsRouteMode {
    #[default]
    MeshOnly,
    SplitTunnel,
    ExitNode,
}

impl WindowsRouteMode {
    /// Parses a route mode string into a canonical `WindowsRouteMode`.
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "splittunnel" | "split" | "split_tunnel" | "split-tunnel" => Self::SplitTunnel,
            "exitnode" | "exit" | "vpn" | "fullexitnode" | "full" | "exit_node" | "exit-node" => {
                Self::ExitNode
            }
            _ => Self::MeshOnly,
        }
    }
}

/// Configuration for creating and configuring a Wintun adapter on Windows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WintunAdapterConfig {
    pub adapter_name: String,
    pub tunnel_type: String,
    pub overlay_ipv6: String,
    pub overlay_ipv4: Option<String>,
    pub mtu: u16,
    pub ring_capacity: u32,
    pub dns_servers: Vec<String>,
    pub route_mode: WindowsRouteMode,
}

impl Default for WintunAdapterConfig {
    fn default() -> Self {
        Self {
            adapter_name: "yip0".to_string(),
            tunnel_type: "YipMesh".to_string(),
            overlay_ipv6: "fd00:7969:70::1/64".to_string(),
            overlay_ipv4: None,
            mtu: 1380,
            ring_capacity: DEFAULT_WINTUN_RING_CAPACITY,
            dns_servers: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            route_mode: WindowsRouteMode::MeshOnly,
        }
    }
}

impl WintunAdapterConfig {
    /// Validates adapter name, MTU, ring capacity (power of two in 128 KiB..64 MiB), and overlay IP.
    pub fn validate(&self) -> Result<(), YipError> {
        let name = self.adapter_name.trim();
        if name.is_empty() || name.len() > 127 {
            return Err(YipError::Io(
                "Wintun adapter_name must be between 1 and 127 characters".to_string(),
            ));
        }
        if self.mtu < 576 || self.mtu > 9000 {
            return Err(YipError::Io(format!(
                "Wintun MTU {} out of valid range [576, 9000]",
                self.mtu
            )));
        }
        if !self.ring_capacity.is_power_of_two()
            || self.ring_capacity < 0x2_0000
            || self.ring_capacity > 0x400_0000
        {
            return Err(YipError::Io(format!(
                "Wintun ring_capacity {} must be a power of two in [131072, 67108864]",
                self.ring_capacity
            )));
        }
        if self.overlay_ipv6.trim().is_empty() {
            return Err(YipError::Io(
                "Wintun overlay_ipv6 must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    /// Generates the ordered `netsh` commands to assign addresses, MTU, routes, and DNS.
    pub fn netsh_configure_commands(&self) -> Vec<Vec<String>> {
        let iface = self.adapter_name.as_str();
        let mut cmds = Vec::new();
        let clean_v6 = self
            .overlay_ipv6
            .split('/')
            .next()
            .unwrap_or(&self.overlay_ipv6);
        cmds.push(vec![
            "interface".to_string(),
            "ipv6".to_string(),
            "set".to_string(),
            "subinterface".to_string(),
            iface.to_string(),
            format!("mtu={}", self.mtu),
            "store=active".to_string(),
        ]);
        cmds.push(vec![
            "interface".to_string(),
            "ipv6".to_string(),
            "add".to_string(),
            "address".to_string(),
            iface.to_string(),
            format!("{clean_v6}/64"),
            "store=active".to_string(),
        ]);
        cmds.push(vec![
            "interface".to_string(),
            "ipv6".to_string(),
            "add".to_string(),
            "route".to_string(),
            "fd00::/8".to_string(),
            iface.to_string(),
            "store=active".to_string(),
        ]);

        if self.route_mode == WindowsRouteMode::ExitNode {
            if let Some(ref v4) = self.overlay_ipv4 {
                let clean_v4 = v4.split('/').next().unwrap_or(v4);
                cmds.push(vec![
                    "interface".to_string(),
                    "ipv4".to_string(),
                    "set".to_string(),
                    "address".to_string(),
                    format!("name={iface}"),
                    "static".to_string(),
                    clean_v4.to_string(),
                    "255.255.255.255".to_string(),
                ]);
            }
            cmds.push(vec![
                "interface".to_string(),
                "ipv4".to_string(),
                "add".to_string(),
                "route".to_string(),
                "0.0.0.0/0".to_string(),
                iface.to_string(),
                "metric=5".to_string(),
                "store=active".to_string(),
            ]);
            cmds.push(vec![
                "interface".to_string(),
                "ipv6".to_string(),
                "add".to_string(),
                "route".to_string(),
                "::/0".to_string(),
                iface.to_string(),
                "metric=5".to_string(),
                "store=active".to_string(),
            ]);
        }

        if let Some(primary_dns) = self.dns_servers.first() {
            let family = if primary_dns.contains(':') {
                "ipv6"
            } else {
                "ipv4"
            };
            cmds.push(vec![
                "interface".to_string(),
                family.to_string(),
                "set".to_string(),
                "dnsservers".to_string(),
                format!("name={iface}"),
                "static".to_string(),
                primary_dns.clone(),
                "primary".to_string(),
                "validate=no".to_string(),
            ]);
        }
        cmds
    }
}

/// Lifecycle state of a Wintun virtual adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum WintunAdapterState {
    #[default]
    Closed,
    Created,
    SessionActive,
}

/// Abstraction over a Wintun adapter lifecycle for production and test harnesses.
pub trait WintunDriver: Send + Sync + std::fmt::Debug {
    fn open_adapter(&self, config: &WintunAdapterConfig) -> Result<(), YipError>;
    fn start_session(&self) -> Result<(), YipError>;
    fn close_adapter(&self) -> Result<(), YipError>;
    fn state(&self) -> WintunAdapterState;
}

/// In-memory Wintun driver for cross-platform validation and unit testing.
#[derive(Debug, Default)]
pub struct MockWintunDriver {
    inner: Mutex<(WintunAdapterState, Option<WintunAdapterConfig>)>,
}

impl MockWintunDriver {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new((WintunAdapterState::Closed, None)),
        }
    }

    pub fn active_config(&self) -> Option<WintunAdapterConfig> {
        self.inner.lock().ok().and_then(|g| g.1.clone())
    }
}

impl WintunDriver for MockWintunDriver {
    fn open_adapter(&self, config: &WintunAdapterConfig) -> Result<(), YipError> {
        config.validate()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YipError::Io("MockWintunDriver lock poisoned".to_string()))?;
        guard.0 = WintunAdapterState::Created;
        guard.1 = Some(config.clone());
        Ok(())
    }

    fn start_session(&self) -> Result<(), YipError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YipError::Io("MockWintunDriver lock poisoned".to_string()))?;
        if guard.0 == WintunAdapterState::Closed {
            return Err(YipError::Io(
                "Cannot start Wintun session before adapter is created".to_string(),
            ));
        }
        guard.0 = WintunAdapterState::SessionActive;
        Ok(())
    }

    fn close_adapter(&self) -> Result<(), YipError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| YipError::Io("MockWintunDriver lock poisoned".to_string()))?;
        guard.0 = WintunAdapterState::Closed;
        guard.1 = None;
        Ok(())
    }

    fn state(&self) -> WintunAdapterState {
        self.inner
            .lock()
            .map(|g| g.0)
            .unwrap_or(WintunAdapterState::Closed)
    }
}

/// Windows Service Control Manager (SCM) state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WindowsServiceState {
    NotInstalled,
    Stopped,
    StartPending,
    Running,
    StopPending,
    Unknown,
}

/// Configuration for the `YipMeshService` Windows daemon service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YipWindowsServiceConfig {
    pub service_name: String,
    pub display_name: String,
    pub binary_path: PathBuf,
    pub wintun_dll_path: PathBuf,
    pub pipe_path: String,
}

impl Default for YipWindowsServiceConfig {
    fn default() -> Self {
        let bin = PathBuf::from(r"C:\Program Files\YipMesh\yipd.exe");
        let dll = PathBuf::from(r"C:\Program Files\YipMesh\wintun.dll");
        Self {
            service_name: DEFAULT_WINDOWS_SERVICE_NAME.to_string(),
            display_name: DEFAULT_WINDOWS_DISPLAY_NAME.to_string(),
            binary_path: bin,
            wintun_dll_path: dll,
            pipe_path: DEFAULT_WINDOWS_PIPE.to_string(),
        }
    }
}

impl YipWindowsServiceConfig {
    /// Builds `sc.exe create` arguments for registering `YipMeshService`.
    pub fn sc_create_args(&self) -> Vec<String> {
        vec![
            "create".to_string(),
            self.service_name.clone(),
            format!("binPath= \"{}\"", self.binary_path.display()),
            format!("DisplayName= \"{}\"", self.display_name),
            "start= auto".to_string(),
        ]
    }
}

/// Snapshot returned to the desktop UI for Windows service and Wintun readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsServiceStatus {
    pub platform: String,
    pub service_name: String,
    pub service_state: WindowsServiceState,
    pub wintun_dll_present: bool,
    pub pipe_path: String,
}

/// Manages `YipMeshService` lifecycle via SCM (`sc.exe`) on Windows and reports status cross-platform.
#[derive(Debug, Clone)]
pub struct WindowsServiceManager {
    config: YipWindowsServiceConfig,
    driver: Arc<dyn WintunDriver>,
}

impl WindowsServiceManager {
    pub fn new(config: YipWindowsServiceConfig) -> Self {
        Self {
            config,
            driver: Arc::new(MockWintunDriver::new()),
        }
    }

    pub fn with_driver(config: YipWindowsServiceConfig, driver: Arc<dyn WintunDriver>) -> Self {
        Self { config, driver }
    }

    pub fn config(&self) -> &YipWindowsServiceConfig {
        &self.config
    }

    pub fn wintun_dll_exists(&self) -> bool {
        Path::new(&self.config.wintun_dll_path).exists()
    }

    /// Queries the current service status.
    pub fn query_status(&self) -> WindowsServiceStatus {
        let state = self.query_scm_state();
        WindowsServiceStatus {
            platform: std::env::consts::OS.to_string(),
            service_name: self.config.service_name.clone(),
            service_state: state,
            wintun_dll_present: self.wintun_dll_exists(),
            pipe_path: self.config.pipe_path.clone(),
        }
    }

    fn query_scm_state(&self) -> WindowsServiceState {
        #[cfg(target_os = "windows")]
        {
            let output = std::process::Command::new("sc.exe")
                .args(["query", &self.config.service_name])
                .output();
            match output {
                Ok(out) if out.status.success() => {
                    let text = String::from_utf8_lossy(&out.stdout).to_ascii_uppercase();
                    if text.contains("RUNNING") {
                        WindowsServiceState::Running
                    } else if text.contains("START_PENDING") {
                        WindowsServiceState::StartPending
                    } else if text.contains("STOP_PENDING") {
                        WindowsServiceState::StopPending
                    } else if text.contains("STOPPED") {
                        WindowsServiceState::Stopped
                    } else {
                        WindowsServiceState::Unknown
                    }
                }
                Ok(_) => WindowsServiceState::NotInstalled,
                Err(_) => WindowsServiceState::Unknown,
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            match self.driver.state() {
                WintunAdapterState::SessionActive => WindowsServiceState::Running,
                WintunAdapterState::Created => WindowsServiceState::StartPending,
                WintunAdapterState::Closed => WindowsServiceState::Stopped,
            }
        }
    }

    /// Installs the Windows service using `sc.exe` on Windows.
    pub fn install_service(&self) -> Result<(), YipError> {
        #[cfg(target_os = "windows")]
        {
            let args = self.config.sc_create_args();
            let out = std::process::Command::new("sc.exe")
                .args(&args)
                .output()
                .map_err(|e| YipError::Io(format!("Failed to invoke sc.exe: {e}")))?;
            if !out.status.success() {
                return Err(YipError::Ipc(format!(
                    "sc.exe create failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            Err(YipError::Io(
                "Windows SCM service installation is only available on Windows hosts".to_string(),
            ))
        }
    }

    /// Starts the service and initializes the Wintun adapter session.
    pub fn start_service(&self, adapter_cfg: &WintunAdapterConfig) -> Result<(), YipError> {
        adapter_cfg.validate()?;
        #[cfg(target_os = "windows")]
        {
            let out = std::process::Command::new("sc.exe")
                .args(["start", &self.config.service_name])
                .output()
                .map_err(|e| YipError::Io(format!("Failed to start Windows service: {e}")))?;
            if !out.status.success() {
                return Err(YipError::Ipc(format!(
                    "sc.exe start failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
        }
        self.driver.open_adapter(adapter_cfg)?;
        self.driver.start_session()?;
        Ok(())
    }

    /// Stops the service and closes the Wintun adapter cleanly.
    pub fn stop_service(&self) -> Result<(), YipError> {
        #[cfg(target_os = "windows")]
        {
            let _ = std::process::Command::new("sc.exe")
                .args(["stop", &self.config.service_name])
                .output();
        }
        self.driver.close_adapter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wintun_config_validation_and_netsh() {
        let mut cfg = WintunAdapterConfig::default();
        assert!(cfg.validate().is_ok());

        cfg.route_mode = WindowsRouteMode::ExitNode;
        cfg.overlay_ipv4 = Some("192.0.2.1/32".to_string());
        let cmds = cfg.netsh_configure_commands();
        assert!(cmds.iter().any(|c| c.contains(&"0.0.0.0/0".to_string())));
        assert!(cmds.iter().any(|c| c.contains(&"::/0".to_string())));
        assert!(cmds.iter().any(|c| c.contains(&"1.1.1.1".to_string())));

        cfg.ring_capacity = 12345;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_windows_service_lifecycle_with_mock_wintun() {
        let driver = Arc::new(MockWintunDriver::new());
        let mgr =
            WindowsServiceManager::with_driver(YipWindowsServiceConfig::default(), driver.clone());
        #[cfg(target_os = "windows")]
        assert_eq!(
            mgr.query_status().service_state,
            WindowsServiceState::NotInstalled
        );
        #[cfg(not(target_os = "windows"))]
        assert_eq!(
            mgr.query_status().service_state,
            WindowsServiceState::Stopped
        );

        let adapter_cfg = WintunAdapterConfig::default();
        #[cfg(not(target_os = "windows"))]
        {
            mgr.start_service(&adapter_cfg).unwrap();
            assert_eq!(driver.state(), WintunAdapterState::SessionActive);
            assert_eq!(
                mgr.query_status().service_state,
                WindowsServiceState::Running
            );

            mgr.stop_service().unwrap();
            assert_eq!(driver.state(), WintunAdapterState::Closed);
            assert_eq!(
                mgr.query_status().service_state,
                WindowsServiceState::Stopped
            );
        }
        #[cfg(target_os = "windows")]
        {
            assert!(mgr.start_service(&adapter_cfg).is_err());
            driver.open_adapter(&adapter_cfg).unwrap();
            driver.start_session().unwrap();
            assert_eq!(driver.state(), WintunAdapterState::SessionActive);
            driver.close_adapter().unwrap();
            assert_eq!(driver.state(), WintunAdapterState::Closed);
        }
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[test]
    fn route_mode_parse_accepts_aliases() {
        for raw in ["SplitTunnel", "split", " split_tunnel ", "split-tunnel"] {
            assert_eq!(WindowsRouteMode::parse(raw), WindowsRouteMode::SplitTunnel);
        }
        for raw in [
            "ExitNode",
            "exit",
            "VPN",
            "fullexitnode",
            "full",
            "exit_node",
            "exit-node",
        ] {
            assert_eq!(WindowsRouteMode::parse(raw), WindowsRouteMode::ExitNode);
        }
        for raw in ["", "mesh", "MeshOnly", "nonsense"] {
            assert_eq!(WindowsRouteMode::parse(raw), WindowsRouteMode::MeshOnly);
        }
    }

    #[test]
    fn adapter_config_rejects_bad_name_mtu_ring_and_overlay() {
        let ok = WintunAdapterConfig::default();
        let cases = [
            WintunAdapterConfig {
                adapter_name: "  ".to_string(),
                ..ok.clone()
            },
            WintunAdapterConfig {
                adapter_name: "x".repeat(128),
                ..ok.clone()
            },
            WintunAdapterConfig {
                mtu: 575,
                ..ok.clone()
            },
            WintunAdapterConfig {
                mtu: 9001,
                ..ok.clone()
            },
            WintunAdapterConfig {
                ring_capacity: 0x3_0000,
                ..ok.clone()
            },
            WintunAdapterConfig {
                ring_capacity: 0x1_0000,
                ..ok.clone()
            },
            WintunAdapterConfig {
                ring_capacity: 0x800_0000,
                ..ok.clone()
            },
            WintunAdapterConfig {
                overlay_ipv6: " ".to_string(),
                ..ok.clone()
            },
        ];
        for cfg in cases {
            assert!(cfg.validate().is_err(), "{cfg:?} should be rejected");
        }
    }

    #[test]
    fn netsh_sets_ipv6_dns_when_primary_server_is_ipv6() {
        let cfg = WintunAdapterConfig {
            dns_servers: vec!["fd00::53".to_string()],
            ..WintunAdapterConfig::default()
        };
        let cmds = cfg.netsh_configure_commands();
        let dns = cmds
            .iter()
            .find(|c| c.iter().any(|a| a == "dnsservers"))
            .expect("dns command");
        assert_eq!(dns[1], "ipv6");
        assert!(dns.contains(&"fd00::53".to_string()));

        let no_dns = WintunAdapterConfig {
            dns_servers: Vec::new(),
            ..WintunAdapterConfig::default()
        };
        assert!(!no_dns
            .netsh_configure_commands()
            .iter()
            .any(|c| c.iter().any(|a| a == "dnsservers")));
    }

    #[test]
    fn mock_driver_tracks_config_and_refuses_session_before_open() {
        let driver = MockWintunDriver::new();
        assert_eq!(driver.active_config(), None);
        assert!(driver.start_session().is_err());
        let cfg = WintunAdapterConfig::default();
        driver.open_adapter(&cfg).unwrap();
        assert_eq!(driver.active_config(), Some(cfg));
        assert_eq!(driver.state(), WintunAdapterState::Created);
        driver.start_session().unwrap();
        assert_eq!(driver.state(), WintunAdapterState::SessionActive);
    }

    #[test]
    fn service_manager_lifecycle_on_non_windows_hosts() {
        let config = YipWindowsServiceConfig::default();
        let args = config.sc_create_args();
        assert_eq!(args[0], "create");
        assert_eq!(args[1], config.service_name);
        assert!(args.iter().any(|a| a.starts_with("binPath= \"")));
        assert!(args.iter().any(|a| a.starts_with("DisplayName= \"")));
        assert_eq!(args.last().map(String::as_str), Some("start= auto"));

        let mgr = WindowsServiceManager::new(config.clone());
        assert_eq!(mgr.config(), &config);
        #[cfg(not(target_os = "windows"))]
        {
            assert!(mgr.install_service().is_err());
            assert_eq!(
                mgr.query_status().service_state,
                WindowsServiceState::Stopped
            );
            mgr.start_service(&WintunAdapterConfig::default()).unwrap();
            assert_eq!(
                mgr.query_status().service_state,
                WindowsServiceState::Running
            );
            mgr.stop_service().unwrap();
            assert_eq!(
                mgr.query_status().service_state,
                WindowsServiceState::Stopped
            );
        }
        let bad = WintunAdapterConfig {
            mtu: 1,
            ..WintunAdapterConfig::default()
        };
        assert!(mgr.start_service(&bad).is_err());
    }
}
