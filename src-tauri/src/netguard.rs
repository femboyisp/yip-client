//! Linux kill switch and split DNS (#54) for the GUI.
//!
//! The GUI runs unprivileged, so it runs the `yip-netguard` helper through
//! `pkexec`. The packages install a polkit policy for it, plus a rule that
//! lets members of the `yip` group (who already control yipd) run it
//! without a password. Arguments are validated here with the helper's own
//! types before anything is spawned, and the helper validates them again.

use std::net::SocketAddr;
use std::path::PathBuf;
use yip_netguard::dns::SplitDnsConfig;
use yip_netguard::nft::KillSwitchConfig;

/// Where the deb/rpm/xbps packages install the helper.
pub const SYSTEM_HELPER: &str = "/usr/bin/yip-netguard";

/// The helper path: inside the mounted AppImage when running from one,
/// else the system copy.
pub fn helper_path(appdir: Option<&str>) -> PathBuf {
    match appdir {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir).join("usr/bin/yip-netguard"),
        _ => PathBuf::from(SYSTEM_HELPER),
    }
}

fn parse_addrs(raw: &[String], what: &str) -> Result<Vec<SocketAddr>, String> {
    raw.iter()
        .map(|s| {
            s.trim()
                .parse()
                .map_err(|_| format!("invalid {what}: {s:?}"))
        })
        .collect()
}

/// Helper arguments that arm the kill switch.
pub fn arm_args(tunnel: &str, underlay: &[String], exit_node: bool) -> Result<Vec<String>, String> {
    let cfg = KillSwitchConfig {
        underlay: parse_addrs(underlay, "underlay endpoint")?,
        exit_node,
        ..KillSwitchConfig::new(tunnel)
    }
    .validated()
    .map_err(|e| e.to_string())?;
    let mut a = vec![
        "killswitch".to_string(),
        "arm".into(),
        "--tunnel".into(),
        cfg.tunnel_ifname.clone(),
    ];
    for ep in &cfg.underlay {
        a.push("--underlay".into());
        a.push(ep.to_string());
    }
    if cfg.exit_node {
        a.push("--exit-node".into());
    }
    Ok(a)
}

/// Helper arguments that apply split DNS. `servers` may be empty when
/// `yipd_status` (yipd's `dns status` reply) supplies the stub address.
pub fn dns_apply_args(
    link: &str,
    servers: &[String],
    yipd_status: Option<&str>,
    domains: &[String],
    route_all: bool,
) -> Result<Vec<String>, String> {
    let servers = parse_addrs(servers, "DNS server")?;
    if servers.is_empty() && yipd_status.is_none() {
        return Err("no mesh DNS server: give one or yipd's dns status".into());
    }
    if !servers.is_empty() {
        SplitDnsConfig {
            link: link.to_string(),
            servers: servers.clone(),
            domains: domains.to_vec(),
            route_all,
        }
        .validated()
        .map_err(|e| e.to_string())?;
    }
    let mut a = vec![
        "dns".to_string(),
        "apply".into(),
        "--link".into(),
        link.to_string(),
    ];
    for s in &servers {
        a.push("--server".into());
        a.push(s.to_string());
    }
    if let Some(st) = yipd_status {
        a.push("--yipd-status".into());
        a.push(st.to_string());
    }
    for d in domains {
        a.push("--domain".into());
        a.push(d.clone());
    }
    if route_all {
        a.push("--route-all".into());
    }
    Ok(a)
}

#[cfg(target_os = "linux")]
fn run_helper(args: &[String]) -> Result<String, String> {
    let helper = helper_path(std::env::var("APPDIR").ok().as_deref());
    let out = std::process::Command::new("pkexec")
        .arg(&helper)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("cannot run pkexec {}: {e}", helper.display()))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(not(target_os = "linux"))]
fn run_helper(_args: &[String]) -> Result<String, String> {
    Err("the yip-netguard kill switch and split DNS are Linux-only".into())
}

fn json_or_null(out: String) -> serde_json::Value {
    serde_json::from_str(&out).unwrap_or(serde_json::Value::Null)
}

async fn blocking(args: Vec<String>) -> Result<serde_json::Value, String> {
    tokio::task::spawn_blocking(move || run_helper(&args))
        .await
        .map_err(|e| e.to_string())?
        .map(json_or_null)
}

/// Kill-switch status from the kernel (`{"armed": bool, ...}`).
#[tauri::command]
pub async fn netguard_killswitch_status() -> Result<serde_json::Value, String> {
    blocking(vec!["killswitch".into(), "status".into()]).await
}

/// Arms (or re-arms with a new underlay) the kill switch.
#[tauri::command]
pub async fn netguard_killswitch_arm(
    tunnel: String,
    underlay: Vec<String>,
    exit_node: bool,
) -> Result<serde_json::Value, String> {
    blocking(arm_args(&tunnel, &underlay, exit_node)?).await
}

/// Disarms the kill switch.
#[tauri::command]
pub async fn netguard_killswitch_disarm() -> Result<serde_json::Value, String> {
    blocking(vec!["killswitch".into(), "disarm".into()]).await
}

/// Points the mesh domains at yipd's DNS stub on the tunnel link.
#[tauri::command]
pub async fn netguard_dns_apply(
    link: String,
    servers: Vec<String>,
    yipd_status: Option<String>,
    domains: Vec<String>,
    route_all: bool,
) -> Result<serde_json::Value, String> {
    blocking(dns_apply_args(
        &link,
        &servers,
        yipd_status.as_deref(),
        &domains,
        route_all,
    )?)
    .await
}

/// Undoes [`netguard_dns_apply`].
#[tauri::command]
pub async fn netguard_dns_revert() -> Result<serde_json::Value, String> {
    blocking(vec!["dns".into(), "revert".into()]).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_path_prefers_appimage() {
        assert_eq!(
            helper_path(Some("/tmp/.mount_yip")),
            PathBuf::from("/tmp/.mount_yip/usr/bin/yip-netguard")
        );
        assert_eq!(helper_path(None), PathBuf::from(SYSTEM_HELPER));
        assert_eq!(helper_path(Some("")), PathBuf::from(SYSTEM_HELPER));
    }

    #[test]
    fn arm_args_are_validated_and_normalised() {
        let a = arm_args(
            "yip0",
            &[
                "203.0.113.1:4500".into(),
                "[::ffff:198.51.100.1]:443".into(),
            ],
            true,
        )
        .unwrap();
        assert_eq!(
            a.join(" "),
            "killswitch arm --tunnel yip0 --underlay 198.51.100.1:443 --underlay 203.0.113.1:4500 --exit-node"
        );
        assert!(arm_args("yip0; reboot", &[], false).is_err());
        assert!(arm_args("yip0", &["nope".into()], false).is_err());
    }

    #[test]
    fn dns_args() {
        let a = dns_apply_args(
            "yip0",
            &["[fd00::53]:53".into()],
            None,
            &["home.yip".into()],
            true,
        )
        .unwrap();
        assert_eq!(
            a.join(" "),
            "dns apply --link yip0 --server [fd00::53]:53 --domain home.yip --route-all"
        );
        let a = dns_apply_args("yip0", &[], Some("{}"), &[], false).unwrap();
        assert_eq!(a.join(" "), "dns apply --link yip0 --yipd-status {}");
        assert!(dns_apply_args("yip0", &[], None, &["home.yip".into()], false).is_err());
        assert!(dns_apply_args("yip0", &["x".into()], None, &[], false).is_err());
        assert!(dns_apply_args(
            "yip0",
            &["10.0.0.1:53".into()],
            None,
            &["bad domain".into()],
            false
        )
        .is_err());
    }

    #[test]
    fn json_output_parsing() {
        assert_eq!(json_or_null(r#"{"armed":true}"#.into())["armed"], true);
        assert!(json_or_null(String::new()).is_null());
    }
}
