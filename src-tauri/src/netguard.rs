//! Linux kill switch and split DNS (#54) for the GUI.
//!
//! The GUI runs unprivileged, so it runs the `yip-netguard` helper through
//! `pkexec`. Everyday operations (kill switch and mesh DNS on yipd's own
//! tunnel) use the `yip-netguard-user` copy, which polkit grants to the
//! `yip` group without a password. The helper enforces that narrow policy
//! itself and does not trust these arguments. Anything wider (`route_all`)
//! uses the admin copy, which always asks for an administrator. Arguments are
//! validated here as well, so mistakes surface before polkit prompts.

use std::net::SocketAddr;
use std::path::PathBuf;
use yip_netguard::discovery::{resolve_server, DnsStatus, Resolution};
use yip_netguard::dns::SplitDnsConfig;
use yip_netguard::nft::KillSwitchConfig;

/// The admin helper (polkit `com.femboyisp.yip.netguard.admin`, always auth_admin).
pub const SYSTEM_HELPER: &str = "/usr/bin/yip-netguard";
/// The restricted helper (polkit `com.femboyisp.yip.netguard`, yip group).
pub const USER_HELPER: &str = "/usr/libexec/yip-netguard/yip-netguard-user";

/// The helper to run. Inside an AppImage no polkit policy is installed,
/// so pkexec asks for an administrator anyway and the bundled admin copy is
/// used. Otherwise `admin` picks the admin copy over the restricted one.
pub fn helper_path(appdir: Option<&str>, admin: bool) -> PathBuf {
    match appdir {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir).join("usr/bin/yip-netguard"),
        _ if admin => PathBuf::from(SYSTEM_HELPER),
        _ => PathBuf::from(USER_HELPER),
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

/// Helper arguments that apply split DNS, or `None` when yipd already
/// manages OS DNS itself. When `yipd_status` (yipd's `dns status` reply) is
/// given, its stub address and mesh domain are turned into explicit
/// `--server`/`--domain` arguments, which the helper checks against yipd's
/// own config. The helper never trusts a status passed in by the GUI.
pub fn dns_apply_args(
    link: &str,
    servers: &[String],
    yipd_status: Option<&str>,
    domains: &[String],
    route_all: bool,
) -> Result<Option<Vec<String>>, String> {
    let mut servers = parse_addrs(servers, "DNS server")?;
    let mut domains = domains.to_vec();
    let status = yipd_status
        .map(DnsStatus::parse)
        .transpose()
        .map_err(|e| e.to_string())?;
    if let Some(st) = &status {
        if domains.is_empty() && !st.mesh_domain.is_empty() {
            domains.push(st.mesh_domain.clone());
        }
    }
    match resolve_server(servers.first().copied(), status.as_ref()).map_err(|e| e.to_string())? {
        Resolution::YipdManaged => return Ok(None),
        Resolution::Use(addr) => {
            if servers.is_empty() {
                servers.push(addr);
            }
        }
    }
    let cfg = SplitDnsConfig {
        link: link.to_string(),
        servers,
        domains,
        route_all,
    }
    .validated()
    .map_err(|e| e.to_string())?;
    let mut a = vec![
        "dns".to_string(),
        "apply".into(),
        "--link".into(),
        cfg.link.clone(),
    ];
    for s in &cfg.servers {
        a.push("--server".into());
        a.push(s.to_string());
    }
    for d in &cfg.domains {
        a.push("--domain".into());
        a.push(d.clone());
    }
    if cfg.route_all {
        a.push("--route-all".into());
    }
    Ok(Some(a))
}

#[cfg(target_os = "linux")]
fn run_helper(args: &[String], admin: bool) -> Result<String, String> {
    let helper = helper_path(std::env::var("APPDIR").ok().as_deref(), admin);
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
fn run_helper(_args: &[String], _admin: bool) -> Result<String, String> {
    Err("the yip-netguard kill switch and split DNS are Linux-only".into())
}

/// Whether the restricted helper refused a request that the admin helper may run.
pub fn needs_admin(err: &str) -> bool {
    err.contains("needs administrator authentication")
}

fn json_or_null(out: String) -> serde_json::Value {
    serde_json::from_str(&out).unwrap_or(serde_json::Value::Null)
}

async fn blocking(args: Vec<String>, admin: bool) -> Result<serde_json::Value, String> {
    tokio::task::spawn_blocking(move || run_helper(&args, admin))
        .await
        .map_err(|e| e.to_string())?
        .map(json_or_null)
}

/// Kill-switch status from the kernel (`{"armed": bool, ...}`).
#[tauri::command]
pub async fn netguard_killswitch_status() -> Result<serde_json::Value, String> {
    blocking(vec!["killswitch".into(), "status".into()], false).await
}

/// Arms (or re-arms with a new underlay) the kill switch.
#[tauri::command]
pub async fn netguard_killswitch_arm(
    tunnel: String,
    underlay: Vec<String>,
    exit_node: bool,
) -> Result<serde_json::Value, String> {
    blocking(arm_args(&tunnel, &underlay, exit_node)?, false).await
}

/// Disarms the kill switch.
#[tauri::command]
pub async fn netguard_killswitch_disarm() -> Result<serde_json::Value, String> {
    blocking(vec!["killswitch".into(), "disarm".into()], false).await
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
    match dns_apply_args(&link, &servers, yipd_status.as_deref(), &domains, route_all)? {
        Some(args) => match blocking(args.clone(), route_all).await {
            // The yip-group helper only covers resolved split DNS with yipd's
            // own stub. Anything wider (resolv.conf or NetworkManager
            // fallback) needs an administrator, so ask polkit for one.
            Err(e) if !route_all && needs_admin(&e) => blocking(args, true).await,
            other => other,
        },
        None => Ok(serde_json::json!({ "skipped": "yipd manages OS DNS itself" })),
    }
}

/// Undoes [`netguard_dns_apply`].
#[tauri::command]
pub async fn netguard_dns_revert() -> Result<serde_json::Value, String> {
    blocking(vec!["dns".into(), "revert".into()], false).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_path_prefers_appimage() {
        assert_eq!(
            helper_path(Some("/tmp/.mount_yip"), false),
            PathBuf::from("/tmp/.mount_yip/usr/bin/yip-netguard")
        );
        assert_eq!(helper_path(None, false), PathBuf::from(USER_HELPER));
        assert_eq!(helper_path(Some(""), false), PathBuf::from(USER_HELPER));
        assert_eq!(helper_path(None, true), PathBuf::from(SYSTEM_HELPER));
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
            &["Home.yip".into()],
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            a.join(" "),
            "dns apply --link yip0 --server [fd00::53]:53 --domain home.yip --route-all"
        );
        // A yipd status becomes explicit, checkable arguments.
        let st = r#"{"ok":true,"enabled":true,"listen_addr":"[fd00::1]:53","os_backend":"none","mesh_domain":"home.yip"}"#;
        let a = dns_apply_args("yip0", &[], Some(st), &[], false)
            .unwrap()
            .unwrap();
        assert_eq!(
            a.join(" "),
            "dns apply --link yip0 --server [fd00::1]:53 --domain home.yip"
        );
        let managed = r#"{"ok":true,"enabled":true,"listen_addr":"[fd00::1]:53","os_backend":"resolved","mesh_domain":"home.yip"}"#;
        assert_eq!(
            dns_apply_args("yip0", &[], Some(managed), &[], false).unwrap(),
            None
        );
        assert!(dns_apply_args("yip0", &[], None, &["home.yip".into()], false).is_err());
        assert!(dns_apply_args("yip0", &[], Some("{"), &[], false).is_err());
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
    fn admin_fallback_detection() {
        assert!(needs_admin("yip-netguard: unsupported: the resolv-conf DNS backend cannot limit ... (needs administrator authentication: run /usr/bin/yip-netguard)"));
        assert!(!needs_admin(
            "Error executing command as another user: Not authorized"
        ));
    }

    #[test]
    fn json_output_parsing() {
        assert_eq!(json_or_null(r#"{"armed":true}"#.into())["armed"], true);
        assert!(json_or_null(String::new()).is_null());
    }
}
