//! Linux kill switch and split DNS (#54) for the GUI.
//!
//! The GUI runs unprivileged, so it runs the `yip-netguard` helper through
//! `pkexec`. Everyday operations (kill switch and mesh DNS on yipd's own
//! tunnel) use the `yip-netguard-user` copy, which polkit grants to the
//! `yip` group without a password. The helper enforces that narrow policy
//! itself and does not trust these arguments. Anything wider uses the admin
//! copy, which always asks for an administrator, and only when the caller
//! asks for it explicitly (`admin: true`). A restricted refusal is returned
//! as an error that says why, so the UI can explain it and let the user
//! decide; it is never escalated silently.
//!
//! The helpers are always the installed system copies, never a path the
//! environment (such as an AppImage's `$APPDIR`) points at: the AppImage
//! needs the yip-client system package for the kill switch and DNS.

use std::net::SocketAddr;
use std::path::PathBuf;
use yip_netguard::discovery::{resolve_server, DnsStatus, Resolution};
use yip_netguard::dns::SplitDnsConfig;
use yip_netguard::nft::KillSwitchConfig;

/// The admin helper (polkit `com.femboyisp.yip.netguard.admin`, always auth_admin).
pub const SYSTEM_HELPER: &str = "/usr/bin/yip-netguard";
/// The restricted helper (polkit `com.femboyisp.yip.netguard`, yip group).
pub const USER_HELPER: &str = "/usr/libexec/yip-netguard/yip-netguard-user";

/// The helper to run: the admin copy or the restricted one.
pub fn helper_path(admin: bool) -> PathBuf {
    PathBuf::from(if admin { SYSTEM_HELPER } else { USER_HELPER })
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

/// Helper arguments that arm the kill switch. yipd's endpoints are not
/// passed: the helper takes them from yipd's own config and matches yipd's
/// tunnel sockets by cgroup and port.
pub fn arm_args(
    tunnel: &str,
    exit_node: bool,
    allow_lan: bool,
    allow_forward: bool,
) -> Result<Vec<String>, String> {
    let cfg = KillSwitchConfig {
        exit_node,
        allow_lan,
        allow_forward,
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
    if cfg.exit_node {
        a.push("--exit-node".into());
    }
    if cfg.allow_lan {
        a.push("--allow-lan".into());
    }
    if cfg.allow_forward {
        a.push("--allow-forward".into());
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
    let helper = helper_path(admin);
    if !helper.exists() {
        return Err(format!(
            "{} is not installed: the kill switch and mesh DNS need the yip-client system package",
            helper.display()
        ));
    }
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

/// Whether the restricted helper refused a request that the admin helper may
/// run. The UI shows the reason and may retry with `admin: true` if the user
/// agrees.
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

/// After this long without an update, the summary is not trusted.
const STATUS_STALE_SECS: u64 = 30;
/// A summary dated further ahead than this (a clock set back) is not
/// trusted either.
const STATUS_FUTURE_SECS: u64 = 5;

/// What the card shows when the summary can't be trusted: `unknown`, never
/// armed, with why.
fn unknown_status(why: String) -> serde_json::Value {
    serde_json::json!({
        "armed": false,
        "unknown": true,
        "status": { "nft_table": false, "blocked_packets": null },
        "saved": null,
        "pending": false,
        "warnings": [],
        "error": why,
    })
}

/// The kill switch's summary as the helper last wrote it (see
/// `yip_netguard::public`). Read without the helper, so looking never asks
/// for a password. A summary that is missing, unreadable, older than
/// [`STATUS_STALE_SECS`] or dated in the future gives an `unknown` status
/// instead: the card must never show ARMED from it.
pub fn status_from_summary(
    summary: yip_netguard::Result<Option<yip_netguard::public::PublicStatus>>,
    now_unix: u64,
) -> serde_json::Value {
    let path = format!(
        "{}/{}",
        yip_netguard::public::DEFAULT_RUN_DIR,
        yip_netguard::public::STATUS_FILE
    );
    let st = match summary {
        Ok(Some(st)) => st,
        Ok(None) => {
            return unknown_status(format!(
                "the kill switch's state is unknown: {path} is missing (is the yip-netguard service running?)"
            ))
        }
        Err(e) => {
            return unknown_status(format!(
                "the kill switch's state is unknown: {path} is unreadable ({e})"
            ))
        }
    };
    if st.updated_unix > now_unix + STATUS_FUTURE_SECS {
        return unknown_status(format!(
            "the kill switch's state is unknown: {path} is dated {} s in the future (was the clock set back?)",
            st.updated_unix - now_unix
        ));
    }
    let age = now_unix - st.updated_unix.min(now_unix);
    if age > STATUS_STALE_SECS {
        return unknown_status(format!(
            "the kill switch's state is unknown: {path} is {age} s old, so the yip-netguard service is not keeping it current"
        ));
    }
    serde_json::to_value(st).unwrap_or_else(|e| unknown_status(e.to_string()))
}

/// Kill-switch status (`{"armed": bool, "unknown"?: true, ...}`), from the
/// summary the helper and its watch service keep in `/run/yip-netguard`.
#[tauri::command]
pub async fn netguard_killswitch_status() -> Result<serde_json::Value, String> {
    let summary =
        yip_netguard::public::read(std::path::Path::new(yip_netguard::public::DEFAULT_RUN_DIR));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(status_from_summary(summary, now))
}

/// Arms (or re-arms) the kill switch. Exit-node mode is refused for now:
/// it needs yipd to mark its own sockets (femboyisp/yip#573).
///
/// `allow_lan` lets this host reach private and link-local addresses
/// outside the tunnel (not their DNS); `allow_forward` lets forwarded
/// traffic (containers, VMs) do the same. Both are off by default.
///
/// Runs the restricted helper unless `admin` is set. The restricted helper
/// only arms while yipd's tunnel is up: without it, arming would take the
/// machine offline. Its refusal says so and [`needs_admin`] is true for
/// it; the UI should explain that and only call again with `admin: true`
/// if the user agrees.
#[tauri::command]
pub async fn netguard_killswitch_arm(
    tunnel: String,
    exit_node: bool,
    allow_lan: Option<bool>,
    allow_forward: Option<bool>,
    admin: Option<bool>,
) -> Result<serde_json::Value, String> {
    blocking(
        arm_args(
            &tunnel,
            exit_node,
            allow_lan.unwrap_or(false),
            allow_forward.unwrap_or(false),
        )?,
        admin.unwrap_or(false),
    )
    .await
}

/// Disarms the kill switch.
#[tauri::command]
pub async fn netguard_killswitch_disarm() -> Result<serde_json::Value, String> {
    blocking(vec!["killswitch".into(), "disarm".into()], false).await
}

/// Points the mesh domains at yipd's DNS stub on the tunnel link.
///
/// Runs the restricted helper unless `admin` is set. The restricted helper
/// only does split DNS through systemd-resolved to yipd's own stub; when it
/// refuses (resolv.conf or NetworkManager fallback, `route_all`), the error
/// says why and [`needs_admin`] is true for it. The UI should then tell the
/// user that this changes DNS for every name on the machine, and only call
/// again with `admin: true` if they agree.
#[tauri::command]
pub async fn netguard_dns_apply(
    link: String,
    servers: Vec<String>,
    yipd_status: Option<String>,
    domains: Vec<String>,
    route_all: bool,
    admin: bool,
) -> Result<serde_json::Value, String> {
    match dns_apply_args(&link, &servers, yipd_status.as_deref(), &domains, route_all)? {
        Some(args) => blocking(args, admin).await,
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
    fn helper_paths_are_fixed_system_paths() {
        assert_eq!(helper_path(false), PathBuf::from(USER_HELPER));
        assert_eq!(helper_path(true), PathBuf::from(SYSTEM_HELPER));
    }

    /// Missing, unreadable, old and future-dated summaries are all
    /// `unknown` and never armed; a fresh one is taken as it is.
    #[test]
    fn untrusted_summaries_are_unknown_never_armed() {
        let st = yip_netguard::public::PublicStatus {
            armed: true,
            updated_unix: 1000,
            ..Default::default()
        };
        let fresh = status_from_summary(Ok(Some(st.clone())), 1010);
        assert_eq!(fresh["armed"], true);
        assert!(fresh.get("unknown").is_none(), "{fresh}");
        assert!(fresh["error"].is_null(), "{fresh}");
        let unreadable = Err(yip_netguard::NetguardError::State(
            "status.json: bad".into(),
        ));
        for (v, says) in [
            (status_from_summary(Ok(None), 1000), "missing"),
            (status_from_summary(unreadable, 1000), "unreadable"),
            (status_from_summary(Ok(Some(st.clone())), 1100), "100 s old"),
            (status_from_summary(Ok(Some(st)), 900), "in the future"),
        ] {
            assert_eq!(v["unknown"], true, "{v}");
            assert_eq!(v["armed"], false, "{v}");
            assert!(v["error"].as_str().unwrap().contains(says), "{v}");
        }
    }

    #[test]
    fn arm_args_are_validated() {
        // Exit-node mode is refused until yipd marks its own sockets.
        assert!(arm_args("yip0", true, false, false)
            .unwrap_err()
            .contains("exit node"));
        assert_eq!(
            arm_args("yip0", false, false, false).unwrap().join(" "),
            "killswitch arm --tunnel yip0"
        );
        assert_eq!(
            arm_args("yip0", false, true, true).unwrap().join(" "),
            "killswitch arm --tunnel yip0 --allow-lan --allow-forward"
        );
        assert!(arm_args("yip0; reboot", false, false, false).is_err());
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
