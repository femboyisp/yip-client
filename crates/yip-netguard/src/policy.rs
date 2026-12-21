//! What an unprivileged caller may ask the helper to do.
//!
//! The helper is installed twice, under two polkit actions:
//! * `/usr/bin/yip-netguard`: `com.femboyisp.yip.netguard.admin`, always
//!   `auth_admin`. Once an administrator has authenticated, any valid
//!   command runs.
//! * `/usr/libexec/yip-netguard/yip-netguard-user`:
//!   `com.femboyisp.yip.netguard`, which the packaged polkit rule grants
//!   without a password to active local members of the `yip` group. That
//!   grant covers only the narrow set of commands below. The helper itself
//!   enforces it, because the GUI that builds the arguments is not trusted.
//!
//! A restricted caller may:
//! * arm the kill switch on yipd's tunnel only, with the default fwmark,
//!   table, rule priority and DHCP exception;
//! * apply mesh DNS on yipd's tunnel only, to yipd's own configured stub
//!   address (`dns_listen`) only, for `.yip` routing domains only, with no
//!   `--route-all` or `--backend`, and only when the detected backend is
//!   systemd-resolved. That is the one backend with per-link routing-only
//!   domains. With NetworkManager's default plugin or the resolv.conf
//!   fallback, the server would become the resolver for every name on the
//!   host, so those need the admin action (see [`check_restricted_backend`]);
//! * disarm, revert, and read status.
//!
//! yipd's tunnel name and stub address come from yipd's own config
//! (`/etc/yip/yipd.conf`, root-owned), never from the caller. The link must
//! also really be a TUN device. When the kill switch is armed before the
//! tunnel exists, only the configured name is checked.

use crate::cli::Command;
use crate::nft::{DEFAULT_FWMARK, DEFAULT_ROUTE_TABLE, DEFAULT_RULE_PRIORITY};
use crate::{validate, NetguardError, Result};
use std::net::SocketAddr;
use std::path::Path;

/// yipd's config file.
pub const YIPD_CONF: &str = "/etc/yip/yipd.conf";
/// The device name yipd uses when its config does not set `device=`.
pub const YIPD_DEFAULT_DEVICE: &str = "yip0";
/// File name of the helper copy that runs under the yip-group polkit action.
pub const USER_HELPER_NAME: &str = "yip-netguard-user";

/// The facts the policy trusts, read from yipd's config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YipdFacts {
    /// yipd's tunnel device (`device=`).
    pub device: String,
    /// yipd's DNS stub address (`dns_listen=`), if set.
    pub dns_listen: Option<SocketAddr>,
}

impl Default for YipdFacts {
    fn default() -> Self {
        Self {
            device: YIPD_DEFAULT_DEVICE.into(),
            dns_listen: None,
        }
    }
}

/// Parses the global section of a yipd config (`key=value` lines before the
/// first `[peer]` block). Invalid values fall back to yipd's defaults.
pub fn parse_yipd_conf(text: &str) -> YipdFacts {
    let mut facts = YipdFacts::default();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            break;
        }
        if line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "device" => {
                if let Ok(name) = validate::ifname(v.trim()) {
                    facts.device = name.to_string();
                }
            }
            "dns_listen" => facts.dns_listen = v.trim().parse().ok(),
            _ => {}
        }
    }
    facts
}

/// Reads yipd's config; a missing file means yipd's defaults.
pub fn load_yipd_facts(path: &Path) -> YipdFacts {
    std::fs::read_to_string(path)
        .map(|t| parse_yipd_conf(&t))
        .unwrap_or_default()
}

/// What the kernel says about a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinkFacts {
    /// The interface exists.
    pub exists: bool,
    /// It is a TUN/TAP device (has `tun_flags`).
    pub is_tun: bool,
}

/// Looks `link` up in sysfs.
pub fn probe_link(link: &str) -> LinkFacts {
    if validate::ifname(link).is_err() {
        return LinkFacts::default();
    }
    let base = Path::new("/sys/class/net").join(link);
    LinkFacts {
        exists: base.exists(),
        is_tun: base.join("tun_flags").exists(),
    }
}

/// File name of the admin helper copy (polkit action with `auth_admin`).
pub const ADMIN_HELPER_NAME: &str = "yip-netguard";

/// Whether the caller must be restricted. Fails closed: every pkexec caller
/// that is not root is restricted, unless this is the admin copy, whose
/// polkit action always requires an administrator.
pub fn is_restricted(pkexec_uid: Option<&str>, exe_name: Option<&str>) -> bool {
    let non_root_pkexec = matches!(pkexec_uid, Some(uid) if uid.trim() != "0");
    non_root_pkexec && exe_name != Some(ADMIN_HELPER_NAME)
}

/// The backend check for restricted callers, run after detection: only
/// systemd-resolved confines the mesh server to the `.yip` routing domains.
pub fn check_restricted_backend(backend: crate::dns::Backend) -> Result<()> {
    match backend {
        crate::dns::Backend::Resolved => Ok(()),
        other => Err(deny(format!(
            "the {} DNS backend cannot limit the mesh server to .yip names; \
             it would become the resolver for every name on this host",
            other.as_str()
        ))),
    }
}

fn deny(why: impl Into<String>) -> NetguardError {
    NetguardError::Unsupported(format!(
        "{} (needs administrator authentication: run /usr/bin/yip-netguard)",
        why.into()
    ))
}

fn check_link(
    what: &str,
    link: &str,
    yipd: &YipdFacts,
    facts: LinkFacts,
    must_exist: bool,
) -> Result<()> {
    if link != yipd.device {
        return Err(deny(format!(
            "{what} {link:?} is not yipd's tunnel {:?}",
            yipd.device
        )));
    }
    if must_exist && !facts.exists {
        return Err(deny(format!("{what} {link:?} does not exist")));
    }
    if facts.exists && !facts.is_tun {
        return Err(deny(format!("{what} {link:?} is not a TUN device")));
    }
    Ok(())
}

fn mesh_domain(d: &str) -> bool {
    d == "yip" || d.ends_with(".yip")
}

/// Checks `cmd` against the restricted policy. `link` probes an interface.
pub fn check_restricted(
    cmd: &Command,
    yipd: &YipdFacts,
    link: impl Fn(&str) -> LinkFacts,
) -> Result<()> {
    match cmd {
        Command::Disarm
        | Command::Status
        | Command::DnsRevert
        | Command::DnsDetect
        | Command::Print(_) => Ok(()),
        Command::Restore => Err(deny("restore is for the boot-time unit")),
        Command::Arm(cfg) => {
            check_link(
                "tunnel",
                &cfg.tunnel_ifname,
                yipd,
                link(&cfg.tunnel_ifname),
                false,
            )?;
            if cfg.fwmark != DEFAULT_FWMARK
                || cfg.route_table != DEFAULT_ROUTE_TABLE
                || cfg.rule_priority != DEFAULT_RULE_PRIORITY
            {
                return Err(deny("custom fwmark, table or rule priority"));
            }
            if !cfg.allow_dhcp {
                return Err(deny("--no-dhcp"));
            }
            Ok(())
        }
        Command::DnsApply {
            link: l,
            servers,
            yipd_status,
            domains,
            route_all,
            backend,
        } => {
            check_link("link", l, yipd, link(l), true)?;
            if *route_all {
                return Err(deny("--route-all"));
            }
            if backend.is_some() {
                return Err(deny("--backend"));
            }
            if yipd_status.is_some() {
                return Err(deny(
                    "--yipd-status (its stub address cannot be trusted from the caller)",
                ));
            }
            if servers.is_empty() {
                return Err(deny("no --server given"));
            }
            let Some(stub) = yipd.dns_listen else {
                return Err(deny(
                    "yipd's config sets no dns_listen, so there is no trusted stub address",
                ));
            };
            for s in servers {
                if *s != stub {
                    return Err(deny(format!(
                        "DNS server {s} is not yipd's stub resolver {stub}"
                    )));
                }
            }
            if domains.is_empty() {
                return Err(deny("no --domain given"));
            }
            for d in domains {
                let d = validate::domain(d)?;
                if !mesh_domain(&d) {
                    return Err(deny(format!("routing domain {d:?} is not a .yip domain")));
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::parse;

    fn cmd(line: &str) -> Command {
        let v: Vec<String> = line.split_whitespace().map(String::from).collect();
        parse(&v).unwrap()
    }

    fn tun(_: &str) -> LinkFacts {
        LinkFacts {
            exists: true,
            is_tun: true,
        }
    }

    fn yipd() -> YipdFacts {
        YipdFacts {
            device: "yip0".into(),
            dns_listen: Some("[::1]:5353".parse().unwrap()),
        }
    }

    fn allowed(line: &str) -> bool {
        check_restricted(&cmd(line), &yipd(), tun).is_ok()
    }

    #[test]
    fn config_parsing() {
        let f = parse_yipd_conf(
            "# c\ndevice = yipz\nkem=mlkem768\ndns_listen=[fd00::1]:53\n[peer]\ndevice=evil0\n",
        );
        assert_eq!(f.device, "yipz");
        assert_eq!(f.dns_listen, Some("[fd00::1]:53".parse().unwrap()));
        assert_eq!(parse_yipd_conf(""), YipdFacts::default());
        assert_eq!(parse_yipd_conf("device=bad name\n").device, "yip0");
        assert_eq!(parse_yipd_conf("dns_listen=nope\n").dns_listen, None);
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            load_yipd_facts(&dir.path().join("none")),
            YipdFacts::default()
        );
    }

    #[test]
    fn restriction_is_fail_closed_for_non_root_pkexec() {
        assert!(is_restricted(Some("1000"), Some(USER_HELPER_NAME)));
        assert!(!is_restricted(Some("0"), Some(USER_HELPER_NAME)));
        assert!(!is_restricted(None, Some(USER_HELPER_NAME)));
        // The admin copy is reached only through auth_admin.
        assert!(!is_restricted(Some("1000"), Some(ADMIN_HELPER_NAME)));
        // Any other name (packaging drift, a copy) is restricted.
        assert!(is_restricted(Some("1000"), Some("yip-netguard-copy")));
        assert!(is_restricted(Some("1000"), None));
    }

    #[test]
    fn restricted_allows_the_gui_operations() {
        assert!(allowed(
            "killswitch arm --tunnel yip0 --underlay 203.0.113.1:443 --exit-node"
        ));
        assert!(allowed("killswitch disarm"));
        assert!(allowed("killswitch status"));
        // yipd's own stub (dns_listen) is the only allowed server.
        assert!(allowed(
            "dns apply --link yip0 --server [::1]:5353 --domain home.yip"
        ));
        assert!(allowed("dns revert"));
    }

    #[test]
    fn restricted_refuses_other_links() {
        assert!(!allowed("killswitch arm --tunnel eth0"));
        assert!(!allowed(
            "dns apply --link eth0 --server [::1]:5353 --domain a.yip"
        ));
        // Right name, but not a TUN device (someone else's interface).
        let not_tun = |_: &str| LinkFacts {
            exists: true,
            is_tun: false,
        };
        assert!(check_restricted(&cmd("killswitch arm --tunnel yip0"), &yipd(), not_tun).is_err());
        // DNS needs the tunnel to exist; arming does not.
        let absent = |_: &str| LinkFacts::default();
        assert!(check_restricted(&cmd("killswitch arm --tunnel yip0"), &yipd(), absent).is_ok());
        assert!(check_restricted(
            &cmd("dns apply --link yip0 --server [::1]:5353 --domain a.yip"),
            &yipd(),
            absent
        )
        .is_err());
    }

    #[test]
    fn restricted_refuses_non_stub_servers_and_foreign_domains() {
        for line in [
            "dns apply --link yip0 --server 1.1.1.1:53 --domain home.yip",
            "dns apply --link yip0 --server 10.7.0.1:53 --domain home.yip",
            "dns apply --link yip0 --server [2001:db8::1]:53 --domain home.yip",
            "dns apply --link yip0 --server [::1]:53 --domain home.yip",
            // Mesh members that are not yipd's own stub.
            "dns apply --link yip0 --server [fd00::1]:53 --domain home.yip",
            "dns apply --link yip0 --server [fd12:3456::53]:53 --domain home.yip",
            "dns apply --link yip0 --server [::1]:5353 --server [fd00::1]:53 --domain home.yip",
            "dns apply --link yip0 --server [::1]:5353 --domain bank.example",
            "dns apply --link yip0 --server [::1]:5353 --domain home.yip --domain evil.com",
        ] {
            assert!(!allowed(line), "{line}");
        }
    }

    #[test]
    fn stub_is_required_and_only_resolved_is_allowed() {
        let no_stub = YipdFacts {
            dns_listen: None,
            ..yipd()
        };
        assert!(check_restricted(
            &cmd("dns apply --link yip0 --server [::1]:5353 --domain a.yip"),
            &no_stub,
            tun
        )
        .is_err());
        use crate::dns::Backend;
        assert!(check_restricted_backend(Backend::Resolved).is_ok());
        let err = check_restricted_backend(Backend::ResolvConf).unwrap_err();
        assert!(err.to_string().contains("every name"), "{err}");
        assert!(err.to_string().contains("administrator"), "{err}");
        assert!(check_restricted_backend(Backend::NetworkManager).is_err());
    }

    #[test]
    fn restricted_refuses_admin_only_options() {
        for line in [
            "dns apply --link yip0 --server [::1]:5353 --domain a.yip --route-all",
            "dns apply --link yip0 --server [::1]:5353 --domain a.yip --backend resolv-conf",
            "dns apply --link yip0 --yipd-status {}",
            "killswitch arm --tunnel yip0 --fwmark 0x1",
            "killswitch arm --tunnel yip0 --table 100",
            "killswitch arm --tunnel yip0 --priority 100",
            "killswitch arm --tunnel yip0 --no-dhcp",
            "killswitch restore",
        ] {
            assert!(!allowed(line), "{line}");
        }
        let err = check_restricted(
            &cmd("dns apply --link yip0 --server [::1]:5353 --domain a.yip --route-all"),
            &yipd(),
            tun,
        )
        .unwrap_err();
        assert!(err.to_string().contains("administrator"), "{err}");
    }

    #[test]
    fn root_and_admin_are_not_restricted() {
        // Root (no pkexec, or pkexec as uid 0) and the admin copy skip the
        // policy; the commands refused above parse fine for them.
        assert!(!is_restricted(None, Some(USER_HELPER_NAME)));
        assert!(!is_restricted(Some("0"), Some("anything")));
        assert!(!is_restricted(Some("1000"), Some(ADMIN_HELPER_NAME)));
        assert!(matches!(
            cmd("dns apply --link eth0 --server 1.1.1.1:53 --domain a.example --route-all"),
            Command::DnsApply { .. }
        ));
    }

    #[test]
    fn probe_rejects_bad_names_and_sees_loopback() {
        assert_eq!(probe_link("../../x"), LinkFacts::default());
        if Path::new("/sys/class/net/lo").exists() {
            assert_eq!(
                probe_link("lo"),
                LinkFacts {
                    exists: true,
                    is_tun: false
                }
            );
        }
    }
}
