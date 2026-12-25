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
//! yipd's tunnel name, stub address and static underlay endpoints come from
//! yipd's own config (`/etc/yip/yipd.conf`, root-owned, read with the shared
//! `yip-conf` reader), never from the caller. The link must also really be
//! yipd's TUN: `IFF_TUN` set and the TUN descriptor held by a running `yipd`
//! (`/proc/<pid>/fdinfo` shows `iff: <link>`). When the kill switch is armed
//! before the tunnel exists, only the configured name is checked. Restricted
//! callers cannot pass `--underlay`: yipd's traffic is matched by its cgroup,
//! plus the endpoints in its config.

use crate::cli::Command;
use crate::nft::{DEFAULT_FWMARK, DEFAULT_ROUTE_TABLE, DEFAULT_RULE_PRIORITY};
use crate::{validate, NetguardError, Result};
use std::net::SocketAddr;
use std::path::Path;
use yip_conf::YipdConf;

/// yipd's config file.
pub const YIPD_CONF: &str = yip_conf::DEFAULT_PATH;
/// The device name yipd uses when its config does not set `device=`.
pub const YIPD_DEFAULT_DEVICE: &str = yip_conf::DEFAULT_DEVICE;
/// File name of the helper copy that runs under the yip-group polkit action.
pub const USER_HELPER_NAME: &str = "yip-netguard-user";
/// `IFF_TUN` in `/sys/class/net/<if>/tun_flags`.
pub const IFF_TUN: u32 = 0x0001;

/// The facts the policy trusts, read from yipd's config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YipdFacts {
    /// yipd's tunnel device (`device=`).
    pub device: String,
    /// yipd's DNS stub address (`dns_listen=`), if set.
    pub dns_listen: Option<SocketAddr>,
    /// Peer endpoints and rendezvous servers from the config, for the
    /// kill switch's static underlay set: literal `IP:port` only. Host
    /// names are never resolved into it, because that set opens the
    /// destination to every process and a spoofed DNS answer would widen it.
    pub underlay: Vec<SocketAddr>,
    /// yipd's tunnel source port(s) (`listen=`), for the cgroup match.
    pub listen_ports: Vec<u16>,
}

impl Default for YipdFacts {
    fn default() -> Self {
        Self {
            device: YIPD_DEFAULT_DEVICE.into(),
            dns_listen: None,
            underlay: Vec::new(),
            listen_ports: yip_conf::AUTO_LISTEN_PORTS.to_vec(),
        }
    }
}

/// Every literal `IP:port` the config names as a peer endpoint, rendezvous
/// server (`rendezvous=`, `rendezvous_secondary=`) or coordination server
/// (`control_url=`, with the scheme's default port). Entries with a host
/// name are skipped: they are covered only by the cgroup-and-port match on
/// yipd's own sockets.
pub fn config_endpoints(conf: &YipdConf) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let control = conf.control_url().and_then(yip_conf::url_host_port);
    let literal = conf
        .peer_endpoints()
        .into_iter()
        .chain(conf.rendezvous())
        .filter_map(yip_conf::host_port)
        .chain(control.as_deref());
    for hp in literal {
        let Ok(a) = hp.parse::<SocketAddr>() else {
            continue;
        };
        if let Ok(a) = crate::nft::normalise_endpoint(a) {
            if !out.contains(&a) {
                out.push(a);
            }
        }
    }
    out
}

/// The facts from a parsed config. An invalid `device=` falls back to
/// yipd's default.
pub fn facts_from(conf: &YipdConf) -> YipdFacts {
    YipdFacts {
        device: validate::ifname(conf.device())
            .map(str::to_string)
            .unwrap_or_else(|_| YIPD_DEFAULT_DEVICE.into()),
        dns_listen: conf.value(&["dns_listen"]).and_then(|v| v.parse().ok()),
        underlay: config_endpoints(conf),
        listen_ports: conf.listen_ports(),
    }
}

/// Parses config text.
pub fn parse_yipd_conf(text: &str) -> YipdFacts {
    facts_from(&YipdConf::parse(text))
}

/// Reads yipd's config; a missing file means yipd's defaults. Nothing is
/// resolved through DNS.
pub fn load_yipd_facts(path: &Path) -> YipdFacts {
    YipdConf::load(path)
        .map(|c| facts_from(&c))
        .unwrap_or_default()
}

/// What the kernel says about a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinkFacts {
    /// The interface exists.
    pub exists: bool,
    /// It is a TUN device (`IFF_TUN` set in `tun_flags`; TAP does not count).
    pub is_tun: bool,
    /// A running `yipd` process holds its TUN file descriptor.
    pub owned_by_yipd: bool,
}

/// Parses `tun_flags` (`0x1001`) and tests `IFF_TUN`.
pub fn tun_flags_is_tun(raw: &str) -> bool {
    let raw = raw.trim();
    let raw = raw.strip_prefix("0x").unwrap_or(raw);
    u32::from_str_radix(raw, 16).is_ok_and(|f| f & IFF_TUN != 0)
}

/// Whether one of `/proc/<pid>/fdinfo/*` of a process named `yipd` shows
/// `iff:\t<link>`, i.e. yipd itself holds the TUN.
pub fn tun_owned_by(proc_root: &Path, comm: &str, link: &str) -> bool {
    let Ok(procs) = std::fs::read_dir(proc_root) else {
        return false;
    };
    let wanted = format!("iff:\t{link}");
    for p in procs.flatten() {
        let dir = p.path();
        let is_pid = p
            .file_name()
            .to_string_lossy()
            .bytes()
            .all(|b| b.is_ascii_digit());
        if !is_pid {
            continue;
        }
        let name = std::fs::read_to_string(dir.join("comm")).unwrap_or_default();
        if name.trim() != comm {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(dir.join("fdinfo")) else {
            continue;
        };
        for fd in fds.flatten() {
            let info = std::fs::read_to_string(fd.path()).unwrap_or_default();
            if info.lines().any(|l| l.trim_end() == wanted) {
                return true;
            }
        }
    }
    false
}

/// Looks `link` up in sysfs and /proc.
pub fn probe_link(link: &str) -> LinkFacts {
    if validate::ifname(link).is_err() {
        return LinkFacts::default();
    }
    let base = Path::new("/sys/class/net").join(link);
    let exists = base.exists();
    LinkFacts {
        exists,
        is_tun: exists
            && std::fs::read_to_string(base.join("tun_flags")).is_ok_and(|f| tun_flags_is_tun(&f)),
        owned_by_yipd: exists && tun_owned_by(Path::new("/proc"), "yipd", link),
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
    if facts.exists && !facts.owned_by_yipd {
        return Err(deny(format!(
            "{what} {link:?} is not held by a running yipd"
        )));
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
        Command::Restore => Err(deny("restore is for the boot-time and watch services")),
        Command::Watch { .. } => Err(deny("watch is for the watch service")),
        Command::DnsRestore => Err(deny(
            "dns restore is for the watch service and yipd upgrades",
        )),
        Command::Arm(cfg) => {
            // Only while yipd's tunnel is up: arming without it would take
            // the machine offline, which needs an administrator.
            check_link(
                "tunnel",
                &cfg.tunnel_ifname,
                yipd,
                link(&cfg.tunnel_ifname),
                true,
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
            if !cfg.underlay.is_empty() {
                return Err(deny(
                    "--underlay (yipd's endpoints come from its own config and cgroup)",
                ));
            }
            if cfg.yipd_cgroup.is_some() {
                return Err(deny("a custom yipd cgroup"));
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
            owned_by_yipd: true,
        }
    }

    fn yipd() -> YipdFacts {
        YipdFacts {
            device: "yip0".into(),
            dns_listen: Some("[::1]:5353".parse().unwrap()),
            underlay: Vec::new(),
            listen_ports: vec![443, 8443],
        }
    }

    fn allowed(line: &str) -> bool {
        check_restricted(&cmd(line), &yipd(), tun).is_ok()
    }

    #[test]
    fn config_parsing() {
        let f = parse_yipd_conf(
            "# c\ndevice = \"yipz\"\nkem=mlkem768\ndns_listen=[fd00::1]:53\nrendezvous=198.51.100.5:443\nrendezvous=tls://relay.example.com:443\n[peer]\ndevice=evil0\nendpoint=203.0.113.10:443\n",
        );
        assert_eq!(f.device, "yipz");
        assert_eq!(f.dns_listen, Some("[fd00::1]:53".parse().unwrap()));
        // Literal endpoints only without a resolver.
        assert_eq!(
            f.underlay,
            vec![
                "203.0.113.10:443".parse::<SocketAddr>().unwrap(),
                "198.51.100.5:443".parse().unwrap()
            ]
        );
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
    fn config_endpoints_are_literal_only() {
        let conf = YipdConf::parse(
            "listen=0.0.0.0:4600\nrendezvous=reality://relay.example:443?pbk=x\nrendezvous=localhost:443\nrendezvous=nope\n[peer]\nendpoint=127.0.0.1:1\n[peer]\nendpoint=203.0.113.1:443\n[peer]\nendpoint=peer.example.org:443\n",
        );
        // Host names (even resolvable ones like localhost) never enter the
        // global allow set; loopback and port-less values are dropped too.
        assert_eq!(
            config_endpoints(&conf),
            vec!["203.0.113.1:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(facts_from(&conf).listen_ports, vec![4600]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("yipd.conf");
        std::fs::write(
            &path,
            "rendezvous=localhost:443\n[peer]\nendpoint=localhost:4500\n",
        )
        .unwrap();
        let facts = load_yipd_facts(&path);
        assert!(facts.underlay.is_empty(), "{:?}", facts.underlay);
        assert_eq!(facts.listen_ports, vec![443, 8443]);
    }

    #[test]
    fn control_url_and_secondary_rendezvous_by_address_are_allowed() {
        let conf = YipdConf::parse(
            "rendezvous=198.51.100.5:443\nrendezvous_secondary=198.51.100.6:4500\ncontrol_url=https://[2001:db8::c]/\n",
        );
        let got = config_endpoints(&conf);
        for want in ["198.51.100.5:443", "198.51.100.6:4500", "[2001:db8::c]:443"] {
            assert!(
                got.contains(&want.parse().unwrap()),
                "{want} missing: {got:?}"
            );
        }
        // By name: left to the cgroup-and-port match, as documented.
        let named = YipdConf::parse(
            "rendezvous_secondary=relay2.example.com:4500\ncontrol_url=https://ctrl.example.com:8443/\n",
        );
        assert!(config_endpoints(&named).is_empty());
        let plain = YipdConf::parse("control_url=http://192.0.2.7\n");
        assert_eq!(
            config_endpoints(&plain),
            vec!["192.0.2.7:80".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn tun_flag_and_ownership_checks() {
        assert!(tun_flags_is_tun("0x1001\n"));
        assert!(!tun_flags_is_tun("0x1002"), "TAP is not TUN");
        assert!(!tun_flags_is_tun("junk"));

        let proc_root = tempfile::tempdir().unwrap();
        let mk = |pid: &str, comm: &str, fdinfo: &str| {
            let d = proc_root.path().join(pid);
            std::fs::create_dir_all(d.join("fdinfo")).unwrap();
            std::fs::write(d.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(d.join("fdinfo").join("5"), fdinfo).unwrap();
        };
        mk("100", "python3", "pos:\t0\nflags:\t02\niff:\tyip0\n");
        mk("self", "yipd", "iff:\tyip0\n");
        assert!(
            !tun_owned_by(proc_root.path(), "yipd", "yip0"),
            "only yipd counts"
        );
        mk("200", "yipd", "pos:\t0\nflags:\t02\niff:\tyip0\n");
        assert!(tun_owned_by(proc_root.path(), "yipd", "yip0"));
        assert!(!tun_owned_by(proc_root.path(), "yipd", "yip1"));
        assert!(!tun_owned_by(
            &proc_root.path().join("missing"),
            "yipd",
            "yip0"
        ));
        assert_eq!(probe_link("bad name"), LinkFacts::default());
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
        assert!(allowed("killswitch arm --tunnel yip0"));
        assert!(allowed(
            "killswitch arm --tunnel yip0 --allow-lan --allow-forward"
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
            owned_by_yipd: true,
        };
        // A TUN with the right name that yipd does not hold.
        let foreign = |_: &str| LinkFacts {
            exists: true,
            is_tun: true,
            owned_by_yipd: false,
        };
        assert!(check_restricted(&cmd("killswitch arm --tunnel yip0"), &yipd(), foreign).is_err());
        assert!(check_restricted(
            &cmd("dns apply --link yip0 --server [::1]:5353 --domain a.yip"),
            &yipd(),
            foreign
        )
        .is_err());
        assert!(check_restricted(&cmd("killswitch arm --tunnel yip0"), &yipd(), not_tun).is_err());
        // Without yipd's tunnel, neither arming (it would take the machine
        // offline) nor DNS: both need an administrator then. Disarming
        // never does.
        let absent = |_: &str| LinkFacts::default();
        let e = check_restricted(&cmd("killswitch arm --tunnel yip0"), &yipd(), absent)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("does not exist") && e.contains("administrator"),
            "{e}"
        );
        assert!(check_restricted(&cmd("killswitch disarm"), &yipd(), absent).is_ok());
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
            "killswitch arm --tunnel yip0 --underlay 203.0.113.1:443",
            "killswitch restore",
            "killswitch watch",
            "dns restore",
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
                    is_tun: false,
                    owned_by_yipd: false
                }
            );
        }
    }
}
