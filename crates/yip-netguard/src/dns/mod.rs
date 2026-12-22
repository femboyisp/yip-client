//! Split DNS for the mesh on Linux.
//!
//! Three backends, chosen in this order by [`choose_backend`]:
//! 1. [`resolved`]: systemd-resolved over D-Bus. Real split DNS: only the
//!    `~<network>.yip` routing domains go to the mesh DNS server on the
//!    tunnel link, and `RevertLink` undoes everything on disconnect.
//! 2. [`nm`]: NetworkManager through `nmcli device modify`, for systems that
//!    run NetworkManager without resolved. Split DNS only works when NM's
//!    own DNS plugin supports routing domains (dnsmasq, resolved).
//! 3. [`resolvconf`]: a marked block at the top of `/etc/resolv.conf` (Void,
//!    Alpine). This is **not** split DNS: glibc sends every query to the
//!    first nameserver, so the mesh DNS server must forward everything else
//!    (yipd's stub does). The block is removed on disconnect and the
//!    original lines are restored.
//!
//! If yipd itself manages OS DNS (`dns_mode=auto` in yip PR #510, reported
//! as a non-`none` `os_backend` by `dns status`), the client must not touch
//! DNS as well; see [`crate::discovery`].

pub mod nm;
pub mod resolvconf;
pub mod resolved;

use crate::runner::{args, CommandRunner};
use crate::{validate, NetguardError, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;

/// Standard DNS port; the only one NetworkManager and resolv.conf can use.
pub const DNS_PORT: u16 = 53;

/// A way of configuring the system resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    /// systemd-resolved over D-Bus.
    Resolved,
    /// NetworkManager through `nmcli`.
    NetworkManager,
    /// A managed block in `/etc/resolv.conf`.
    ResolvConf,
}

impl Backend {
    /// The name used on the command line and in state files.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::NetworkManager => "network-manager",
            Self::ResolvConf => "resolv-conf",
        }
    }
}

impl FromStr for Backend {
    type Err = NetguardError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "resolved" | "systemd-resolved" => Ok(Self::Resolved),
            "network-manager" | "networkmanager" | "nm" => Ok(Self::NetworkManager),
            "resolv-conf" | "resolvconf" | "resolv.conf" => Ok(Self::ResolvConf),
            _ => Err(NetguardError::invalid("DNS backend", s)),
        }
    }
}

/// Picks the backend: resolved if it owns its bus name, else NetworkManager
/// if it is running, else resolv.conf.
pub fn choose_backend(resolved_available: bool, nm_running: bool) -> Backend {
    if resolved_available {
        Backend::Resolved
    } else if nm_running {
        Backend::NetworkManager
    } else {
        Backend::ResolvConf
    }
}

/// Whether NetworkManager is running, from `nmcli -t -f RUNNING general`.
pub fn nm_running<R: CommandRunner + ?Sized>(runner: &R) -> bool {
    runner
        .run("nmcli", &args(&["-t", "-f", "RUNNING", "general"]), None)
        .map(|o| o.success() && o.stdout.trim() == "running")
        .unwrap_or(false)
}

/// What to configure on the tunnel link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitDnsConfig {
    /// The tunnel interface (normally `yip0`).
    pub link: String,
    /// The mesh DNS server(s): yipd's stub resolver.
    pub servers: Vec<SocketAddr>,
    /// Routing domains, such as `home.yip`, without the `~`.
    pub domains: Vec<String>,
    /// Send all DNS through the mesh server (`~.`, the "DNS shield"),
    /// not only the routing domains.
    #[serde(default)]
    pub route_all: bool,
}

impl SplitDnsConfig {
    /// Checks every field and returns a normalised copy (lowercase,
    /// deduplicated domains; IPv4-mapped servers unmapped).
    pub fn validated(&self) -> Result<Self> {
        validate::ifname(&self.link)?;
        if self.servers.is_empty() {
            return Err(NetguardError::invalid("DNS servers", "none given"));
        }
        let mut servers = Vec::new();
        for s in &self.servers {
            let ip = match s.ip() {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
                v4 => v4,
            };
            if s.port() == 0 || ip.is_unspecified() || ip.is_multicast() {
                return Err(NetguardError::invalid("DNS server", s.to_string()));
            }
            let s = SocketAddr::new(ip, s.port());
            if !servers.contains(&s) {
                servers.push(s);
            }
        }
        let mut domains: Vec<String> = Vec::new();
        for d in &self.domains {
            let d = validate::domain(d)?;
            if !domains.contains(&d) {
                domains.push(d);
            }
        }
        if domains.is_empty() && !self.route_all {
            return Err(NetguardError::invalid(
                "routing domains",
                "none given and route_all is off",
            ));
        }
        Ok(Self {
            link: self.link.clone(),
            servers,
            domains,
            route_all: self.route_all,
        })
    }

    /// Fails unless every server uses port 53, which backends without port
    /// support need.
    pub fn require_port_53(&self, backend: Backend) -> Result<()> {
        match self.servers.iter().find(|s| s.port() != DNS_PORT) {
            Some(s) => Err(NetguardError::Unsupported(format!(
                "{} cannot use DNS server {s}: only port {DNS_PORT} works (set yipd's dns_listen to port 53)",
                backend.as_str()
            ))),
            None => Ok(()),
        }
    }
}

/// What was applied, kept so `revert` undoes it with the same backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsState {
    /// The backend used.
    pub backend: Backend,
    /// The tunnel interface.
    pub link: String,
    /// The resolv.conf path, for the resolv.conf backend.
    #[serde(default)]
    pub resolv_conf: Option<PathBuf>,
    /// The applied configuration, for `dns restore`. `None` in state saved
    /// before `dns restore` existed.
    #[serde(default)]
    pub config: Option<SplitDnsConfig>,
    /// Applied under the restricted policy: on resolved, every call
    /// (including `SetLinkDefaultRoute`) had to succeed. Restore keeps it.
    #[serde(default)]
    pub strict: bool,
}

/// The kernel interface index of `link`, from sysfs.
pub fn ifindex(link: &str) -> Result<i32> {
    validate::ifname(link)?;
    let raw = std::fs::read_to_string(format!("/sys/class/net/{link}/ifindex"))?;
    raw.trim()
        .parse()
        .map_err(|_| NetguardError::invalid("ifindex", raw.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{Output, RecordingRunner};

    fn cfg() -> SplitDnsConfig {
        SplitDnsConfig {
            link: "yip0".into(),
            servers: vec!["[fd00::53]:53".parse().unwrap()],
            domains: vec!["~Home.yip".into(), "home.yip.".into(), "lab.yip".into()],
            route_all: false,
        }
    }

    #[test]
    fn backend_parse_and_names() {
        for b in [
            Backend::Resolved,
            Backend::NetworkManager,
            Backend::ResolvConf,
        ] {
            assert_eq!(b.as_str().parse::<Backend>().unwrap(), b);
        }
        assert_eq!("nm".parse::<Backend>().unwrap(), Backend::NetworkManager);
        assert_eq!(
            "resolv.conf".parse::<Backend>().unwrap(),
            Backend::ResolvConf
        );
        assert!("bind".parse::<Backend>().is_err());
        assert_eq!(
            serde_json::to_string(&Backend::NetworkManager).unwrap(),
            "\"network-manager\""
        );
    }

    #[test]
    fn backend_choice_order() {
        assert_eq!(choose_backend(true, true), Backend::Resolved);
        assert_eq!(choose_backend(false, true), Backend::NetworkManager);
        assert_eq!(choose_backend(false, false), Backend::ResolvConf);
    }

    #[test]
    fn nm_detection() {
        let r = RecordingRunner::new(|_| Output::ok("running\n"));
        assert!(nm_running(&r));
        assert_eq!(r.lines(), vec!["nmcli -t -f RUNNING general"]);
        let r = RecordingRunner::new(|_| Output::ok("asleep\n"));
        assert!(!nm_running(&r));
        let r = RecordingRunner::new(|_| Output::fail(8, "not running"));
        assert!(!nm_running(&r));
    }

    #[test]
    fn validation_normalises() {
        let c = cfg().validated().unwrap();
        assert_eq!(c.domains, vec!["home.yip", "lab.yip"]);
        let mapped = SplitDnsConfig {
            servers: vec![
                "[::ffff:10.0.0.1]:53".parse().unwrap(),
                "10.0.0.1:53".parse().unwrap(),
            ],
            ..cfg()
        }
        .validated()
        .unwrap();
        assert_eq!(mapped.servers, vec!["10.0.0.1:53".parse().unwrap()]);
    }

    #[test]
    fn validation_rejects() {
        let bad = [
            SplitDnsConfig {
                link: "yip 0".into(),
                ..cfg()
            },
            SplitDnsConfig {
                servers: vec![],
                ..cfg()
            },
            SplitDnsConfig {
                servers: vec!["0.0.0.0:53".parse().unwrap()],
                ..cfg()
            },
            SplitDnsConfig {
                servers: vec!["[ff02::fb]:5353".parse().unwrap()],
                ..cfg()
            },
            SplitDnsConfig {
                servers: vec!["10.0.0.1:0".parse().unwrap()],
                ..cfg()
            },
            SplitDnsConfig {
                domains: vec!["bad domain".into()],
                ..cfg()
            },
            SplitDnsConfig {
                domains: vec![],
                ..cfg()
            },
        ];
        for c in bad {
            assert!(c.validated().is_err(), "{c:?}");
        }
        // No routing domains is fine when everything goes to the mesh server.
        assert!(SplitDnsConfig {
            domains: vec![],
            route_all: true,
            ..cfg()
        }
        .validated()
        .is_ok());
    }

    #[test]
    fn port_53_requirement() {
        let c = cfg();
        assert!(c.require_port_53(Backend::ResolvConf).is_ok());
        let c = SplitDnsConfig {
            servers: vec!["[::1]:5353".parse().unwrap()],
            ..cfg()
        };
        let err = c.require_port_53(Backend::NetworkManager).unwrap_err();
        assert!(err.to_string().contains("network-manager"));
    }

    #[test]
    fn ifindex_of_loopback_and_bad_names() {
        if std::path::Path::new("/sys/class/net/lo/ifindex").exists() {
            assert_eq!(ifindex("lo").unwrap(), 1);
        }
        assert!(ifindex("../../etc").is_err());
        assert!(ifindex("nosuchif0").is_err());
    }
}
