//! Command-line parsing for the `yip-netguard` helper.
//!
//! The helper runs as root (through `pkexec` from the GUI, or from the
//! boot-time unit), so every argument is parsed into typed values and
//! validated before anything runs. Paths cannot be given as arguments; tests
//! override them with environment variables, which `pkexec` clears.

use crate::dns::{Backend, SplitDnsConfig};
use crate::nft::KillSwitchConfig;
use crate::{NetguardError, Result};
use std::net::SocketAddr;

/// Usage text.
pub const USAGE: &str = "\
usage:
  yip-netguard killswitch arm --tunnel IF [--underlay IP:PORT]... [--exit-node]
      --exit-node      refused for now: it needs yipd to mark its own sockets
                              [--allow-lan] [--allow-forward]
                              [--no-dhcp] [--fwmark N] [--table N] [--priority N]
      --allow-lan      this host may reach private and link-local addresses
                       outside the tunnel (not their DNS); off by default
      --allow-forward  forwarded traffic (containers, VMs) may too; off by default
  yip-netguard killswitch disarm | status | restore
  yip-netguard killswitch watch [--interval SECS]   (restore, then keep re-arming; for the service)
  yip-netguard killswitch print --tunnel IF [...]   (print the nft ruleset, change nothing)
  yip-netguard dns apply --link IF (--server IP:PORT... | --yipd-status JSON)
                         [--domain NAME]... [--route-all] [--backend auto|resolved|nm|resolv-conf]
  yip-netguard dns revert
  yip-netguard dns restore    (re-apply the saved split DNS, e.g. after a yipd restart)
  yip-netguard dns detect
";

/// A parsed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Arm (or re-arm with new endpoints) the kill switch.
    Arm(KillSwitchConfig),
    /// Print the ruleset for a configuration.
    Print(KillSwitchConfig),
    /// Disarm the kill switch.
    Disarm,
    /// Show kill-switch status as JSON.
    Status,
    /// Re-arm from the saved configuration (boot, upgrades).
    Restore,
    /// Restore, then keep the kill switch in force (the watch service).
    Watch {
        /// Seconds between checks (1 to 60).
        interval_secs: u64,
    },
    /// Apply split DNS.
    DnsApply {
        /// Tunnel link.
        link: String,
        /// Explicit servers.
        servers: Vec<SocketAddr>,
        /// yipd `dns status` reply to take the server (and default domain) from.
        yipd_status: Option<String>,
        /// Routing domains.
        domains: Vec<String>,
        /// Send all DNS to the mesh server.
        route_all: bool,
        /// Forced backend, or `None` to detect.
        backend: Option<Backend>,
    },
    /// Revert split DNS.
    DnsRevert,
    /// Re-apply the saved split DNS (yipd restarts and upgrades).
    DnsRestore,
    /// Print the detected DNS backend.
    DnsDetect,
}

fn number(flag: &str, raw: &str) -> Result<u32> {
    let parsed = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
    } else {
        raw.parse()
    };
    parsed.map_err(|_| NetguardError::invalid("number", format!("{flag} {raw}")))
}

fn take<'a>(it: &mut std::slice::Iter<'a, String>, flag: &str) -> Result<&'a str> {
    it.next()
        .map(String::as_str)
        .ok_or_else(|| NetguardError::invalid("argument", format!("{flag} needs a value")))
}

fn killswitch_config(rest: &[String]) -> Result<KillSwitchConfig> {
    let mut cfg = KillSwitchConfig::new("");
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--tunnel" => cfg.tunnel_ifname = take(&mut it, flag)?.to_string(),
            "--underlay" => {
                let v = take(&mut it, flag)?;
                cfg.underlay.push(
                    v.parse()
                        .map_err(|_| NetguardError::invalid("underlay endpoint", v))?,
                );
            }
            "--exit-node" => cfg.exit_node = true,
            "--allow-lan" => cfg.allow_lan = true,
            "--allow-forward" => cfg.allow_forward = true,
            "--no-dhcp" => cfg.allow_dhcp = false,
            "--fwmark" => cfg.fwmark = number(flag, take(&mut it, flag)?)?,
            "--table" => cfg.route_table = number(flag, take(&mut it, flag)?)?,
            "--priority" => cfg.rule_priority = number(flag, take(&mut it, flag)?)?,
            other => return Err(NetguardError::invalid("argument", other)),
        }
    }
    cfg.validated()
}

fn dns_apply(rest: &[String]) -> Result<Command> {
    let mut link = None;
    let mut servers = Vec::new();
    let mut yipd_status = None;
    let mut domains = Vec::new();
    let mut route_all = false;
    let mut backend = None;
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--link" => link = Some(take(&mut it, flag)?.to_string()),
            "--server" => {
                let v = take(&mut it, flag)?;
                servers.push(
                    v.parse()
                        .map_err(|_| NetguardError::invalid("DNS server", v))?,
                );
            }
            "--yipd-status" => yipd_status = Some(take(&mut it, flag)?.to_string()),
            "--domain" => domains.push(take(&mut it, flag)?.to_string()),
            "--route-all" => route_all = true,
            "--backend" => {
                let v = take(&mut it, flag)?;
                backend = if v == "auto" { None } else { Some(v.parse()?) };
            }
            other => return Err(NetguardError::invalid("argument", other)),
        }
    }
    let link = link.ok_or_else(|| NetguardError::invalid("argument", "--link is required"))?;
    if servers.is_empty() && yipd_status.is_none() {
        return Err(NetguardError::invalid(
            "argument",
            "--server or --yipd-status is required",
        ));
    }
    // Validate early, with placeholders for what yipd's status may supply
    // (the server, and the mesh domain as the default routing domain).
    let from_yipd = yipd_status.is_some();
    SplitDnsConfig {
        link: link.clone(),
        servers: if servers.is_empty() {
            vec![SocketAddr::from(([127, 0, 0, 1], 53))]
        } else {
            servers.clone()
        },
        domains: if domains.is_empty() && from_yipd {
            vec!["mesh.yip".into()]
        } else {
            domains.clone()
        },
        route_all,
    }
    .validated()?;
    Ok(Command::DnsApply {
        link,
        servers,
        yipd_status,
        domains,
        route_all,
        backend,
    })
}

/// Parses the arguments after the program name.
pub fn parse(argv: &[String]) -> Result<Command> {
    let words: Vec<&str> = argv.iter().take(2).map(String::as_str).collect();
    let rest = argv.get(2..).unwrap_or(&[]);
    let no_more = |cmd: Command| {
        if rest.is_empty() {
            Ok(cmd)
        } else {
            Err(NetguardError::invalid("argument", rest[0].clone()))
        }
    };
    match words.as_slice() {
        ["killswitch", "arm"] => Ok(Command::Arm(killswitch_config(rest)?)),
        ["killswitch", "print"] => Ok(Command::Print(killswitch_config(rest)?)),
        ["killswitch", "disarm"] => no_more(Command::Disarm),
        ["killswitch", "status"] => no_more(Command::Status),
        ["killswitch", "restore"] => no_more(Command::Restore),
        ["killswitch", "watch"] => {
            let interval_secs = match rest {
                [] => 2,
                [flag, v] if flag == "--interval" => {
                    let n = number(flag, v)?;
                    if !(1..=60).contains(&n) {
                        return Err(NetguardError::invalid("interval", v.clone()));
                    }
                    u64::from(n)
                }
                _ => return Err(NetguardError::invalid("argument", rest.join(" "))),
            };
            Ok(Command::Watch { interval_secs })
        }
        ["dns", "apply"] => dns_apply(rest),
        ["dns", "revert"] => no_more(Command::DnsRevert),
        ["dns", "restore"] => no_more(Command::DnsRestore),
        ["dns", "detect"] => no_more(Command::DnsDetect),
        _ => Err(NetguardError::invalid("command", argv.join(" "))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(line: &str) -> Result<Command> {
        let v: Vec<String> = line.split_whitespace().map(String::from).collect();
        parse(&v)
    }

    #[test]
    fn parses_arm_with_everything() {
        let c = p("killswitch arm --tunnel yip0 --underlay 192.0.2.1:4500 --underlay [2001:db8::1]:443 --no-dhcp --fwmark 0x10 --table 200 --priority 300").unwrap();
        // Exit-node mode is refused until yipd marks its own sockets.
        let e = p("killswitch arm --tunnel yip0 --exit-node").unwrap_err();
        assert!(e.to_string().contains("exit node"), "{e}");
        match c {
            Command::Arm(cfg) => {
                assert_eq!(cfg.tunnel_ifname, "yip0");
                assert_eq!(cfg.underlay.len(), 2);
                assert!(!cfg.exit_node);
                assert!(!cfg.allow_dhcp);
                assert_eq!(
                    (cfg.fwmark, cfg.route_table, cfg.rule_priority),
                    (16, 200, 300)
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            p("killswitch print --tunnel yip0"),
            Ok(Command::Print(_))
        ));
    }

    #[test]
    fn rejects_bad_arm_input() {
        for line in [
            "killswitch arm",
            "killswitch arm --tunnel",
            "killswitch arm --tunnel yip0;rm",
            "killswitch arm --tunnel yip0 --underlay nope",
            "killswitch arm --tunnel yip0 --fwmark zz",
            "killswitch arm --tunnel yip0 --fwmark 0",
            "killswitch arm --tunnel yip0 --bogus",
        ] {
            assert!(p(line).is_err(), "{line}");
        }
    }

    #[test]
    fn parses_simple_commands() {
        assert_eq!(p("killswitch disarm").unwrap(), Command::Disarm);
        assert_eq!(p("killswitch status").unwrap(), Command::Status);
        assert_eq!(p("killswitch restore").unwrap(), Command::Restore);
        assert_eq!(
            p("killswitch watch").unwrap(),
            Command::Watch { interval_secs: 2 }
        );
        assert_eq!(
            p("killswitch watch --interval 5").unwrap(),
            Command::Watch { interval_secs: 5 }
        );
        assert!(p("killswitch watch --interval 0").is_err());
        assert!(p("killswitch watch --interval 61").is_err());
        assert!(p("killswitch watch --bogus 1").is_err());
        assert_eq!(p("dns revert").unwrap(), Command::DnsRevert);
        assert_eq!(p("dns restore").unwrap(), Command::DnsRestore);
        assert!(p("dns restore --link yip0").is_err());
        assert_eq!(p("dns detect").unwrap(), Command::DnsDetect);
        assert!(p("killswitch status extra").is_err());
        assert!(p("").is_err());
        assert!(p("dns").is_err());
        assert!(p("firewall on").is_err());
    }

    #[test]
    fn parses_dns_apply() {
        let c = p("dns apply --link yip0 --server [fd00::53]:53 --domain home.yip --route-all --backend nm").unwrap();
        assert_eq!(
            c,
            Command::DnsApply {
                link: "yip0".into(),
                servers: vec!["[fd00::53]:53".parse().unwrap()],
                yipd_status: None,
                domains: vec!["home.yip".into()],
                route_all: true,
                backend: Some(Backend::NetworkManager),
            }
        );
        let c = p(r#"dns apply --link yip0 --yipd-status {} --backend auto"#).unwrap();
        assert!(matches!(
            c,
            Command::DnsApply {
                backend: None,
                yipd_status: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn rejects_bad_dns_apply() {
        for line in [
            "dns apply --server 10.0.0.1:53 --domain a.yip",
            "dns apply --link yip0 --domain a.yip",
            "dns apply --link yip0 --server x --domain a.yip",
            "dns apply --link yip0 --server 10.0.0.1:53",
            "dns apply --link yip0 --server 10.0.0.1:53 --domain bad_domain",
            "dns apply --link yip0 --server 10.0.0.1:53 --domain a.yip --backend bind",
            "dns apply --link yip0 --server 10.0.0.1:53 --domain a.yip --wat",
        ] {
            assert!(p(line).is_err(), "{line}");
        }
    }
}
