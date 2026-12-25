//! NetworkManager backend: `nmcli device modify` on the tunnel link.
//!
//! `device modify` changes the runtime configuration only, so nothing is
//! written to NM's connection profiles and a reboot forgets it. Routing
//! domains use NM's `~domain` syntax; a positive `dns-priority` keeps the
//! uplink's resolvers for everything else, and `route_all` uses a negative
//! priority plus `~.` so other links' resolvers are excluded. NetworkManager
//! cannot use a DNS port other than 53.

use super::{Backend, SplitDnsConfig};
use crate::runner::CommandRunner;
use crate::{validate, Result};

/// `dns-priority` for split DNS: ahead of typical uplinks (100), others still used.
pub const SPLIT_PRIORITY: i32 = 50;
/// `dns-priority` for `route_all`: negative, so lower-priority resolvers are excluded.
pub const ROUTE_ALL_PRIORITY: i32 = -50;

/// `nmcli` arguments that apply `cfg` (validated) to its link.
pub fn apply_args(cfg: &SplitDnsConfig) -> Result<Vec<String>> {
    cfg.require_port_53(Backend::NetworkManager)?;
    let mut search: Vec<String> = cfg.domains.iter().map(|d| format!("~{d}")).collect();
    if cfg.route_all {
        search.push("~.".into());
    }
    let priority = if cfg.route_all {
        ROUTE_ALL_PRIORITY
    } else {
        SPLIT_PRIORITY
    };
    let mut a = vec!["device".into(), "modify".into(), cfg.link.clone()];
    for (fam, is_v4) in [("ipv4", true), ("ipv6", false)] {
        let servers: Vec<String> = cfg
            .servers
            .iter()
            .filter(|s| s.is_ipv4() == is_v4)
            .map(|s| s.ip().to_string())
            .collect();
        if servers.is_empty() {
            continue;
        }
        a.push(format!("{fam}.dns"));
        a.push(servers.join(","));
        a.push(format!("{fam}.dns-search"));
        a.push(search.join(","));
        a.push(format!("{fam}.dns-priority"));
        a.push(priority.to_string());
    }
    Ok(a)
}

/// `nmcli` arguments that clear what [`apply_args`] set on `link`.
pub fn revert_args(link: &str) -> Result<Vec<String>> {
    validate::ifname(link)?;
    let mut a = vec!["device".into(), "modify".into(), link.to_string()];
    for fam in ["ipv4", "ipv6"] {
        for (key, value) in [("dns", ""), ("dns-search", ""), ("dns-priority", "0")] {
            a.push(format!("{fam}.{key}"));
            a.push(value.to_string());
        }
    }
    Ok(a)
}

/// Applies `cfg` with `nmcli`.
pub fn apply<R: CommandRunner + ?Sized>(runner: &R, cfg: &SplitDnsConfig) -> Result<()> {
    runner.run_checked("nmcli", &apply_args(cfg)?, None)?;
    Ok(())
}

/// Reverts `link` with `nmcli`.
pub fn revert<R: CommandRunner + ?Sized>(runner: &R, link: &str) -> Result<()> {
    runner.run_checked("nmcli", &revert_args(link)?, None)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{Output, RecordingRunner};

    fn cfg() -> SplitDnsConfig {
        SplitDnsConfig {
            link: "yip0".into(),
            servers: vec![
                "[fd00:7969::53]:53".parse().unwrap(),
                "10.7.0.53:53".parse().unwrap(),
            ],
            domains: vec!["home.yip".into(), "lab.yip".into()],
            route_all: false,
        }
    }

    #[test]
    fn split_args() {
        assert_eq!(
            apply_args(&cfg()).unwrap().join(" "),
            "device modify yip0 ipv4.dns 10.7.0.53 ipv4.dns-search ~home.yip,~lab.yip ipv4.dns-priority 50 \
             ipv6.dns fd00:7969::53 ipv6.dns-search ~home.yip,~lab.yip ipv6.dns-priority 50"
        );
    }

    #[test]
    fn route_all_args_v6_only() {
        let c = SplitDnsConfig {
            servers: vec!["[fd00::1]:53".parse().unwrap()],
            route_all: true,
            ..cfg()
        };
        assert_eq!(
            apply_args(&c).unwrap().join(" "),
            "device modify yip0 ipv6.dns fd00::1 ipv6.dns-search ~home.yip,~lab.yip,~. ipv6.dns-priority -50"
        );
    }

    #[test]
    fn revert_args_clear_both_families() {
        let a = revert_args("yip0").unwrap();
        assert_eq!(&a[..3], &["device", "modify", "yip0"]);
        assert_eq!(a.len(), 3 + 12);
        assert!(a
            .windows(2)
            .any(|w| w[0] == "ipv6.dns-search" && w[1].is_empty()));
        assert!(revert_args("bad if").is_err());
    }

    #[test]
    fn non_53_port_is_refused() {
        let c = SplitDnsConfig {
            servers: vec!["10.0.0.1:5353".parse().unwrap()],
            ..cfg()
        };
        assert!(apply_args(&c).is_err());
    }

    #[test]
    fn apply_and_revert_run_nmcli() {
        let r = RecordingRunner::default();
        apply(&r, &cfg()).unwrap();
        revert(&r, "yip0").unwrap();
        let calls = r.calls();
        assert_eq!(calls.len(), 2);
        assert!(calls.iter().all(|c| c.program == "nmcli"));
        let r = RecordingRunner::new(|_| Output::fail(10, "Error: Device 'yip0' not found."));
        assert!(apply(&r, &cfg()).is_err());
    }
}
