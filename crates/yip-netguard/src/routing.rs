//! Policy routing for the kill switch, as `ip` argument lists.
//!
//! The kill switch installs none of this now: arming and disarming only
//! remove the rules and routes an earlier version installed
//! ([`rule_delete`], [`route_deletes`]). The `unreachable` default below made
//! yipd's own sends to peers off the local subnet fail with "No route to
//! host" before nft saw them. The builders stay for exit-node mode, which
//! needs yipd to mark its own sockets first (femboyisp/yip#573); that mode
//! will also need `net.ipv4.conf.*.src_valid_mark=1` and a connection mark
//! for replies, or strict reverse-path filtering drops them.
//!
//! What an earlier version installed, per address family:
//! * `ip rule add table main suppress_prefixlength 0 priority P`: specific
//!   routes in `main` (the LAN, the mesh prefix on the tunnel) still apply,
//!   but its default route does not.
//! * `ip rule add not fwmark M table T priority P+1`: everything that the
//!   `mark_underlay` chain did not mark goes to table `T`.
//! * Table `T` holds `unreachable default` at the worst metric, plus
//!   `default dev <tunnel>` in exit-node mode. When yipd exits and its tunnel
//!   disappears, the kernel drops that route but the `unreachable` one
//!   stays, so traffic fails fast instead of falling back to `main`.
//!
//! Marked underlay packets skip rule P+1 and reach the physical uplink
//! through `main`, so they never loop into the tunnel.

use crate::nft::KillSwitchConfig;

/// Metric for the fallback `unreachable default` route (worse than any real one).
pub const UNREACHABLE_METRIC: u32 = 4_278_198_272;

/// An address family flag for `ip`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// IPv4 (`-4`).
    V4,
    /// IPv6 (`-6`).
    V6,
}

impl Family {
    /// The `ip` flag.
    pub fn flag(self) -> &'static str {
        match self {
            Self::V4 => "-4",
            Self::V6 => "-6",
        }
    }
}

fn v(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_string()).collect()
}

/// The two rule priorities the kill switch owns.
pub fn priorities(cfg: &KillSwitchConfig) -> [u32; 2] {
    [cfg.rule_priority, cfg.rule_priority + 1]
}

/// `ip` argument lists that delete our two rules, matched on the full rule
/// (priority, selector and table), never on priority alone. Run each until
/// it fails, to remove duplicates left by older runs.
pub fn rule_delete(cfg: &KillSwitchConfig, fam: Family) -> Vec<Vec<String>> {
    let [p_suppress, p_mark] = priorities(cfg);
    vec![
        v(&[
            fam.flag(),
            "rule",
            "del",
            "priority",
            &p_suppress.to_string(),
            "table",
            "main",
            "suppress_prefixlength",
            "0",
        ]),
        v(&[
            fam.flag(),
            "rule",
            "del",
            "priority",
            &p_mark.to_string(),
            "not",
            "fwmark",
            &format!("{:#x}", cfg.fwmark),
            "table",
            &cfg.route_table.to_string(),
        ]),
    ]
}

/// `ip` argument lists that install the routes and rules for one family.
/// Run [`rule_delete`] first so the rules are not duplicated.
pub fn arm_commands(cfg: &KillSwitchConfig, fam: Family) -> Vec<Vec<String>> {
    let table = cfg.route_table.to_string();
    let [p_suppress, p_mark] = priorities(cfg);
    vec![
        v(&[
            fam.flag(),
            "route",
            "replace",
            "unreachable",
            "default",
            "table",
            &table,
            "metric",
            &UNREACHABLE_METRIC.to_string(),
        ]),
        v(&[
            fam.flag(),
            "rule",
            "add",
            "table",
            "main",
            "suppress_prefixlength",
            "0",
            "priority",
            &p_suppress.to_string(),
        ]),
        v(&[
            fam.flag(),
            "rule",
            "add",
            "not",
            "fwmark",
            &format!("{:#x}", cfg.fwmark),
            "table",
            &table,
            "priority",
            &p_mark.to_string(),
        ]),
    ]
}

/// The exit-node default route through the tunnel for one family. It only
/// succeeds while the tunnel interface exists.
pub fn exit_route(cfg: &KillSwitchConfig, fam: Family) -> Vec<String> {
    v(&[
        fam.flag(),
        "route",
        "replace",
        "default",
        "dev",
        &cfg.tunnel_ifname,
        "table",
        &cfg.route_table.to_string(),
    ])
}

/// `ip` argument lists that delete the routes the kill switch added to its
/// table (and nothing else, in case another tool shares the table number).
pub fn route_deletes(cfg: &KillSwitchConfig, fam: Family) -> Vec<Vec<String>> {
    let table = cfg.route_table.to_string();
    vec![
        v(&[
            fam.flag(),
            "route",
            "del",
            "unreachable",
            "default",
            "table",
            &table,
            "metric",
            &UNREACHABLE_METRIC.to_string(),
        ]),
        v(&[
            fam.flag(),
            "route",
            "del",
            "default",
            "dev",
            &cfg.tunnel_ifname,
            "table",
            &table,
        ]),
    ]
}

/// Lists the kill-switch table for one family.
pub fn route_show(cfg: &KillSwitchConfig, fam: Family) -> Vec<String> {
    v(&[
        fam.flag(),
        "route",
        "show",
        "table",
        &cfg.route_table.to_string(),
    ])
}

/// Whether `ip route show table T` output has the exit route via `tunnel`.
pub fn has_exit_route(show_output: &str, tunnel: &str) -> bool {
    show_output.lines().any(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        w.first() == Some(&"default") && w.windows(2).any(|p| p == ["dev", tunnel])
    })
}

/// Lists the routes through the tunnel for one family, in every table
/// (yipd or a policy-routing setup may not use `main`).
pub fn tunnel_routes(fam: Family, tunnel: &str) -> Vec<String> {
    v(&[fam.flag(), "route", "show", "table", "all", "dev", tunnel])
}

/// Route types `ip route` prints before the prefix.
const ROUTE_TYPES: &[&str] = &[
    "unicast",
    "local",
    "broadcast",
    "anycast",
    "multicast",
    "unreachable",
    "blackhole",
    "prohibit",
    "throw",
    "nat",
];

/// The prefixes in `ip route show table all dev TUN` output (the first
/// word of each line, or the second after a route type), skipping the
/// default route, link-local and multicast, and anything that does not
/// parse. Each comes with whether it was a typed route (`local`,
/// `broadcast`, `anycast`, ...; `unicast` counts as plain), which is never
/// proof that the mesh routes are there.
pub fn parse_tunnel_routes(show_output: &str) -> Vec<(crate::nft::MeshPrefix, bool)> {
    let mut out: Vec<(crate::nft::MeshPrefix, bool)> = show_output
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let first = words.next()?;
            // A typed route (`local 10.42.0.7 ...`) has its prefix second;
            // skipping it would let that prefix out of the tunnel.
            let (word, typed) = if ROUTE_TYPES.contains(&first) {
                (words.next()?, first != "unicast")
            } else {
                (first, false)
            };
            Some((word.parse().ok()?, typed))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// [`parse_tunnel_routes`] without the type.
pub fn parse_tunnel_prefixes(show_output: &str) -> Vec<crate::nft::MeshPrefix> {
    let mut out: Vec<_> = parse_tunnel_routes(show_output)
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    out.dedup();
    out
}

/// Lists rules for one family, to check which of ours are installed.
pub fn rule_show(fam: Family) -> Vec<String> {
    v(&[fam.flag(), "rule", "show"])
}

/// The two rules as `ip rule show` prints them (after `PRIORITY:`).
pub fn expected_rules(cfg: &KillSwitchConfig) -> [(u32, Vec<String>); 2] {
    let [p_suppress, p_mark] = priorities(cfg);
    [
        (
            p_suppress,
            v(&[
                "from",
                "all",
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ]),
        ),
        (
            p_mark,
            // iproute2 prints `not` first: `not from all fwmark 0x7969 ...`.
            v(&[
                "not",
                "from",
                "all",
                "fwmark",
                &format!("{:#x}", cfg.fwmark),
                "lookup",
                &cfg.route_table.to_string(),
            ]),
        ),
    ]
}

/// Whether `ip rule show` output has exactly the rule `words` at
/// `priority`: the whole rule (selector and table), not just something at
/// that priority. A trailing `proto NAME`, which newer iproute2 prints, is
/// ignored.
pub fn has_rule(show_output: &str, priority: u32, words: &[String]) -> bool {
    let prefix = format!("{priority}:");
    show_output.lines().any(|l| {
        let Some(rest) = l.trim_start().strip_prefix(&prefix) else {
            return false;
        };
        let mut got: Vec<&str> = rest.split_whitespace().collect();
        if got.len() >= 2 && got[got.len() - 2] == "proto" {
            got.truncate(got.len() - 2);
        }
        got == words
    })
}

/// Whether both kill-switch rules are installed, as [`has_rule`] checks.
pub fn has_rules(show_output: &str, cfg: &KillSwitchConfig) -> bool {
    expected_rules(cfg)
        .iter()
        .all(|(p, words)| has_rule(show_output, *p, words))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn join(c: &[String]) -> String {
        c.join(" ")
    }

    #[test]
    fn arm_commands_v4() {
        let cfg = KillSwitchConfig::new("yip0");
        let cmds: Vec<String> = arm_commands(&cfg, Family::V4)
            .iter()
            .map(|c| join(c))
            .collect();
        assert_eq!(
            cmds,
            vec![
                "-4 route replace unreachable default table 31081 metric 4278198272",
                "-4 rule add table main suppress_prefixlength 0 priority 31080",
                "-4 rule add not fwmark 0x7969 table 31081 priority 31081",
            ]
        );
    }

    #[test]
    fn delete_exit_and_flush_v6() {
        let cfg = KillSwitchConfig {
            route_table: 100,
            rule_priority: 200,
            ..KillSwitchConfig::new("yip1")
        };
        let del: Vec<String> = rule_delete(&cfg, Family::V6)
            .iter()
            .map(|c| join(c))
            .collect();
        assert_eq!(
            del,
            vec![
                "-6 rule del priority 200 table main suppress_prefixlength 0",
                "-6 rule del priority 201 not fwmark 0x7969 table 100"
            ]
        );
        assert_eq!(
            join(&exit_route(&cfg, Family::V6)),
            "-6 route replace default dev yip1 table 100"
        );
        let dels: Vec<String> = route_deletes(&cfg, Family::V6)
            .iter()
            .map(|c| join(c))
            .collect();
        assert_eq!(
            dels,
            vec![
                "-6 route del unreachable default table 100 metric 4278198272",
                "-6 route del default dev yip1 table 100"
            ]
        );
        assert_eq!(
            join(&route_show(&cfg, Family::V6)),
            "-6 route show table 100"
        );
        assert_eq!(join(&rule_show(Family::V6)), "-6 rule show");
    }

    #[test]
    fn exit_route_detection() {
        let out = "default dev yip0 scope link \nunreachable default metric 4278198272 \n";
        assert!(has_exit_route(out, "yip0"));
        assert!(!has_exit_route(out, "yip1"));
        assert!(!has_exit_route(
            "unreachable default metric 4278198272\n",
            "yip0"
        ));
        assert!(!has_exit_route("10.0.0.0/8 dev yip0\n", "yip0"));
    }

    #[test]
    fn tunnel_prefixes_from_ip_route_show() {
        let out = "default dev yip0 scope link\n10.42.0.0/16 proto kernel scope link src 10.42.0.7\nfe80::/64 proto kernel metric 256\nfd7a::/48 proto kernel metric 256\nmulticast ff00::/8 table local\n10.42.0.0/16 metric 5\nunicast 10.43.0.0/16 table 7\nlocal 10.42.0.7 table local proto kernel scope host src 10.42.0.7\nbroadcast 10.42.255.255 table local\n";
        let got: Vec<String> = parse_tunnel_prefixes(out)
            .iter()
            .map(|p| p.to_string())
            .collect();
        assert_eq!(
            got,
            vec![
                "10.42.0.0/16",
                "10.42.0.7/32",
                "10.42.255.255/32",
                "10.43.0.0/16",
                "fd7a::/48"
            ]
        );
    }

    #[test]
    fn has_rule_parses_ip_rule_show() {
        let out = "0:\tfrom all lookup local\n31080:\tfrom all lookup main suppress_prefixlength 0\n31081:\tnot from all fwmark 0x7969 lookup 31081\n32766:\tfrom all lookup main\n";
        let cfg = KillSwitchConfig::new("yip0");
        let [(p1, w1), (p2, w2)] = expected_rules(&cfg);
        assert!(has_rule(out, p1, &w1));
        assert!(has_rule(out, p2, &w2));
        assert!(has_rules(out, &cfg));
        assert!(!has_rule(out, 3108, &w1));
        // Something else at our priority is not our rule.
        let other =
            "31080:\tfrom all lookup main\n31081:\tnot from all fwmark 0x7969 lookup 31081\n";
        assert!(!has_rules(other, &cfg));
        let other_mark = "31080:\tfrom all lookup main suppress_prefixlength 0\n31081:\tnot from all fwmark 0x1 lookup 31081\n";
        assert!(!has_rules(other_mark, &cfg));
        // Newer iproute2 adds the protocol.
        let proto = "31080:\tfrom all lookup main suppress_prefixlength 0 proto boot\n31081:\tnot from all fwmark 0x7969 lookup 31081 proto boot\n";
        assert!(has_rules(proto, &cfg));
    }
}
