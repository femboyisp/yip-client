//! Arming, disarming and inspecting the kill switch.
//!
//! Arming applies the nftables table first (blocking starts at once), then
//! the policy routing. Disarming removes the routing first and the table
//! last, so nothing leaks in between. Both are idempotent: arming replaces
//! the table in one transaction and deletes our `ip rule`s before adding
//! them, and disarming ignores what is already gone. The status always comes
//! from the kernel, so a restarted GUI sees what is really installed.

use crate::nft::{self, KillSwitchConfig, TABLE_FAMILY, TABLE_NAME};
use crate::routing::{self, Family};
use crate::runner::{args, CommandRunner};
use crate::Result;
use serde::{Deserialize, Serialize};

/// Upper bound on duplicate rules removed per priority.
const MAX_RULE_DELETES: usize = 32;

/// Whether the kernel has IPv6 enabled.
pub fn ipv6_available() -> bool {
    std::path::Path::new("/proc/net/if_inet6").exists()
}

/// What the kernel currently has installed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchStatus {
    /// The `inet yip_killswitch` table exists.
    pub nft_table: bool,
    /// Both IPv4 `ip rule`s exist.
    pub ip_rules: bool,
    /// Packets dropped by the output chain since arming, if readable.
    pub blocked_packets: Option<u64>,
}

impl KillSwitchStatus {
    /// The kill switch is armed when its table is installed; the table alone
    /// already blocks all non-tunnel egress.
    pub fn armed(&self) -> bool {
        self.nft_table
    }
}

/// What arming did beyond the mandatory steps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmReport {
    /// The configuration that was applied (validated and normalised).
    pub config: Option<KillSwitchConfig>,
    /// Non-fatal problems, such as the tunnel not being up yet in exit-node mode.
    pub warnings: Vec<String>,
}

/// Applies the kill switch with a [`CommandRunner`].
#[derive(Debug)]
pub struct KillSwitch<'a, R: CommandRunner + ?Sized> {
    runner: &'a R,
    ipv6: bool,
}

impl<'a, R: CommandRunner + ?Sized> KillSwitch<'a, R> {
    /// A kill switch driven by `runner`; `ipv6` adds the IPv6 rules.
    pub fn new(runner: &'a R, ipv6: bool) -> Self {
        Self { runner, ipv6 }
    }

    fn families(&self) -> Vec<Family> {
        if self.ipv6 {
            vec![Family::V4, Family::V6]
        } else {
            vec![Family::V4]
        }
    }

    /// Installs or replaces the kill switch.
    pub fn arm(&self, cfg: &KillSwitchConfig) -> Result<ArmReport> {
        let cfg = cfg.validated()?;
        self.runner
            .run_checked("nft", &args(&["-f", "-"]), Some(&nft::arm_script(&cfg)))?;
        let mut warnings = Vec::new();
        if cfg.underlay.is_empty() {
            warnings.push(
                "no underlay endpoints: yipd cannot reach its peers or rendezvous until the kill switch is re-armed with them".into(),
            );
        }
        for fam in self.families() {
            self.delete_rules(&cfg, fam)?;
            for cmd in routing::arm_commands(&cfg, fam) {
                self.runner.run_checked("ip", &cmd, None)?;
            }
            if cfg.exit_node {
                let out = self
                    .runner
                    .run("ip", &routing::exit_route(&cfg, fam), None)?;
                if !out.success() {
                    warnings.push(format!(
                        "{} exit route via {} not installed (is the tunnel up?): {}",
                        fam.flag(),
                        cfg.tunnel_ifname,
                        out.stderr.trim()
                    ));
                }
            }
        }
        Ok(ArmReport {
            config: Some(cfg),
            warnings,
        })
    }

    fn delete_rules(&self, cfg: &KillSwitchConfig, fam: Family) -> Result<()> {
        for cmd in routing::rule_delete(cfg, fam) {
            for _ in 0..MAX_RULE_DELETES {
                if !self.runner.run("ip", &cmd, None)?.success() {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Removes the kill switch. Safe to call when it is not armed.
    pub fn disarm(&self, cfg: &KillSwitchConfig) -> Result<()> {
        for fam in self.families() {
            self.delete_rules(cfg, fam)?;
            // An empty or missing table is fine.
            let _ = self
                .runner
                .run("ip", &routing::flush_table(cfg, fam), None)?;
        }
        self.runner
            .run_checked("nft", &args(&["-f", "-"]), Some(&nft::disarm_script()))?;
        Ok(())
    }

    /// Reads what is installed from the kernel.
    pub fn status(&self, cfg: &KillSwitchConfig) -> Result<KillSwitchStatus> {
        let table = self.runner.run(
            "nft",
            &args(&["list", "table", TABLE_FAMILY, TABLE_NAME]),
            None,
        )?;
        let rules = self
            .runner
            .run("ip", &routing::rule_show(Family::V4), None)?;
        let [p1, p2] = routing::priorities(cfg);
        let ip_rules = rules.success()
            && routing::has_rule(&rules.stdout, p1)
            && routing::has_rule(&rules.stdout, p2);
        let blocked_packets = if table.success() {
            let c = self.runner.run(
                "nft",
                &args(&[
                    "list",
                    "counter",
                    TABLE_FAMILY,
                    TABLE_NAME,
                    "blocked_output",
                ]),
                None,
            )?;
            if c.success() {
                parse_counter_packets(&c.stdout)
            } else {
                None
            }
        } else {
            None
        };
        Ok(KillSwitchStatus {
            nft_table: table.success(),
            ip_rules,
            blocked_packets,
        })
    }
}

/// Extracts `packets N` from `nft list counter` output.
pub fn parse_counter_packets(out: &str) -> Option<u64> {
    let mut words = out.split_whitespace();
    while let Some(w) = words.next() {
        if w == "packets" {
            return words.next().and_then(|n| n.parse().ok());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{Output, RecordingRunner};
    use crate::NetguardError;
    use std::sync::{Arc, Mutex};

    fn cfg() -> KillSwitchConfig {
        KillSwitchConfig {
            underlay: vec!["192.0.2.10:4500".parse().unwrap()],
            ..KillSwitchConfig::new("yip0")
        }
    }

    /// `ip rule del` succeeds `dupes` times per priority, then fails like the
    /// kernel does once nothing matches.
    fn runner_with_dupes(dupes: usize) -> RecordingRunner {
        let left = Arc::new(Mutex::new(dupes * 4));
        RecordingRunner::new(move |inv| {
            if inv.line().contains("rule del") {
                let mut n = left.lock().unwrap();
                if *n > 0 {
                    *n -= 1;
                    Output::ok("")
                } else {
                    Output::fail(2, "RTNETLINK answers: No such file or directory")
                }
            } else {
                Output::ok("")
            }
        })
    }

    #[test]
    fn arm_applies_table_then_rules_for_both_families() {
        let r = runner_with_dupes(0);
        let report = KillSwitch::new(&r, true).arm(&cfg()).unwrap();
        assert!(report.warnings.is_empty());
        let calls = r.calls();
        assert_eq!(calls[0].line(), "nft -f -");
        assert!(calls[0]
            .stdin
            .as_deref()
            .unwrap()
            .contains("192.0.2.10 . 4500"));
        let lines = r.lines();
        let v4_mark = lines
            .iter()
            .position(|l| l == "ip -4 rule add not fwmark 0x7969 table 31081 priority 31081")
            .unwrap();
        let v4_del = lines
            .iter()
            .position(|l| l == "ip -4 rule del priority 31081")
            .unwrap();
        assert!(v4_del < v4_mark, "old rules are deleted before adding");
        assert!(lines.contains(
            &"ip -6 rule add table main suppress_prefixlength 0 priority 31080".to_string()
        ));
        assert!(!lines
            .iter()
            .any(|l| l.contains("route replace default dev")));
    }

    #[test]
    fn arm_removes_duplicate_rules_and_is_idempotent() {
        let r = runner_with_dupes(3);
        let ks = KillSwitch::new(&r, true);
        ks.arm(&cfg()).unwrap();
        ks.arm(&cfg()).unwrap();
        let dels = r.lines().iter().filter(|l| l.contains("rule del")).count();
        // 3 duplicates x 4 (priority, family) succeed, plus one failing probe
        // each per arm (4 per arm).
        assert_eq!(dels, 12 + 4 + 4);
        let nft_scripts: Vec<String> = r
            .calls()
            .iter()
            .filter(|c| c.program == "nft")
            .map(|c| c.stdin.clone().unwrap())
            .collect();
        assert_eq!(nft_scripts.len(), 2);
        assert_eq!(nft_scripts[0], nft_scripts[1]);
    }

    #[test]
    fn arm_exit_node_warns_when_tunnel_missing() {
        let r = RecordingRunner::new(|inv| {
            let l = inv.line();
            if l.contains("default dev yip0") {
                Output::fail(2, "Cannot find device \"yip0\"")
            } else if l.contains("rule del") {
                Output::fail(2, "")
            } else {
                Output::ok("")
            }
        });
        let c = KillSwitchConfig {
            exit_node: true,
            ..cfg()
        };
        let report = KillSwitch::new(&r, false).arm(&c).unwrap();
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("Cannot find device"));
        assert!(!r.lines().iter().any(|l| l.starts_with("ip -6")));
    }

    #[test]
    fn arm_exit_node_installs_default_route() {
        let r = runner_with_dupes(0);
        let c = KillSwitchConfig {
            exit_node: true,
            ..cfg()
        };
        let report = KillSwitch::new(&r, false).arm(&c).unwrap();
        assert!(report.warnings.is_empty());
        assert!(r
            .lines()
            .contains(&"ip -4 route replace default dev yip0 table 31081".to_string()));
    }

    #[test]
    fn arm_fails_on_nft_error_or_bad_config() {
        let r = RecordingRunner::new(|inv| {
            if inv.program == "nft" {
                Output::fail(1, "Error: syntax error")
            } else {
                Output::ok("")
            }
        });
        let err = KillSwitch::new(&r, false).arm(&cfg()).unwrap_err();
        assert!(matches!(err, NetguardError::Command { .. }));
        assert_eq!(r.calls().len(), 1, "no routing after a failed table");

        let r = RecordingRunner::default();
        let bad = KillSwitchConfig::new("bad name");
        assert!(KillSwitch::new(&r, false).arm(&bad).is_err());
        assert!(r.calls().is_empty(), "nothing runs for invalid input");
    }

    #[test]
    fn disarm_removes_routing_before_table() {
        let r = runner_with_dupes(1);
        KillSwitch::new(&r, true).disarm(&cfg()).unwrap();
        let lines = r.lines();
        assert_eq!(lines.last().unwrap(), "nft -f -");
        assert!(r
            .calls()
            .last()
            .unwrap()
            .stdin
            .as_deref()
            .unwrap()
            .contains("delete table inet yip_killswitch"));
        assert!(lines.contains(&"ip -4 route flush table 31081".to_string()));
        assert!(lines.contains(&"ip -6 route flush table 31081".to_string()));
    }

    #[test]
    fn status_reads_kernel_state() {
        let r = RecordingRunner::new(|inv| {
            match inv.line().as_str() {
            "nft list table inet yip_killswitch" => Output::ok("table inet yip_killswitch {}"),
            "ip -4 rule show" => Output::ok(
                "31080:\tfrom all lookup main suppress_prefixlength 0\n31081:\tnot from all fwmark 0x7969 lookup 31081\n",
            ),
            l if l.starts_with("nft list counter") => Output::ok(
                "table inet yip_killswitch {\n\tcounter blocked_output {\n\t\tpackets 42 bytes 2520\n\t}\n}\n",
            ),
            _ => Output::fail(1, ""),
        }
        });
        let st = KillSwitch::new(&r, false).status(&cfg()).unwrap();
        assert!(st.armed());
        assert!(st.ip_rules);
        assert_eq!(st.blocked_packets, Some(42));

        let r = RecordingRunner::new(|_| Output::fail(1, "No such file or directory"));
        let st = KillSwitch::new(&r, false).status(&cfg()).unwrap();
        assert_eq!(st, KillSwitchStatus::default());
        assert!(!st.armed());
    }

    #[test]
    fn arm_without_underlay_warns() {
        let r = runner_with_dupes(0);
        let report = KillSwitch::new(&r, false)
            .arm(&KillSwitchConfig::new("yip0"))
            .unwrap();
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("no underlay"));
    }

    #[test]
    fn counter_parsing() {
        assert_eq!(parse_counter_packets("packets 7 bytes 9"), Some(7));
        assert_eq!(parse_counter_packets("packets x"), None);
        assert_eq!(parse_counter_packets(""), None);
    }
}
