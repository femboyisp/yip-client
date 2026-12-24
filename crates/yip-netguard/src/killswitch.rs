//! Arming, disarming, inspecting and watching the kill switch.
//!
//! Arming applies the nftables table first (blocking starts at once), then
//! the policy routing. Disarming removes the routing first and the table
//! last, so nothing leaks in between. Both are idempotent: arming replaces
//! the table in one transaction and deletes our `ip rule`s (matched on the
//! full rule) before adding them, and disarming ignores what is already
//! gone. The status always comes from the kernel, so a restarted GUI sees
//! what is really installed.
//!
//! [`rearm_reason`] is the watcher's decision: the kill switch is re-armed
//! when its table or rules vanished (a firewall reload ran `flush ruleset`),
//! when yipd's tunnel came back without the exit route (yipd restarted), or
//! when yipd's cgroup changed (nft binds a cgroup when the rules load).

use crate::nft::{self, KillSwitchConfig, TABLE_FAMILY, TABLE_NAME};
use crate::routing::{self, Family};
use crate::runner::{args, CommandRunner};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Upper bound on duplicate rules removed per priority.
const MAX_RULE_DELETES: usize = 32;

/// Whether the kernel has IPv6 enabled.
pub fn ipv6_available() -> bool {
    Path::new("/proc/net/if_inet6").exists()
}

/// Filesystem roots the kill switch looks at (overridable in tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roots {
    /// The cgroup2 mount.
    pub cgroup: PathBuf,
    /// `/sys/class/net`.
    pub sys_net: PathBuf,
}

impl Default for Roots {
    fn default() -> Self {
        Self {
            cgroup: PathBuf::from(nft::CGROUP2_ROOT),
            sys_net: PathBuf::from("/sys/class/net"),
        }
    }
}

impl Roots {
    /// The cgroup's id (its directory inode, which is what nft binds to),
    /// or `None` when it does not exist.
    pub fn cgroup_id(&self, cgroup: Option<&str>) -> Option<u64> {
        let path = self.cgroup.join(cgroup?);
        let meta = std::fs::metadata(path).ok().filter(|m| m.is_dir())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(meta.ino())
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            Some(0)
        }
    }

    /// Whether the interface exists.
    pub fn link_exists(&self, ifname: &str) -> bool {
        crate::validate::ifname(ifname).is_ok() && self.sys_net.join(ifname).exists()
    }
}

/// What one look at the tunnel's routes found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MeshRead {
    /// Every prefix routed into the tunnel, typed routes included (all of
    /// them are kept in the tunnel).
    pub prefixes: Vec<crate::nft::MeshPrefix>,
    /// The IPv4 mesh routes were really seen: the link is up, the IPv4
    /// query succeeded, and at least one plain IPv4 route (not local,
    /// broadcast, anycast or another typed route) came back.
    pub known4: bool,
    /// The same for IPv6 (always true when this kill switch does not
    /// manage IPv6: the host has none).
    pub known6: bool,
}

/// `previous ∪ read`, sorted: the blocked mesh set only grows while the
/// kill switch stays armed for the same tunnel.
fn grown(
    previous: &[crate::nft::MeshPrefix],
    read: &[crate::nft::MeshPrefix],
) -> Vec<crate::nft::MeshPrefix> {
    let mut out: Vec<_> = previous.iter().chain(read).copied().collect();
    out.sort();
    out.dedup();
    out
}

/// The warnings while a family's LAN exceptions are held back.
pub fn lan_hold_warnings(cfg: &KillSwitchConfig, known4: bool, known6: bool) -> Vec<String> {
    let mut out = Vec::new();
    if !(cfg.allow_lan || cfg.allow_forward) {
        return out;
    }
    let tun = &cfg.tunnel_ifname;
    if !known6 {
        out.push(format!(
            "no IPv6 mesh route is on {tun} yet, so the IPv6 local-network exception is held \
             back; the watch service opens it once the tunnel is up with its routes"
        ));
    }
    if !known4 {
        out.push(format!(
            "no IPv4 mesh route is on {tun} yet (an IPv4 mesh address, subnet or controller \
             route), so the IPv4 local-network exception is held back; the watch service \
             opens it when one appears. yipd does not report whether this mesh uses IPv4 at \
             all, so on an IPv6-only mesh it stays closed: to reach IPv4 devices on the local \
             network meanwhile, disarm the kill switch"
        ));
    }
    out
}

/// What is persisted for an armed kill switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmedState {
    /// The applied configuration.
    pub config: KillSwitchConfig,
    /// The id of yipd's cgroup when the rules were loaded, if it existed.
    #[serde(default)]
    pub cgroup_id: Option<u64>,
    /// The prefixes routed into the tunnel when the rules were loaded; they
    /// are kept from leaving through any other interface.
    #[serde(default)]
    pub mesh: Vec<crate::nft::MeshPrefix>,
    /// The IPv4 mesh routes have been seen since the last explicit arm (see
    /// [`MeshRead::known4`]); until then the IPv4 LAN exceptions are held
    /// back.
    #[serde(default)]
    pub mesh4_known: bool,
    /// The same for IPv6.
    #[serde(default)]
    pub mesh6_known: bool,
    /// Saved before arming and not applied yet (arming failed): the kernel
    /// may still have the previous settings. The watcher retries.
    #[serde(default)]
    pub pending: bool,
}

/// What the kernel currently has installed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchStatus {
    /// The `inet yip_killswitch` table exists.
    pub nft_table: bool,
    /// Both `ip rule`s exist, whole, for every family in use.
    pub ip_rules: bool,
    /// Both IPv6 `ip rule`s exist (`None` without IPv6).
    #[serde(default)]
    pub ip6_rules: Option<bool>,
    /// The exit route through the tunnel exists (exit-node mode only).
    #[serde(default)]
    pub exit_route: Option<bool>,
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

/// What arming did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmReport {
    /// What was applied (validated and normalised), for the state file.
    pub state: Option<ArmedState>,
    /// Whether yipd's sockets are matched by cgroup (else only the static
    /// underlay set applies).
    pub cgroup_matched: bool,
    /// Non-fatal problems, such as the tunnel not being up yet in exit-node mode.
    pub warnings: Vec<String>,
}

/// The kernel state the watcher compares against the armed state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observed {
    /// The kill switch's kernel status.
    pub status: KillSwitchStatus,
    /// The tunnel interface exists.
    pub tunnel_up: bool,
    /// yipd's cgroup id now.
    pub cgroup_id: Option<u64>,
    /// What the tunnel's routes show now.
    pub mesh: MeshRead,
}

/// Why the armed kill switch must be re-applied, or `None` when the kernel
/// still matches it.
pub fn rearm_reason(armed: &ArmedState, now: &Observed) -> Option<String> {
    if armed.pending {
        return Some("the saved settings are not applied yet".into());
    }
    if !now.status.nft_table {
        return Some("the nftables table is gone (firewall reload?)".into());
    }
    if !now.status.ip_rules {
        return Some("the policy routing rules are gone".into());
    }
    if armed.config.exit_node && now.tunnel_up && now.status.exit_route == Some(false) {
        return Some(format!(
            "{} is back without the exit route (yipd restarted)",
            armed.config.tunnel_ifname
        ));
    }
    if armed.config.yipd_cgroup.is_some() && now.cgroup_id != armed.cgroup_id {
        return Some("yipd's cgroup changed (yipd started or restarted)".into());
    }
    // The blocked set only grows, and "known" only turns true: each re-arm
    // makes both hold, so this cannot loop.
    if now.mesh.prefixes.iter().any(|p| !armed.mesh.contains(p)) {
        return Some(format!("new routes into {}", armed.config.tunnel_ifname));
    }
    if (now.mesh.known4 && !armed.mesh4_known) || (now.mesh.known6 && !armed.mesh6_known) {
        return Some(format!(
            "the mesh routes into {} are up",
            armed.config.tunnel_ifname
        ));
    }
    None
}

/// Applies the kill switch with a [`CommandRunner`].
#[derive(Debug)]
pub struct KillSwitch<'a, R: CommandRunner + ?Sized> {
    runner: &'a R,
    ipv6: bool,
    roots: Roots,
}

impl<'a, R: CommandRunner + ?Sized> KillSwitch<'a, R> {
    /// A kill switch driven by `runner`; `ipv6` adds the IPv6 rules.
    pub fn new(runner: &'a R, ipv6: bool) -> Self {
        Self::with_roots(runner, ipv6, Roots::default())
    }

    /// Like [`KillSwitch::new`], with explicit filesystem roots.
    pub fn with_roots(runner: &'a R, ipv6: bool, roots: Roots) -> Self {
        Self {
            runner,
            ipv6,
            roots,
        }
    }

    fn families(&self) -> Vec<Family> {
        if self.ipv6 {
            vec![Family::V4, Family::V6]
        } else {
            vec![Family::V4]
        }
    }

    /// Installs the kill switch from scratch: the mesh set is what the
    /// tunnel's routes show now, and each family's LAN exceptions wait
    /// until its routes have been seen.
    pub fn arm(&self, cfg: &KillSwitchConfig) -> Result<ArmReport> {
        self.arm_keeping(cfg, &[], (false, false))
    }

    /// [`Self::arm`] keeping `previous` (the saved set, same tunnel): the
    /// mesh set is `previous ∪ now`, and a family in `known` (IPv4, IPv6)
    /// stays open. Nothing that could not be read ever shrinks the set or
    /// opens the LAN.
    pub fn arm_keeping(
        &self,
        cfg: &KillSwitchConfig,
        previous: &[crate::nft::MeshPrefix],
        known: (bool, bool),
    ) -> Result<ArmReport> {
        let cfg = cfg.validated()?;
        let cgroup_id = self.roots.cgroup_id(cfg.yipd_cgroup.as_deref());
        let cgroup_matched = cgroup_id.is_some() && !cfg.yipd_ports.is_empty();
        let read = self.mesh_read(&cfg)?;
        let mesh = grown(previous, &read.prefixes);
        let mesh4_known = known.0 || read.known4;
        let mesh6_known = known.1 || read.known6;
        let hold = nft::LanHold {
            v4: !mesh4_known,
            v6: !mesh6_known,
        };
        self.runner.run_checked(
            "nft",
            &args(&["-f", "-"]),
            Some(&nft::arm_script_with(
                &cfg,
                cgroup_id.is_some(),
                &mesh,
                hold,
            )),
        )?;
        let mut warnings = Vec::new();
        warnings.extend(lan_hold_warnings(&cfg, mesh4_known, mesh6_known));
        if !cgroup_matched && cfg.underlay.is_empty() {
            warnings.push(
                "yipd's cgroup is not there and no underlay endpoints are known: yipd cannot reach its peers until the kill switch is re-armed".into(),
            );
        } else if !cgroup_matched && cfg.yipd_cgroup.is_some() {
            warnings.push(
                "yipd's cgroup is not there yet; only the static underlay endpoints are allowed until it appears".into(),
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
            state: Some(ArmedState {
                config: cfg,
                cgroup_id,
                mesh,
                mesh4_known,
                mesh6_known,
                pending: false,
            }),
            cgroup_matched,
            warnings,
        })
    }

    /// The tunnel's routes now, in every table and family. A family this
    /// kill switch does not manage (IPv6 when it is off) is not asked.
    pub fn mesh_read(&self, cfg: &KillSwitchConfig) -> Result<MeshRead> {
        if !self.roots.link_exists(&cfg.tunnel_ifname) {
            return Ok(MeshRead::default());
        }
        let mut read = MeshRead {
            known6: !self.ipv6,
            ..MeshRead::default()
        };
        for fam in self.families() {
            let r =
                self.runner
                    .run("ip", &routing::tunnel_routes(fam, &cfg.tunnel_ifname), None)?;
            if !r.success() {
                continue;
            }
            let v4 = matches!(fam, Family::V4);
            let mut plain = false;
            for (p, typed) in routing::parse_tunnel_routes(&r.stdout) {
                if p.addr.is_ipv4() != v4 {
                    continue;
                }
                plain |= !typed;
                read.prefixes.push(p);
            }
            if v4 {
                read.known4 = plain;
            } else {
                read.known6 = plain;
            }
        }
        read.prefixes.sort();
        read.prefixes.dedup();
        Ok(read)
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
            // Only our own routes; a missing one is fine.
            for cmd in routing::route_deletes(cfg, fam) {
                let _ = self.runner.run("ip", &cmd, None)?;
            }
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
        let rules_ok = |fam: Family| -> Result<bool> {
            let out = self.runner.run("ip", &routing::rule_show(fam), None)?;
            Ok(out.success() && routing::has_rules(&out.stdout, cfg))
        };
        let ip4_rules = rules_ok(Family::V4)?;
        let ip6_rules = if self.ipv6 {
            Some(rules_ok(Family::V6)?)
        } else {
            None
        };
        let ip_rules = ip4_rules && ip6_rules.unwrap_or(true);
        let exit_route = if cfg.exit_node {
            let r = self
                .runner
                .run("ip", &routing::route_show(cfg, Family::V4), None)?;
            Some(r.success() && routing::has_exit_route(&r.stdout, &cfg.tunnel_ifname))
        } else {
            None
        };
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
            ip6_rules,
            exit_route,
            blocked_packets,
        })
    }

    /// The kernel state the watcher compares against `armed`.
    pub fn observe(&self, armed: &ArmedState) -> Result<Observed> {
        Ok(Observed {
            status: self.status(&armed.config)?,
            tunnel_up: self.roots.link_exists(&armed.config.tunnel_ifname),
            cgroup_id: self.roots.cgroup_id(armed.config.yipd_cgroup.as_deref()),
            mesh: self.mesh_read(&armed.config)?,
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

    /// Roots in a temp dir, optionally with yipd's cgroup and the tunnel.
    fn roots(cgroup: bool, tunnel: bool) -> (tempfile::TempDir, Roots) {
        let dir = tempfile::tempdir().unwrap();
        let r = Roots {
            cgroup: dir.path().join("cg"),
            sys_net: dir.path().join("net"),
        };
        std::fs::create_dir_all(&r.sys_net).unwrap();
        if cgroup {
            std::fs::create_dir_all(r.cgroup.join(nft::DEFAULT_YIPD_CGROUP)).unwrap();
        }
        if tunnel {
            std::fs::create_dir_all(r.sys_net.join("yip0")).unwrap();
        }
        (dir, r)
    }

    /// `ip rule del` succeeds `dupes` times per (rule, family), then fails
    /// like the kernel does once nothing matches.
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
        let (_d, roots) = roots(false, false);
        let report = KillSwitch::with_roots(&r, true, roots).arm(&cfg()).unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert!(!report.cgroup_matched);
        let calls = r.calls();
        assert_eq!(calls[0].line(), "nft -f -");
        let script = calls[0].stdin.as_deref().unwrap();
        assert!(script.contains("192.0.2.10 . 4500"));
        assert!(!script.contains("cgroupv2"));
        let lines = r.lines();
        let v4_mark = lines
            .iter()
            .position(|l| l == "ip -4 rule add not fwmark 0x7969 table 31081 priority 31081")
            .unwrap();
        let v4_del = lines
            .iter()
            .position(|l| l == "ip -4 rule del priority 31081 not fwmark 0x7969 table 31081")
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
    fn arm_matches_yipd_cgroup_when_present() {
        let r = runner_with_dupes(0);
        let (_d, roots) = roots(true, false);
        let c = KillSwitchConfig {
            underlay: vec![],
            yipd_cgroup: Some(nft::DEFAULT_YIPD_CGROUP.into()),
            yipd_ports: vec![443],
            ..cfg()
        };
        let report = KillSwitch::with_roots(&r, false, roots.clone())
            .arm(&c)
            .unwrap();
        assert!(report.cgroup_matched);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        let state = report.state.unwrap();
        assert_eq!(
            state.cgroup_id,
            roots.cgroup_id(Some(nft::DEFAULT_YIPD_CGROUP))
        );
        assert!(state.cgroup_id.is_some());
        assert!(r.calls()[0]
            .stdin
            .as_deref()
            .unwrap()
            .contains("socket cgroupv2 level 2 \"system.slice/yipd.service\" meta l4proto { tcp, udp } th sport { 443 } accept"));
    }

    #[test]
    fn arm_warns_without_cgroup_or_underlay() {
        let r = runner_with_dupes(0);
        let (_d, roots) = roots(false, false);
        let ks = KillSwitch::with_roots(&r, false, roots);
        let report = ks.arm(&KillSwitchConfig::new("yip0")).unwrap();
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("no underlay endpoints"));
        let report = ks
            .arm(&KillSwitchConfig {
                yipd_cgroup: Some(nft::DEFAULT_YIPD_CGROUP.into()),
                ..cfg()
            })
            .unwrap();
        assert!(report.warnings[0].contains("cgroup is not there yet"));
    }

    #[test]
    fn arm_removes_duplicate_rules_and_is_idempotent() {
        let r = runner_with_dupes(3);
        let (_d, roots) = roots(false, false);
        let ks = KillSwitch::with_roots(&r, true, roots);
        ks.arm(&cfg()).unwrap();
        ks.arm(&cfg()).unwrap();
        let dels = r.lines().iter().filter(|l| l.contains("rule del")).count();
        // 3 duplicates x 4 (rule, family) succeed, plus one failing probe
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
        let (_d, roots) = roots(false, false);
        let report = KillSwitch::with_roots(&r, false, roots).arm(&c).unwrap();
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
        let (_d, roots) = roots(false, true);
        let report = KillSwitch::with_roots(&r, false, roots).arm(&c).unwrap();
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
    fn disarm_removes_only_our_routes_then_the_table() {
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
        assert!(lines.contains(
            &"ip -4 route del unreachable default table 31081 metric 4278198272".to_string()
        ));
        assert!(lines.contains(&"ip -6 route del default dev yip0 table 31081".to_string()));
        assert!(!lines.iter().any(|l| l.contains("flush")));
        assert!(!lines.iter().any(|l| l.ends_with("rule del priority 31080")));
    }

    #[test]
    fn status_reads_kernel_state() {
        let r = RecordingRunner::new(|inv| {
            match inv.line().as_str() {
            "nft list table inet yip_killswitch" => Output::ok("table inet yip_killswitch {}"),
            "ip -4 rule show" => Output::ok(
                "31080:\tfrom all lookup main suppress_prefixlength 0\n31081:\tnot from all fwmark 0x7969 lookup 31081\n",
            ),
            "ip -4 route show table 31081" => Output::ok("unreachable default metric 4278198272\n"),
            l if l.starts_with("nft list counter") => Output::ok(
                "table inet yip_killswitch {\n\tcounter blocked_output {\n\t\tpackets 42 bytes 2520\n\t}\n}\n",
            ),
            _ => Output::fail(1, ""),
        }
        });
        let st = KillSwitch::new(&r, false).status(&cfg()).unwrap();
        assert!(st.armed());
        assert!(st.ip_rules);
        assert_eq!(st.exit_route, None);
        assert_eq!(st.blocked_packets, Some(42));
        let exit = KillSwitchConfig {
            exit_node: true,
            ..cfg()
        };
        let st = KillSwitch::new(&r, false).status(&exit).unwrap();
        assert_eq!(st.exit_route, Some(false));

        let r = RecordingRunner::new(|_| Output::fail(1, "No such file or directory"));
        let st = KillSwitch::new(&r, false).status(&cfg()).unwrap();
        assert_eq!(st, KillSwitchStatus::default());
        assert!(!st.armed());
    }

    fn healthy() -> Observed {
        Observed {
            status: KillSwitchStatus {
                nft_table: true,
                ip_rules: true,
                ip6_rules: None,
                exit_route: Some(true),
                blocked_packets: Some(0),
            },
            tunnel_up: true,
            cgroup_id: Some(7),
            mesh: MeshRead::default(),
        }
    }

    #[test]
    fn rearm_reasons() {
        let armed = ArmedState {
            config: KillSwitchConfig {
                exit_node: true,
                yipd_cgroup: Some(nft::DEFAULT_YIPD_CGROUP.into()),
                ..cfg()
            },
            cgroup_id: Some(7),
            mesh: Vec::new(),
            mesh4_known: false,
            mesh6_known: false,
            pending: false,
        };
        assert_eq!(rearm_reason(&armed, &healthy()), None);

        let mut o = healthy();
        o.status.nft_table = false;
        assert!(rearm_reason(&armed, &o)
            .unwrap()
            .contains("firewall reload"));

        let mut o = healthy();
        o.status.ip_rules = false;
        assert!(rearm_reason(&armed, &o).unwrap().contains("rules"));

        let mut o = healthy();
        o.status.exit_route = Some(false);
        assert!(rearm_reason(&armed, &o).unwrap().contains("exit route"));
        // Tunnel still down: nothing to route into yet, so no churn.
        o.tunnel_up = false;
        assert_eq!(rearm_reason(&armed, &o), None);

        let mut o = healthy();
        o.cgroup_id = Some(8);
        assert!(rearm_reason(&armed, &o).unwrap().contains("cgroup"));
        o.cgroup_id = None;
        assert!(rearm_reason(&armed, &o).unwrap().contains("cgroup"));

        // Without a cgroup configured, its id is ignored.
        let plain = ArmedState {
            config: cfg(),
            cgroup_id: None,
            mesh: Vec::new(),
            mesh4_known: false,
            mesh6_known: false,
            pending: false,
        };
        let mut o = healthy();
        o.cgroup_id = Some(99);
        o.status.exit_route = None;
        assert_eq!(rearm_reason(&plain, &o), None);
    }

    #[test]
    fn observe_reads_roots() {
        let r = RecordingRunner::new(|_| Output::fail(1, ""));
        let (_d, roots) = roots(true, true);
        let armed = ArmedState {
            config: KillSwitchConfig {
                yipd_cgroup: Some(nft::DEFAULT_YIPD_CGROUP.into()),
                ..cfg()
            },
            cgroup_id: None,
            mesh: Vec::new(),
            mesh4_known: false,
            mesh6_known: false,
            pending: false,
        };
        let o = KillSwitch::with_roots(&r, false, roots.clone())
            .observe(&armed)
            .unwrap();
        assert!(o.tunnel_up);
        assert!(o.cgroup_id.is_some());
        assert!(!roots.link_exists("bad name"));
        assert_eq!(roots.cgroup_id(None), None);
    }

    #[test]
    fn counter_parsing() {
        assert_eq!(parse_counter_packets("packets 7 bytes 9"), Some(7));
        assert_eq!(parse_counter_packets("packets x"), None);
        assert_eq!(parse_counter_packets(""), None);
    }
}
