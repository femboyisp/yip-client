//! The kill-switch commands with their locking and state handling, shared
//! by the helper's `arm`, `disarm`, `status`, `restore` and `watch`.
//!
//! * **One lock per command.** Every command takes the kill-switch lock
//!   ([`StateStore::lock_killswitch`]) and reads the saved state under it,
//!   and the watcher takes it for each pass (never across its sleep). So a
//!   disarm can no longer land between the watcher reading the state and
//!   re-arming it: one waits for the other, and the second sees what the
//!   first left.
//! * **Save, then arm.** Arming writes the state before it touches the
//!   kernel, so a crash in between leaves a state that says what may be
//!   installed. If a *fresh* arm fails, everything it may have installed is
//!   taken down and the state is cleared again. If a *re*-arm fails (the
//!   kill switch was already armed), the table and the state stay: taking
//!   them down would fail open.
//! * **A corrupt state file never silently means "off".** `arm` and
//!   `disarm` move it aside (`killswitch.json.corrupt-…`) and say so.
//!   `status` reports it as an error next to what the kernel has. `restore`
//!   and the watcher leave it in place (so `status` keeps reporting it) and
//!   keep a kill switch with the fallback settings in force: the file only
//!   exists while the kill switch is meant to be on.

use crate::killswitch::{self, ArmReport, ArmedState, KillSwitch, KillSwitchStatus};
use crate::nft::KillSwitchConfig;
use crate::runner::CommandRunner;
use crate::state::{Saved, StateLock, StateStore};
use crate::{NetguardError, Result};
use serde::{Deserialize, Serialize};

/// How long the watcher and `status` wait for the kill-switch lock.
pub const WATCH_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// What `disarm` did, beyond removing the kill switch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisarmReport {
    /// Problems the user should know about (an unreadable state file, a
    /// lock that could not be taken).
    pub warnings: Vec<String>,
}

/// `status`: what the kernel has, what is saved, and any error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    /// The kill-switch table is installed.
    pub armed: bool,
    /// The kernel state.
    pub status: KillSwitchStatus,
    /// The saved state, when it could be read.
    pub saved: Option<ArmedState>,
    /// The saved settings are not applied yet (arming them failed; the
    /// watch service retries): the kernel may still have the previous ones.
    pub pending: bool,
    /// Why the saved state cannot be trusted, if it cannot.
    pub error: Option<String>,
    /// What the kill switch holds back for now (a local-network exception
    /// waiting for the tunnel's routes).
    pub warnings: Vec<String>,
}

/// The kill-switch commands for one helper run.
pub struct Ops<'a, R: CommandRunner + ?Sized> {
    ks: &'a KillSwitch<'a, R>,
    store: &'a StateStore,
    augment: &'a dyn Fn(KillSwitchConfig) -> KillSwitchConfig,
    fallback: KillSwitchConfig,
}

impl<R: CommandRunner + ?Sized> std::fmt::Debug for Ops<'_, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ops")
            .field("store", &self.store)
            .field("fallback", &self.fallback)
            .finish_non_exhaustive()
    }
}

fn corrupt_notice(why: &str) -> String {
    format!(
        "the saved kill-switch state is unreadable ({why}); the kill switch is meant to be on, \
         so it is kept in force with yipd's default tunnel settings. Arm or disarm it to reset \
         the state"
    )
}

impl<'a, R: CommandRunner + ?Sized> Ops<'a, R> {
    /// `augment` adds yipd's own endpoints and cgroup to a configuration;
    /// `fallback` is used when nothing valid is saved (yipd's tunnel with
    /// default settings).
    pub fn new(
        ks: &'a KillSwitch<'a, R>,
        store: &'a StateStore,
        augment: &'a dyn Fn(KillSwitchConfig) -> KillSwitchConfig,
        fallback: KillSwitchConfig,
    ) -> Self {
        Self {
            ks,
            store,
            augment,
            fallback,
        }
    }

    /// Arms (or re-arms with a new configuration) the kill switch.
    pub fn arm(&self, cfg: KillSwitchConfig) -> Result<ArmReport> {
        let _lock = self.store.lock_killswitch()?;
        let mut notes = Vec::new();
        let was_armed = match self.store.killswitch_saved()? {
            Saved::Valid(_) => true,
            Saved::None => false,
            Saved::Corrupt(why) => {
                let to = self.store.quarantine_killswitch()?;
                notes.push(format!(
                    "the saved kill-switch state was unreadable ({why}); moved it to {}",
                    to.display()
                ));
                true
            }
        };
        let cfg = (self.augment)(cfg).validated()?;
        // An explicit arm starts the mesh set afresh from the tunnel's
        // routes, with the LAN exceptions held back until they are seen.
        // Pending until the kernel has it: status says so, and the watcher
        // retries while it is.
        self.store.save_killswitch(&ArmedState {
            config: cfg.clone(),
            cgroup_id: None,
            mesh: Vec::new(),
            mesh_known: false,
            pending: true,
        })?;
        match self.ks.arm(&cfg) {
            Ok(mut report) => {
                if let Some(st) = &report.state {
                    self.store.save_killswitch(st)?;
                }
                notes.append(&mut report.warnings);
                report.warnings = notes;
                Ok(report)
            }
            Err(e) if was_armed => Err(NetguardError::State(format!(
                "re-arming failed: {e}; the kill switch stays armed with its previous rules, \
                 the new settings are saved as pending, and the watch service retries them"
            ))),
            Err(e) => {
                // A fresh arm: take down whatever part got installed.
                let undo = self.ks.disarm(&cfg);
                let forget = self.store.clear_killswitch();
                match (undo, forget) {
                    (Ok(()), Ok(())) => Err(e),
                    (u, f) => Err(NetguardError::State(format!(
                        "arming failed: {e}; cleaning up also failed ({}), so the kill switch \
                         may be partly installed: run `yip-netguard killswitch disarm`",
                        [u.err(), f.err()]
                            .into_iter()
                            .flatten()
                            .map(|e| e.to_string())
                            .collect::<Vec<_>>()
                            .join("; ")
                    ))),
                }
            }
        }
    }

    /// Removes the kill switch. Never refuses because of the state: an
    /// unreadable file is moved aside and the fallback settings are used,
    /// and a lock that cannot be taken is reported, not fatal.
    pub fn disarm(&self) -> Result<DisarmReport> {
        let mut warnings = Vec::new();
        let _lock = match self.store.lock_killswitch() {
            Ok(l) => Some(l),
            Err(e) => {
                warnings.push(format!(
                    "could not take the kill-switch lock ({e}); disarming anyway"
                ));
                None
            }
        };
        let saved = match self.store.killswitch_saved() {
            Ok(Saved::Valid(st)) => Some(st),
            Ok(Saved::None) => None,
            Ok(Saved::Corrupt(why)) => {
                let moved = match self.store.quarantine_killswitch() {
                    Ok(to) => format!("moved it to {}", to.display()),
                    Err(e) => format!("could not move it aside: {e}"),
                };
                warnings.push(format!(
                    "the saved kill-switch state was unreadable ({why}); {moved}. Disarmed \
                     with the default settings: if the kill switch was armed with a custom \
                     --table or --priority, remove those `ip rule`s by hand"
                ));
                None
            }
            Err(e) => {
                warnings.push(format!(
                    "could not read the saved kill-switch state ({e}); disarming with the \
                     default settings"
                ));
                None
            }
        };
        let cfg = saved
            .as_ref()
            .map(|st| st.config.clone())
            .unwrap_or_else(|| self.fallback.clone());
        if let Err(e) = self.store.clear_killswitch() {
            warnings.push(format!("could not remove the saved state: {e}"));
        }
        if let Err(e) = self.ks.disarm(&cfg) {
            if let Some(st) = &saved {
                let _ = self.store.save_killswitch(st);
            }
            return Err(e);
        }
        Ok(DisarmReport { warnings })
    }

    /// What the kernel has installed, the saved state, and whether that
    /// state is readable.
    pub fn status(&self) -> Result<StatusReport> {
        let lock = self.store.lock_killswitch_within(WATCH_LOCK_WAIT);
        let (saved, mut error) = match self.store.killswitch_saved() {
            Ok(Saved::Valid(st)) => (Some(st), None),
            Ok(Saved::None) => (None, None),
            Ok(Saved::Corrupt(why)) => (None, Some(corrupt_notice(&why))),
            Err(e) => (
                None,
                Some(format!("cannot read the saved kill-switch state: {e}")),
            ),
        };
        if let Err(e) = lock {
            error.get_or_insert(format!("cannot take the kill-switch lock: {e}"));
        }
        let cfg = saved
            .as_ref()
            .map(|st| st.config.clone())
            .unwrap_or_else(|| self.fallback.clone());
        let status = self.ks.status(&cfg)?;
        let warnings = saved
            .as_ref()
            .and_then(|st| killswitch::lan_hold_warning(&st.config, st.mesh_known))
            .into_iter()
            .collect();
        Ok(StatusReport {
            warnings,
            armed: status.armed(),
            pending: saved.as_ref().is_some_and(|st| st.pending),
            status,
            saved,
            error,
        })
    }

    /// Re-applies the saved kill switch with yipd's current endpoints
    /// (boot, yipd upgrades). `Ok(None)` when it is not armed.
    pub fn restore(&self) -> Result<Option<ArmReport>> {
        let lock = self.store.lock_killswitch()?;
        match self.store.killswitch_saved()? {
            Saved::None => Ok(None),
            Saved::Valid(st) => self.rearm(&lock, &st, true).map(Some),
            Saved::Corrupt(why) => {
                let fallback = ArmedState {
                    config: self.fallback.clone(),
                    cgroup_id: None,
                    mesh: Vec::new(),
                    mesh_known: false,
                    pending: false,
                };
                let mut report = self.rearm(&lock, &fallback, false)?;
                report.warnings.insert(0, corrupt_notice(&why));
                Ok(Some(report))
            }
        }
    }

    /// Arms `armed`'s settings (with yipd's current endpoints) for a kill
    /// switch that is already meant to be on: its mesh set only grows and
    /// stays known (see [`KillSwitch::arm_keeping`]). Saves the result if
    /// `save`. A failure keeps whatever is installed and saved.
    fn rearm(&self, _proof: &StateLock, armed: &ArmedState, save: bool) -> Result<ArmReport> {
        let cfg = (self.augment)(armed.config.clone());
        let report = self.ks.arm_keeping(&cfg, &armed.mesh, armed.mesh_known)?;
        if save {
            if let Some(st) = &report.state {
                self.store.save_killswitch(st)?;
            }
        }
        Ok(report)
    }
}

/// The watcher's memory between passes.
#[derive(Debug, Default)]
pub struct Watcher {
    /// What the fallback arm installed while the state file is corrupt
    /// (it is not saved, so the file stays and `status` keeps saying so).
    fallback: Option<ArmedState>,
}

impl Watcher {
    /// One pass: re-arms the kill switch if the kernel no longer matches
    /// the saved state. Returns what to log.
    pub fn pass<R: CommandRunner + ?Sized>(&mut self, ops: &Ops<'_, R>) -> Vec<String> {
        let mut log = Vec::new();
        // A command that hangs while holding the lock must not stop the
        // watcher for long: skip this pass, try again on the next.
        let lock = match ops.store.lock_killswitch_within(WATCH_LOCK_WAIT) {
            Ok(l) => l,
            Err(e) => {
                log.push(format!("ALERT: cannot take the kill-switch lock: {e}"));
                return log;
            }
        };
        let (armed, save) = match ops.store.killswitch_saved() {
            Ok(Saved::None) => {
                self.fallback = None;
                return log;
            }
            Ok(Saved::Valid(st)) => {
                self.fallback = None;
                (st, true)
            }
            Ok(Saved::Corrupt(why)) => {
                if self.fallback.is_none() {
                    log.push(format!("ALERT: {}", corrupt_notice(&why)));
                }
                let st = self.fallback.clone().unwrap_or_else(|| ArmedState {
                    config: ops.fallback.clone(),
                    cgroup_id: None,
                    mesh: Vec::new(),
                    mesh_known: false,
                    pending: false,
                });
                (st, false)
            }
            Err(e) => {
                log.push(format!("ALERT: cannot read the saved state: {e}"));
                return log;
            }
        };
        let now = match ops.ks.observe(&armed) {
            Ok(now) => now,
            Err(e) => {
                log.push(format!("ALERT: cannot read the kill-switch state: {e}"));
                return log;
            }
        };
        // A fallback that was never armed by this watcher is armed now.
        let why = killswitch::rearm_reason(&armed, &now).or_else(|| {
            (!save && self.fallback.is_none()).then(|| "the state file is unreadable".into())
        });
        if let Some(why) = why {
            log.push(format!("re-arming the kill switch: {why}"));
            match ops.rearm(&lock, &armed, save) {
                Ok(report) => {
                    if !save {
                        self.fallback = report.state.clone();
                    }
                    log.extend(report.warnings.into_iter().map(|w| format!("warning: {w}")));
                }
                Err(e) => log.push(format!("ALERT: re-arming failed: {e}")),
            }
        }
        log
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::killswitch::Roots;
    use crate::nft::disarm_script;
    use crate::runner::{Invocation, Output};
    use std::sync::{Arc, Mutex};

    type Hook = Box<dyn Fn(&Invocation) + Send + Sync>;

    /// A thread-safe recording runner. `table` says whether `nft list
    /// table` finds the kill switch; `fail_ip` makes `ip rule add` fail;
    /// `hook` runs before each call is answered.
    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<Invocation>>,
        table: Mutex<bool>,
        fail_ip: std::sync::atomic::AtomicBool,
        /// What `ip -4 route show table all dev yip0` prints; `None`: it fails.
        routes: Mutex<Option<String>>,
        /// What `ip -6 route show table all dev yip0` prints; `None`: it fails.
        routes6: Mutex<Option<String>>,
        hook: Option<Hook>,
    }

    impl Fake {
        fn lines(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(Invocation::line)
                .collect()
        }

        fn nft_scripts(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter_map(|c| c.stdin.clone())
                .collect()
        }
    }

    impl CommandRunner for Fake {
        fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<Output> {
            let inv = Invocation {
                program: program.into(),
                args: args.to_vec(),
                stdin: stdin.map(str::to_string),
            };
            if let Some(h) = &self.hook {
                h(&inv);
            }
            self.calls.lock().unwrap().push(inv.clone());
            let line = inv.line();
            let mut table = self.table.lock().unwrap();
            Ok(if line == "nft -f -" {
                *table = !stdin
                    .unwrap_or_default()
                    .contains("delete table inet yip_killswitch\n")
                    || stdin.unwrap_or_default().contains("chain output");
                Output::ok("")
            } else if line.starts_with("nft list table") {
                if *table {
                    Output::ok("table inet yip_killswitch {}")
                } else {
                    Output::fail(1, "No such file or directory")
                }
            } else if line == "ip -4 rule show" {
                Output::ok(
                    "0:\tfrom all lookup local\n\
                     31080:\tfrom all lookup main suppress_prefixlength 0\n\
                     31081:\tnot from all fwmark 0x7969 lookup 31081\n\
                     32766:\tfrom all lookup main\n",
                )
            } else if line == "ip -6 route show table all dev yip0" {
                match &*self.routes6.lock().unwrap() {
                    Some(r) => Output::ok(r),
                    None => Output::fail(1, "Cannot find device \"yip0\""),
                }
            } else if line == "ip -4 route show table all dev yip0" {
                match &*self.routes.lock().unwrap() {
                    Some(r) => Output::ok(r),
                    None => Output::fail(1, "Cannot find device \"yip0\""),
                }
            } else if line.contains(" rule add ")
                && self.fail_ip.load(std::sync::atomic::Ordering::SeqCst)
            {
                Output::fail(2, "RTNETLINK answers: Operation not permitted")
            } else if line.contains(" rule del ") {
                Output::fail(2, "No such file or directory")
            } else {
                Output::ok("")
            })
        }
    }

    fn roots(dir: &std::path::Path) -> Roots {
        Roots {
            cgroup: dir.join("cgroup"),
            sys_net: dir.join("net"),
        }
    }

    fn same(cfg: KillSwitchConfig) -> KillSwitchConfig {
        cfg
    }

    fn fallback() -> KillSwitchConfig {
        KillSwitchConfig::new("yip0")
    }

    #[test]
    fn a_disarm_during_a_watcher_pass_is_not_undone() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(StateStore::new(dir.path().join("state")));
        let roots = roots(dir.path());
        // Armed and saved, but a firewall reload removed the table.
        store
            .save_killswitch(&ArmedState {
                config: fallback(),
                cgroup_id: None,
                mesh: Vec::new(),
                mesh_known: false,
                pending: false,
            })
            .unwrap();
        let started = Arc::new(Mutex::new(None::<std::thread::JoinHandle<()>>));
        let (s2, st2, r2) = (store.clone(), started.clone(), roots.clone());
        let fake = Fake {
            // The moment the watcher looks at the kernel (it has read the
            // state), the user disarms from another process.
            hook: Some(Box::new(move |inv: &Invocation| {
                let mut slot = st2.lock().unwrap();
                if slot.is_none() && inv.line().starts_with("nft list table") {
                    let (s, r) = (s2.clone(), r2.clone());
                    *slot = Some(std::thread::spawn(move || {
                        let fake = Fake::default();
                        let ks = KillSwitch::with_roots(&fake, false, r);
                        Ops::new(&ks, &s, &same, fallback()).disarm().unwrap();
                        assert_eq!(fake.nft_scripts(), vec![disarm_script()]);
                    }));
                    drop(slot);
                    // Give the disarm time to reach the lock.
                    std::thread::sleep(std::time::Duration::from_millis(150));
                }
            })),
            ..Fake::default()
        };
        let ks = KillSwitch::with_roots(&fake, false, roots);
        let ops = Ops::new(&ks, &store, &same, fallback());
        let log = Watcher::default().pass(&ops);
        assert!(log.iter().any(|l| l.contains("re-arming")), "{log:?}");
        started.lock().unwrap().take().unwrap().join().unwrap();
        // The disarm ran after the pass and nothing re-saved the state.
        assert_eq!(store.killswitch_saved().unwrap(), Saved::None);
        let mut w = Watcher::default();
        assert!(w.pass(&ops).is_empty());
    }

    #[test]
    fn a_failed_fresh_arm_takes_down_what_it_installed() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path().join("state"));
        let fake = Fake {
            fail_ip: true.into(),
            ..Fake::default()
        };
        let ks = KillSwitch::with_roots(&fake, false, roots(dir.path()));
        let ops = Ops::new(&ks, &store, &same, fallback());
        ops.arm(fallback()).unwrap_err();
        assert_eq!(store.killswitch_saved().unwrap(), Saved::None);
        assert_eq!(fake.nft_scripts().last(), Some(&disarm_script()));
        assert!(!*fake.table.lock().unwrap());
    }

    #[test]
    fn a_failed_rearm_keeps_the_kill_switch_and_its_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path().join("state"));
        let old = ArmedState {
            config: fallback(),
            cgroup_id: None,
            mesh: Vec::new(),
            mesh_known: false,
            pending: false,
        };
        store.save_killswitch(&old).unwrap();
        let fake = Fake {
            fail_ip: true.into(),
            ..Fake::default()
        };
        let ks = KillSwitch::with_roots(&fake, false, roots(dir.path()));
        let ops = Ops::new(&ks, &store, &same, fallback());
        let new = KillSwitchConfig {
            exit_node: true,
            ..fallback()
        };
        let e = ops.arm(new.clone()).unwrap_err().to_string();
        assert!(e.contains("stays armed"), "{e}");
        assert!(!fake.nft_scripts().contains(&disarm_script()));
        // The state written before arming is kept, so the watcher retries.
        assert_eq!(
            store.killswitch_saved().unwrap().valid().unwrap().config,
            new.validated().unwrap()
        );
        assert!(ops.restore().is_err());
        assert!(store.killswitch_saved().unwrap().valid().unwrap().pending);
        // Status says the saved settings are not in force yet.
        *fake.table.lock().unwrap() = true;
        let st = ops.status().unwrap();
        assert!(st.armed && st.pending, "{st:?}");

        // The watcher retries; once arming works, nothing is pending.
        fake.fail_ip
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let log = Watcher::default().pass(&ops);
        assert!(log.iter().any(|l| l.contains("not applied yet")), "{log:?}");
        let st = ops.status().unwrap();
        assert!(!st.pending, "{st:?}");
        assert!(st.saved.unwrap().config.exit_node);
    }

    fn set(slot: &Mutex<Option<String>>, v: Option<&str>) {
        *slot.lock().unwrap() = v.map(str::to_string);
    }

    /// The mesh prefixes in an arm script's `mesh4`/`mesh6` sets, without
    /// the fixed `fd00::/8`.
    fn mesh_in(script: &str) -> Vec<String> {
        let mut out = Vec::new();
        for set in ["\tset mesh4 {", "\tset mesh6 {"] {
            let block = &script[script.find(set).unwrap()..];
            let block = &block[..block.find("\n\t}").unwrap()];
            if let Some(at) = block.find("elements = { ") {
                let list = &block[at + 13..];
                let list = &list[..list.find(" }").unwrap()];
                out.extend(
                    list.split(", ")
                        .filter(|e| *e != crate::nft::MESH_V6)
                        .map(str::to_string),
                );
            }
        }
        out
    }

    /// One step of a mesh-set scenario.
    #[derive(Clone, Copy)]
    enum Step {
        /// The tunnel link exists, and what `ip -4` / `ip -6 route show`
        /// print (`None`: the query fails).
        Routes(bool, Option<&'static str>, Option<&'static str>),
        /// An explicit `arm --allow-lan`.
        Arm,
        /// A watcher pass after a firewall reload dropped the table.
        Reload,
        /// A watcher pass with the table in place.
        Pass,
        /// The state file becomes unreadable.
        Corrupt,
    }

    #[test]
    fn the_mesh_set_only_grows_and_the_lan_opens_once_the_routes_are_seen() {
        use Step::{Arm, Corrupt, Pass, Reload, Routes};
        const V4: &str = "10.42.0.0/16 proto kernel scope link src 10.42.0.7\n";
        const V4B: &str = "10.42.0.0/16 proto kernel scope link\n10.43.0.0/16 proto static\n";
        const V6: &str = "2001:db8:1::/48 proto static metric 1024\n";
        const LOCAL: &str = "local 10.42.0.7 table local proto kernel scope host\n\
                             broadcast 10.42.255.255 table local proto kernel\n";
        const NET: &str = "10.42.0.0/16";
        const NET_B: &str = "10.43.0.0/16";
        // (case, steps, expected set, LAN open)
        let cases: &[(&str, &[Step], &[&str], bool)] = &[
            ("tunnel down", &[Routes(false, None, None), Arm], &[], false),
            (
                "link goes down after the routes were seen",
                &[
                    Routes(true, Some(V4), Some("")),
                    Arm,
                    Routes(false, None, None),
                    Reload,
                ],
                &[NET],
                true,
            ),
            (
                "one family fails",
                &[Routes(true, Some(V4), None), Arm],
                &[NET],
                false,
            ),
            (
                "one family fails, then both read",
                &[
                    Routes(true, Some(V4), None),
                    Arm,
                    Routes(true, Some(V4), Some("")),
                    Pass,
                ],
                &[NET],
                true,
            ),
            (
                "empty reads",
                &[Routes(true, Some(""), Some("")), Arm],
                &[],
                false,
            ),
            (
                "only local and broadcast routes",
                &[Routes(true, Some(LOCAL), Some("")), Arm],
                &["10.42.0.7/32", "10.42.255.255/32"],
                false,
            ),
            (
                "the own address does not replace a saved prefix",
                &[
                    Routes(true, Some(V4), Some("")),
                    Arm,
                    Routes(true, Some(LOCAL), Some("")),
                    Reload,
                ],
                &[NET, "10.42.0.7/32", "10.42.255.255/32"],
                true,
            ),
            (
                // The fallback settings have no LAN exception.
                "corrupt state",
                &[Routes(true, Some(V4), Some("")), Arm, Corrupt, Reload],
                &[NET],
                false,
            ),
            (
                "prefix added",
                &[
                    Routes(true, Some(V4), Some("")),
                    Arm,
                    Routes(true, Some(V4B), Some(V6)),
                    Pass,
                ],
                &[NET, NET_B, "2001:db8:1::/48"],
                true,
            ),
            (
                "prefix removed",
                &[
                    Routes(true, Some(V4B), Some("")),
                    Arm,
                    Routes(true, Some(V4), Some("")),
                    Reload,
                ],
                &[NET, NET_B],
                true,
            ),
            (
                "an explicit arm starts afresh",
                &[
                    Routes(true, Some(V4B), Some("")),
                    Arm,
                    Routes(true, Some(V4), Some("")),
                    Arm,
                ],
                &[NET],
                true,
            ),
            (
                "armed with the tunnel down, then it comes up",
                &[
                    Routes(false, None, None),
                    Arm,
                    Routes(true, Some(V4), Some("")),
                    Pass,
                ],
                &[NET],
                true,
            ),
        ];
        let lan = format!("ip daddr {{ {} }} accept", crate::nft::LAN_V4);
        let lan6 = format!("ip6 daddr {{ {} }} accept", crate::nft::LAN_V6);
        for (case, steps, want, open) in cases {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(StateStore::new(dir.path().join("state")));
            let link = dir.path().join("net").join("yip0");
            let fake = Fake::default();
            let ks = KillSwitch::with_roots(&fake, true, roots(dir.path()));
            let ops = Ops::new(&ks, &store, &same, fallback());
            let mut watcher = Watcher::default();
            let mut corrupt = false;
            for step in *steps {
                match *step {
                    Routes(up, r4, r6) => {
                        if up {
                            std::fs::create_dir_all(&link).unwrap();
                        } else if link.exists() {
                            std::fs::remove_dir(&link).unwrap();
                        }
                        set(&fake.routes, r4);
                        set(&fake.routes6, r6);
                    }
                    Arm => {
                        ops.arm(KillSwitchConfig {
                            allow_lan: true,
                            ..fallback()
                        })
                        .unwrap();
                    }
                    Reload | Pass => {
                        if matches!(step, Reload) {
                            *fake.table.lock().unwrap() = false;
                        }
                        let log = watcher.pass(&ops);
                        assert!(
                            log.iter().any(|l| l.contains("re-arming")),
                            "{case}: {log:?}"
                        );
                    }
                    Corrupt => {
                        std::fs::write(store.dir().join("killswitch.json"), "{not json").unwrap();
                        corrupt = true;
                    }
                }
            }
            let script = fake.nft_scripts().last().unwrap().clone();
            let in_sets: Vec<String> = crate::nft::without_covered(
                &want.iter().map(|w| w.parse().unwrap()).collect::<Vec<_>>(),
            )
            .iter()
            .map(ToString::to_string)
            .collect();
            assert_eq!(mesh_in(&script), in_sets, "{case}: {script}");
            assert_eq!(script.contains(&lan), *open, "{case}: {script}");
            assert_eq!(script.contains(&lan6), *open, "{case}: {script}");
            if !corrupt {
                let st = ops.status().unwrap();
                let saved: Vec<String> = st
                    .saved
                    .as_ref()
                    .unwrap()
                    .mesh
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                assert_eq!(saved, *want, "{case}");
                assert_eq!(st.warnings.is_empty(), *open, "{case}: {st:?}");
            }
            // Nothing changed since: the watcher has nothing to do (no loop).
            let log = watcher.pass(&ops);
            assert!(log.is_empty(), "{case}: {log:?}");
        }
    }

    #[test]
    fn arming_saves_the_state_before_touching_the_kernel() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(StateStore::new(dir.path().join("state")));
        let seen = Arc::new(Mutex::new(None::<bool>));
        let (s2, seen2) = (store.clone(), seen.clone());
        let fake = Fake {
            hook: Some(Box::new(move |inv: &Invocation| {
                let mut seen = seen2.lock().unwrap();
                if seen.is_none() && inv.line() == "nft -f -" {
                    *seen = Some(s2.killswitch_saved().unwrap().valid().is_some());
                }
            })),
            ..Fake::default()
        };
        let ks = KillSwitch::with_roots(&fake, false, roots(dir.path()));
        Ops::new(&ks, &store, &same, fallback())
            .arm(fallback())
            .unwrap();
        assert_eq!(*seen.lock().unwrap(), Some(true));
    }

    #[test]
    fn a_corrupt_state_is_an_error_in_the_status_and_keeps_the_kill_switch_on() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path().join("state"));
        std::fs::create_dir_all(store.dir()).unwrap();
        std::fs::write(store.dir().join("killswitch.json"), "{oops").unwrap();
        let fake = Fake::default();
        let ks = KillSwitch::with_roots(&fake, false, roots(dir.path()));
        let ops = Ops::new(&ks, &store, &same, fallback());

        let st = ops.status().unwrap();
        assert!(!st.armed);
        let err = st.error.unwrap();
        assert!(
            err.contains("unreadable") && err.contains("meant to be on"),
            "{err}"
        );

        // Boot: armed with the fallback, the file stays, status still says so.
        let report = ops.restore().unwrap().unwrap();
        assert!(report.warnings[0].contains("unreadable"));
        assert!(*fake.table.lock().unwrap());
        assert!(matches!(
            store.killswitch_saved().unwrap(),
            Saved::Corrupt(_)
        ));
        assert!(ops.status().unwrap().error.is_some());

        // The watcher keeps the fallback in force without re-arming each pass.
        let mut w = Watcher::default();
        let first = w.pass(&ops);
        assert!(first.iter().any(|l| l.contains("ALERT")), "{first:?}");
        *fake.table.lock().unwrap() = true;
        let before = fake.lines().len();
        assert!(w.pass(&ops).is_empty());
        assert!(fake.lines()[before..].iter().all(|l| !l.contains("nft -f")));

        // Disarm moves it aside, says so, and takes the kill switch down.
        let d = ops.disarm().unwrap();
        assert!(d.warnings[0].contains("moved it to"), "{:?}", d.warnings);
        assert_eq!(store.killswitch_saved().unwrap(), Saved::None);
        assert_eq!(fake.nft_scripts().last(), Some(&disarm_script()));
        assert!(ops.status().unwrap().error.is_none());
    }

    #[test]
    fn arming_over_a_corrupt_state_moves_it_aside_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path().join("state"));
        std::fs::create_dir_all(store.dir()).unwrap();
        std::fs::write(store.dir().join("killswitch.json"), [0xff, 0xfe]).unwrap();
        let fake = Fake::default();
        let ks = KillSwitch::with_roots(&fake, false, roots(dir.path()));
        let report = Ops::new(&ks, &store, &same, fallback())
            .arm(fallback())
            .unwrap();
        assert!(report.warnings[0].contains("moved it to"), "{report:?}");
        assert!(store.killswitch_saved().unwrap().valid().is_some());
    }

    #[test]
    fn disarm_works_without_a_usable_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        // A file where the directory should be: no lock, no state.
        std::fs::write(dir.path().join("state"), "").unwrap();
        let store = StateStore::new(dir.path().join("state"));
        let fake = Fake::default();
        let ks = KillSwitch::with_roots(&fake, false, roots(dir.path()));
        let d = Ops::new(&ks, &store, &same, fallback()).disarm().unwrap();
        assert!(d.warnings[0].contains("lock"), "{:?}", d.warnings);
        assert_eq!(fake.nft_scripts().last(), Some(&disarm_script()));
    }
}
