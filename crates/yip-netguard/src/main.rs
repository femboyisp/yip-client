//! `yip-netguard`: the privileged helper behind the yip GUI's Linux kill
//! switch and split DNS. See `yip-netguard --help`.

#![deny(unsafe_code)]

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() || argv.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", yip_netguard::cli::USAGE);
        return;
    }
    match run(&argv) {
        Ok(out) => {
            if !out.is_empty() {
                println!("{out}");
            }
        }
        Err(e) => {
            eprintln!("yip-netguard: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run(argv: &[String]) -> yip_netguard::Result<String> {
    use yip_netguard::cli::{parse, Command};
    match parse(argv)? {
        Command::Print(cfg) => Ok(yip_netguard::nft::arm_script(&cfg, true)),
        _ => Err(yip_netguard::NetguardError::Unsupported(
            "yip-netguard only changes the system on Linux".into(),
        )),
    }
}

#[cfg(target_os = "linux")]
fn run(argv: &[String]) -> yip_netguard::Result<String> {
    linux::run(argv)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::path::PathBuf;
    use yip_netguard::cli::{parse, Command};
    use yip_netguard::discovery::{self, DnsStatus, Resolution};
    use yip_netguard::dns::{self, resolvconf, resolved, Backend, DnsState, SplitDnsConfig};
    use yip_netguard::killswitch::{ipv6_available, KillSwitch, Roots};
    use yip_netguard::nft::{self, KillSwitchConfig};
    use yip_netguard::nftwatch;
    use yip_netguard::ops::{Ops, Watcher};
    use yip_netguard::policy;
    use yip_netguard::public;
    use yip_netguard::runner::{CommandRunner, SystemRunner};
    use yip_netguard::state::{Saved, StateStore, DEFAULT_STATE_DIR};
    use yip_netguard::{NetguardError, Result};

    /// Test-only path overrides. `pkexec` clears the environment, so a
    /// caller going through polkit cannot use these to aim root writes.
    fn env_path(name: &str, default: &str) -> PathBuf {
        if std::env::var_os("PKEXEC_UID").is_none() {
            if let Some(v) = std::env::var_os(name) {
                return PathBuf::from(v);
            }
        }
        PathBuf::from(default)
    }

    fn store() -> StateStore {
        StateStore::new(env_path("YIP_NETGUARD_STATE_DIR", DEFAULT_STATE_DIR))
    }

    fn run_dir() -> PathBuf {
        env_path("YIP_NETGUARD_RUN_DIR", public::DEFAULT_RUN_DIR)
    }

    /// Updates the world-readable summary the app shows. Never fails the
    /// command it follows.
    /// Under the kill-switch lock, so a pass that read ARMED cannot write
    /// it after a concurrent disarm.
    fn publish<R: CommandRunner + ?Sized>(ops: &Ops<'_, R>) {
        if let Err(e) = ops.status_and(publish_report) {
            eprintln!("yip-netguard: warning: cannot read the status to publish: {e}");
        }
    }

    fn publish_report(report: &yip_netguard::ops::StatusReport) {
        if let Err(e) = public::write(&run_dir(), report) {
            eprintln!(
                "yip-netguard: warning: cannot write {}: {e}",
                run_dir().display()
            );
        }
    }

    fn resolv_conf() -> PathBuf {
        env_path("YIP_NETGUARD_RESOLV_CONF", resolvconf::DEFAULT_PATH)
    }

    fn json<T: serde::Serialize>(v: &T) -> Result<String> {
        serde_json::to_string(v).map_err(|e| NetguardError::State(e.to_string()))
    }

    /// How long one D-Bus exchange (systemd-resolved) may take.
    const DBUS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

    /// Runs `f` (a D-Bus exchange) to completion, giving up after
    /// [`DBUS_TIMEOUT`] so a hung bus never blocks a command for good.
    fn block_on<F: std::future::Future>(f: F) -> Result<F::Output> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async { tokio::time::timeout(DBUS_TIMEOUT, f).await })
            .map_err(|_| {
                NetguardError::Busy(format!(
                    "D-Bus did not answer within {}s",
                    DBUS_TIMEOUT.as_secs()
                ))
            })
    }

    fn detect_backend() -> Result<Backend> {
        let resolved_up = block_on(async {
            match resolved::system_bus().await {
                Ok(conn) => resolved::available(&conn).await,
                Err(_) => false,
            }
        })?;
        Ok(dns::choose_backend(
            resolved_up,
            dns::nm_running(&SystemRunner),
        ))
    }

    /// Applies the restricted policy when a non-root user came in through
    /// the yip-group helper copy (see `yip_netguard::policy`).
    fn enforce_policy(cmd: &Command) -> Result<bool> {
        let pkexec_uid = std::env::var("PKEXEC_UID").ok();
        let exe = std::env::current_exe().ok();
        let exe_name = exe
            .as_ref()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str());
        let restricted = policy::is_restricted(pkexec_uid.as_deref(), exe_name);
        if restricted {
            policy::check_restricted(cmd, &yipd_facts(), policy::probe_link)?;
        }
        Ok(restricted)
    }

    fn yipd_facts() -> policy::YipdFacts {
        policy::load_yipd_facts(&env_path("YIP_NETGUARD_YIPD_CONF", policy::YIPD_CONF))
    }

    fn roots() -> Roots {
        let mut r = Roots::default();
        if std::env::var_os("PKEXEC_UID").is_none() {
            if let Some(v) = std::env::var_os("YIP_NETGUARD_CGROUP_ROOT") {
                r.cgroup = PathBuf::from(v);
            }
        }
        r
    }

    /// Adds yipd's own endpoints (from its config) and its default cgroup to
    /// a kill-switch configuration.
    fn with_yipd_underlay(mut cfg: KillSwitchConfig) -> KillSwitchConfig {
        let facts = yipd_facts();
        for ep in facts.underlay {
            if !cfg.underlay.contains(&ep) {
                cfg.underlay.push(ep);
            }
        }
        if cfg.yipd_ports.is_empty() {
            cfg.yipd_ports = facts.listen_ports;
        }
        if cfg.yipd_cgroup.is_none() {
            cfg.yipd_cgroup = Some(
                std::env::var("YIP_NETGUARD_YIPD_CGROUP")
                    .ok()
                    .filter(|_| std::env::var_os("PKEXEC_UID").is_none())
                    .unwrap_or_else(|| nft::DEFAULT_YIPD_CGROUP.into()),
            );
        }
        cfg
    }

    /// The kill switch to fall back on when nothing valid is saved: yipd's
    /// own tunnel with default settings.
    fn fallback_config() -> KillSwitchConfig {
        KillSwitchConfig::new(yipd_facts().device)
    }

    fn warn_all(warnings: &[String]) {
        for w in warnings {
            eprintln!("yip-netguard: warning: {w}");
        }
    }

    /// Keeps the kill switch in force (see [`Watcher`]) and the saved split
    /// DNS in step with the tunnel. Each pass takes the kill-switch lock and
    /// then the DNS lock, never across the sleep.
    fn watch<R: yip_netguard::runner::CommandRunner + ?Sized>(
        ops: &Ops<'_, R>,
        store: &StateStore,
        interval: std::time::Duration,
    ) -> ! {
        eprintln!(
            "yip-netguard: watching the kill switch on nftables events, and every {interval:?}"
        );
        // Subscribe before the first check, so a flush in between is seen
        // (wait for `nft monitor` to start, at most a second).
        let (tx, rx) = std::sync::mpsc::channel();
        nftwatch::spawn("nft", tx);
        if let Ok(nftwatch::Event::SourceEnded(why)) =
            rx.recv_timeout(std::time::Duration::from_secs(1))
        {
            eprintln!("yip-netguard: {why}; polling every {interval:?} and retrying");
        }
        std::thread::scope(|scope| {
            // DNS upkeep on its own thread: a hung D-Bus or nmcli call there
            // must never delay a re-arm.
            scope.spawn(|| {
                // The tunnel ifindex the saved DNS was last applied to.
                // `None` at start, so a tunnel that is already up is
                // re-applied once.
                let mut dns_ifindex: Option<i32> = None;
                loop {
                    dns_ifindex = watch_dns(store, dns_ifindex);
                    std::thread::sleep(interval);
                }
            });
            let mut watcher = Watcher::default();
            loop {
                // Each pass compares with the kernel and re-arms only when
                // the table is gone or outdated, so the events our own arm
                // causes end in one quiet pass.
                for line in watcher.pass(ops) {
                    eprintln!("yip-netguard: {line}");
                }
                publish(ops);
                match rx.recv_timeout(interval) {
                    Ok(first) => {
                        for ev in std::iter::once(first).chain(rx.try_iter()) {
                            match ev {
                                nftwatch::Event::SourceEnded(why) => eprintln!(
                                    "yip-netguard: {why}; checking now, starting it again in {:?}, polling meanwhile",
                                    nftwatch::RESTART_DELAY
                                ),
                                nftwatch::Event::Started | nftwatch::Event::Changed => {}
                            }
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    // The monitor thread keeps its sender while it runs.
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        std::thread::sleep(interval)
                    }
                }
            }
        });
        unreachable!("the watch loop never ends")
    }

    /// The mesh servers of a saved DNS state, for [`resolvconf::strip_with`].
    fn mesh_servers(st: &DnsState) -> Vec<std::net::IpAddr> {
        st.config
            .as_ref()
            .map(|c| c.servers.iter().map(|s| s.ip()).collect())
            .unwrap_or_default()
    }

    /// Takes mesh DNS out of resolv.conf while there is no tunnel to answer
    /// it, so the user's own nameservers work again. The saved state stays,
    /// so it is put back when the tunnel returns. A corrupt DNS state still
    /// gets the managed block removed from the default resolv.conf (the
    /// markers are enough). Call with the DNS lock held.
    fn tidy_dns_locked(store: &StateStore) -> Option<DnsState> {
        let log = |m: String| eprintln!("yip-netguard: {m}");
        match store.dns_saved() {
            Ok(Saved::Valid(st)) => {
                if st.backend == Backend::ResolvConf && dns::ifindex(&st.link).is_err() {
                    let path = st.resolv_conf.clone().unwrap_or_else(resolv_conf);
                    match resolvconf::revert_file_with(&path, &mesh_servers(&st)) {
                        Ok(true) => log(format!(
                            "{} is gone: removed mesh DNS from {} until it is back",
                            st.link,
                            path.display()
                        )),
                        Ok(false) => {}
                        Err(e) => log(format!(
                            "ALERT: cannot remove mesh DNS from {}: {e}",
                            path.display()
                        )),
                    }
                }
                Some(st)
            }
            Ok(Saved::None) => None,
            Ok(Saved::Corrupt(why)) => {
                let path = resolv_conf();
                match resolvconf::revert_file_with(&path, &[]) {
                    Ok(changed) => log(format!(
                        "ALERT: the saved DNS state is unreadable ({why}){}; run `dns revert` \
                         to reset it",
                        if changed {
                            format!("; removed the yip-netguard block from {}", path.display())
                        } else {
                            String::new()
                        }
                    )),
                    Err(e) => log(format!(
                        "ALERT: the saved DNS state is unreadable ({why}) and {} cannot be \
                         cleaned: {e}",
                        path.display()
                    )),
                }
                None
            }
            Err(e) => {
                log(format!("ALERT: cannot read the saved DNS state: {e}"));
                None
            }
        }
    }

    /// [`tidy_dns_locked`] if the DNS lock is free (boot). Never waits: a
    /// DNS command that hangs must not hold up the kill switch.
    fn tidy_dns(store: &StateStore) {
        match store.try_lock_dns() {
            Ok(Some(_lock)) => {
                tidy_dns_locked(store);
            }
            Ok(None) => eprintln!("yip-netguard: DNS is busy; the watch service tidies it"),
            Err(e) => eprintln!("yip-netguard: ALERT: cannot take the DNS lock: {e}"),
        }
    }

    /// One watcher pass over the saved DNS; returns the ifindex it is now
    /// applied to. Per-link settings (resolved, NetworkManager) die with the
    /// tunnel, and resolv.conf is cleaned while it is gone, so all three are
    /// re-applied when the tunnel appears with a new ifindex.
    fn watch_dns(store: &StateStore, applied: Option<i32>) -> Option<i32> {
        // Never wait for a DNS command (a hung D-Bus or nmcli call): skip
        // this pass, so the kill switch keeps its rhythm.
        let _lock = match store.try_lock_dns() {
            Ok(Some(l)) => l,
            Ok(None) => return applied,
            Err(e) => {
                eprintln!("yip-netguard: ALERT: cannot take the DNS lock: {e}");
                return applied;
            }
        };
        let st = tidy_dns_locked(store)?;
        if st.config.is_none() {
            return applied;
        }
        let now = dns::ifindex(&st.link).ok();
        if now.is_none() || now == applied {
            return now;
        }
        eprintln!("yip-netguard: re-applying split DNS on {}", st.link);
        match restore_dns_locked(&SystemRunner, store) {
            Ok(_) => now,
            Err(e) => {
                // Retry on the next pass.
                eprintln!("yip-netguard: ALERT: re-applying DNS failed: {e}");
                applied
            }
        }
    }

    const YIPD_MANAGED: &str = "yipd manages OS DNS itself; nothing to do";

    pub fn run(argv: &[String]) -> Result<String> {
        let runner = SystemRunner;
        let ks = KillSwitch::with_roots(&runner, ipv6_available(), roots());
        let store = store();
        let cmd = parse(argv)?;
        let restricted = enforce_policy(&cmd)?;
        let augment = with_yipd_underlay;
        let ops = Ops::new(&ks, &store, &augment, fallback_config());
        match cmd {
            Command::Print(cfg) => Ok(nft::arm_script(&cfg, true)),
            Command::Arm(cfg) => {
                let report = ops.arm(cfg);
                publish(&ops);
                let report = report?;
                warn_all(&report.warnings);
                json(&report)
            }
            Command::Disarm => {
                let report = ops.disarm();
                publish(&ops);
                let report = report?;
                warn_all(&report.warnings);
                json(&report)
            }
            Command::Status => {
                let mut out = None;
                ops.status_and(|r| {
                    publish_report(r);
                    out = Some(json(r));
                })?;
                out.expect("status_and calls back")
            }
            // Boot, the watcher, and yipd upgrades (yip-client #60) call this:
            // re-apply the saved kill switch with yipd's current endpoints,
            // and take mesh DNS out of resolv.conf while there is no tunnel.
            Command::Restore => {
                // The kill switch first: DNS upkeep never delays it.
                let restored = ops.restore();
                publish(&ops);
                tidy_dns(&store);
                match restored? {
                    Some(report) => {
                        warn_all(&report.warnings);
                        json(&report)
                    }
                    None => Ok(String::new()),
                }
            }
            Command::Watch { interval_secs } => {
                // Never exit over the state: the service would restart in a
                // loop without the watcher. Each pass logs what is wrong.
                watch(&ops, &store, std::time::Duration::from_secs(interval_secs))
            }
            Command::DnsDetect => Ok(detect_backend()?.as_str().to_string()),
            Command::DnsApply {
                link,
                servers,
                yipd_status,
                domains,
                route_all,
                backend,
            } => {
                let status = yipd_status.as_deref().map(DnsStatus::parse).transpose()?;
                let mut domains = domains;
                if let Some(st) = &status {
                    if domains.is_empty() && !st.mesh_domain.is_empty() {
                        domains.push(st.mesh_domain.clone());
                    }
                }
                let mut servers = servers;
                match discovery::resolve_server(servers.first().copied(), status.as_ref())? {
                    Resolution::YipdManaged => return Ok(YIPD_MANAGED.into()),
                    Resolution::Use(addr) => {
                        if servers.is_empty() {
                            servers.push(addr);
                        }
                    }
                }
                let cfg = SplitDnsConfig {
                    link,
                    servers,
                    domains,
                    route_all,
                }
                .validated()?;
                let backend = match backend {
                    Some(b) => b,
                    None => detect_backend()?,
                };
                if restricted {
                    policy::check_restricted_backend(backend)?;
                }
                let _lock = store.lock_dns()?;
                // Undo a previous apply first, possibly on another backend.
                warn_all(&revert_dns_locked(&store)?);
                // Save what is about to change before changing it, so a
                // crash in between leaves a state that says how to undo it.
                let path = resolv_conf();
                store.save_dns(&DnsState {
                    backend,
                    link: cfg.link.clone(),
                    resolv_conf: (backend == Backend::ResolvConf).then(|| path.clone()),
                    config: Some(cfg.clone()),
                    strict: restricted,
                })?;
                let (st, warnings) = match apply_dns(&runner, cfg, backend, restricted, path) {
                    Ok(v) => v,
                    Err(e) => {
                        if let Err(undo) = revert_dns_locked(&store) {
                            eprintln!("yip-netguard: warning: undoing the failed apply: {undo}");
                        }
                        return Err(e);
                    }
                };
                store.save_dns(&st)?;
                for w in &warnings {
                    eprintln!("yip-netguard: warning: {w}");
                }
                json(&serde_json::json!({
                    "backend": backend,
                    "config": st.config,
                    "warnings": warnings,
                }))
            }
            // yipd restarts and upgrades (yip-client #60) call this: the
            // per-link resolved / NetworkManager settings die with the TUN.
            // Nothing saved is success; the exit status says "restored".
            Command::DnsRestore => {
                let _lock = store.lock_dns()?;
                match restore_dns_locked(&runner, &store)? {
                    Some(st) => json(&serde_json::json!({
                        "backend": st.backend,
                        "config": st.config,
                    })),
                    None => Ok(String::new()),
                }
            }
            Command::DnsRevert => {
                let _lock = store.lock_dns()?;
                let warnings = revert_dns_locked(&store)?;
                warn_all(&warnings);
                json(&serde_json::json!({ "warnings": warnings }))
            }
        }
    }

    /// Applies `cfg` with `backend`; returns the state to save and warnings.
    /// `strict` makes every resolved call fatal (the restricted policy).
    fn apply_dns(
        runner: &SystemRunner,
        cfg: SplitDnsConfig,
        backend: Backend,
        strict: bool,
        resolv_path: PathBuf,
    ) -> Result<(DnsState, Vec<String>)> {
        let mut st = DnsState {
            backend,
            link: cfg.link.clone(),
            resolv_conf: None,
            config: None,
            strict,
        };
        let mut warnings = Vec::new();
        match backend {
            Backend::Resolved => {
                let idx = dns::ifindex(&cfg.link)?;
                warnings = block_on(async {
                    let conn = resolved::system_bus().await?;
                    resolved::run_plan_with(&conn, &resolved::plan_apply(idx, &cfg), strict).await
                })??;
            }
            Backend::NetworkManager => dns::nm::apply(runner, &cfg)?,
            Backend::ResolvConf => {
                resolvconf::apply_file(&resolv_path, &cfg)?;
                st.resolv_conf = Some(resolv_path);
            }
        }
        st.config = Some(cfg);
        Ok((st, warnings))
    }

    /// Re-applies the saved split DNS on its saved backend. `Ok(None)` when
    /// nothing is saved. Call with the DNS lock held.
    fn restore_dns_locked(runner: &SystemRunner, store: &StateStore) -> Result<Option<DnsState>> {
        let Some(saved) = store.dns()? else {
            return Ok(None);
        };
        let Some(cfg) = saved.config.clone() else {
            return Err(NetguardError::State(
                "the saved DNS state has no configuration (saved by an older yip-netguard); \
                 run `dns apply` again"
                    .into(),
            ));
        };
        let cfg = cfg.validated()?;
        // Mesh DNS without the tunnel would leave every lookup waiting on a
        // server that is not there.
        if dns::ifindex(&saved.link).is_err() {
            tidy_dns_locked(store);
            return Err(NetguardError::State(format!(
                "{} does not exist; split DNS is re-applied when it is back",
                saved.link
            )));
        }
        // resolv.conf: the file that was changed, not today's default.
        let path = saved.resolv_conf.clone().unwrap_or_else(resolv_conf);
        let (st, warnings) = apply_dns(runner, cfg, saved.backend, saved.strict, path)?;
        store.save_dns(&st)?;
        for w in &warnings {
            eprintln!("yip-netguard: warning: {w}");
        }
        Ok(Some(st))
    }

    /// Undoes the saved split DNS and forgets it; returns warnings. A
    /// corrupt state is moved aside and the managed block is removed from
    /// the default resolv.conf anyway. Call with the DNS lock held.
    fn revert_dns_locked(store: &StateStore) -> Result<Vec<String>> {
        let st = match store.dns_saved()? {
            Saved::None => return Ok(Vec::new()),
            Saved::Valid(st) => st,
            Saved::Corrupt(why) => {
                let to = store.quarantine_dns()?;
                let path = resolv_conf();
                resolvconf::revert_file(&path)?;
                return Ok(vec![format!(
                    "the saved DNS state was unreadable ({why}); moved it to {} and removed any \
                     yip-netguard block from {}. Per-link settings on systemd-resolved or \
                     NetworkManager go away with the tunnel",
                    to.display(),
                    path.display()
                )]);
            }
        };
        match st.backend {
            Backend::Resolved => {
                // A vanished link has already been dropped by resolved.
                if let Ok(idx) = dns::ifindex(&st.link) {
                    block_on(async {
                        let conn = resolved::system_bus().await?;
                        resolved::run_plan(&conn, &resolved::plan_revert(idx)).await
                    })??;
                }
            }
            Backend::NetworkManager => {
                if dns::ifindex(&st.link).is_ok() {
                    dns::nm::revert(&SystemRunner, &st.link)?;
                }
            }
            Backend::ResolvConf => {
                let path = st.resolv_conf.clone().unwrap_or_else(resolv_conf);
                resolvconf::revert_file_with(&path, &mesh_servers(&st))?;
            }
        }
        store.clear_dns()?;
        Ok(Vec::new())
    }
}
