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
    use yip_netguard::killswitch::{self, ipv6_available, KillSwitch, Roots};
    use yip_netguard::nft::{self, KillSwitchConfig};
    use yip_netguard::policy;
    use yip_netguard::runner::SystemRunner;
    use yip_netguard::state::{StateStore, DEFAULT_STATE_DIR};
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

    fn resolv_conf() -> PathBuf {
        env_path("YIP_NETGUARD_RESOLV_CONF", resolvconf::DEFAULT_PATH)
    }

    fn json<T: serde::Serialize>(v: &T) -> Result<String> {
        serde_json::to_string(v).map_err(|e| NetguardError::State(e.to_string()))
    }

    fn block_on<F: std::future::Future>(f: F) -> Result<F::Output> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok(rt.block_on(f))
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

    fn arm_and_save<R: yip_netguard::runner::CommandRunner + ?Sized>(
        ks: &KillSwitch<'_, R>,
        store: &StateStore,
        cfg: &KillSwitchConfig,
    ) -> Result<yip_netguard::killswitch::ArmReport> {
        let report = ks.arm(cfg)?;
        if let Some(st) = &report.state {
            store.save_killswitch(st)?;
        }
        for w in &report.warnings {
            eprintln!("yip-netguard: warning: {w}");
        }
        Ok(report)
    }

    /// Restores an armed kill switch, then keeps it in force: re-arms when a
    /// firewall reload removed it, when yipd's tunnel came back without the
    /// exit route, or when yipd restarted into a new cgroup.
    fn watch<R: yip_netguard::runner::CommandRunner + ?Sized>(
        ks: &KillSwitch<'_, R>,
        store: &StateStore,
        interval: std::time::Duration,
    ) -> ! {
        eprintln!("yip-netguard: watching the kill switch every {interval:?}");
        loop {
            match store.killswitch() {
                Ok(Some(armed)) => match ks.observe(&armed) {
                    Ok(now) => {
                        if let Some(why) = killswitch::rearm_reason(&armed, &now) {
                            eprintln!("yip-netguard: re-arming the kill switch: {why}");
                            let cfg = with_yipd_underlay(armed.config.clone());
                            if let Err(e) = arm_and_save(ks, store, &cfg) {
                                eprintln!("yip-netguard: ALERT: re-arming failed: {e}");
                            }
                        }
                    }
                    Err(e) => eprintln!("yip-netguard: ALERT: cannot read kill-switch state: {e}"),
                },
                Ok(None) => {}
                Err(e) => eprintln!("yip-netguard: ALERT: cannot read saved state: {e}"),
            }
            std::thread::sleep(interval);
        }
    }

    const YIPD_MANAGED: &str = "yipd manages OS DNS itself; nothing to do";

    pub fn run(argv: &[String]) -> Result<String> {
        let runner = SystemRunner;
        let ks = KillSwitch::with_roots(&runner, ipv6_available(), roots());
        let store = store();
        let cmd = parse(argv)?;
        let restricted = enforce_policy(&cmd)?;
        match cmd {
            Command::Print(cfg) => Ok(nft::arm_script(&cfg, true)),
            Command::Arm(cfg) => json(&arm_and_save(&ks, &store, &with_yipd_underlay(cfg))?),
            Command::Disarm => {
                let saved = store.killswitch()?;
                let cfg = saved
                    .as_ref()
                    .map(|st| st.config.clone())
                    .unwrap_or_else(|| KillSwitchConfig::new(policy::YIPD_DEFAULT_DEVICE));
                // Forget the state first, so the watcher does not re-arm
                // what is being taken down; put it back if disarming fails.
                store.clear_killswitch()?;
                if let Err(e) = ks.disarm(&cfg) {
                    if let Some(st) = &saved {
                        let _ = store.save_killswitch(st);
                    }
                    return Err(e);
                }
                Ok(String::new())
            }
            Command::Status => {
                let saved = store.killswitch()?;
                let cfg = saved
                    .as_ref()
                    .map(|st| st.config.clone())
                    .unwrap_or_else(|| KillSwitchConfig::new(policy::YIPD_DEFAULT_DEVICE));
                let st = ks.status(&cfg)?;
                json(&serde_json::json!({
                    "armed": st.armed(),
                    "status": st,
                    "saved": saved,
                }))
            }
            // Boot, the watcher, and yipd upgrades (yip-client #60) call this:
            // re-apply the saved kill switch with yipd's current endpoints.
            Command::Restore => match store.killswitch()? {
                Some(st) => json(&arm_and_save(&ks, &store, &with_yipd_underlay(st.config))?),
                None => Ok(String::new()),
            },
            Command::Watch { interval_secs } => {
                if let Some(st) = store.killswitch()? {
                    arm_and_save(&ks, &store, &with_yipd_underlay(st.config))?;
                }
                watch(&ks, &store, std::time::Duration::from_secs(interval_secs))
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
                // Undo a previous apply first, possibly on another backend.
                revert_dns(&store)?;
                let mut st = DnsState {
                    backend,
                    link: cfg.link.clone(),
                    resolv_conf: None,
                };
                let mut warnings = Vec::new();
                match backend {
                    Backend::Resolved => {
                        let idx = dns::ifindex(&cfg.link)?;
                        warnings = block_on(async {
                            let conn = resolved::system_bus().await?;
                            resolved::run_plan_with(
                                &conn,
                                &resolved::plan_apply(idx, &cfg),
                                restricted,
                            )
                            .await
                        })??;
                    }
                    Backend::NetworkManager => dns::nm::apply(&runner, &cfg)?,
                    Backend::ResolvConf => {
                        let path = resolv_conf();
                        resolvconf::apply_file(&path, &cfg)?;
                        st.resolv_conf = Some(path);
                    }
                }
                store.save_dns(&st)?;
                for w in &warnings {
                    eprintln!("yip-netguard: warning: {w}");
                }
                json(
                    &serde_json::json!({ "backend": backend, "config": cfg, "warnings": warnings }),
                )
            }
            Command::DnsRevert => {
                revert_dns(&store)?;
                Ok(String::new())
            }
        }
    }

    fn revert_dns(store: &StateStore) -> Result<()> {
        let Some(st) = store.dns()? else {
            return Ok(());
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
                resolvconf::revert_file(&path)?;
            }
        }
        store.clear_dns()
    }
}
