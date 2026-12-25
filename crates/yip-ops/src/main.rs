//! `yipc`: yip client operations on Linux desktops and servers (#60).
//!
//! ```text
//! yipc doctor  [--bundle OUT.tar.gz] [--no-logs] [--log-lines N] [common options]
//! yipc upgrade (--binary NEW_YIPD | --package PKG --rollback-package OLD_PKG)
//!              [--target PATH] [--health-timeout-ms N] [--dns-link IF]
//!              [--killswitch-table "FAMILY TABLE"] [--guard-file PATH]... [--no-nudge]
//!              [--accept-peer-loss] [--json] [common options]
//!
//! common: --socket PATH  --config PATH  --profiles PATH
//!         --service NAME  --backend systemd|openrc|runit  --service-dir DIR
//! ```

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use yip_core::doctor::{self, DoctorOptions};
use yip_core::ipc::IpcClient;
use yip_core::redact::Redactor;
use yip_core::sysrun::{CommandRunner, SystemRunner};
use yip_core::upgrade::{
    self, FileGuard, NetguardGuard, NftTableGuard, ResolvedLinkGuard, ServiceBackend,
    UpgradeOutcome, UpgradePlan, UpgradeSource,
};

const USAGE: &str = "usage:
  yipc doctor  [--bundle OUT.tar.gz] [--no-logs] [--log-lines N] [options]
  yipc upgrade (--binary NEW_YIPD | --package PKG --rollback-package OLD_PKG)
               [--target PATH] [--health-timeout-ms N] [--dns-link IF]
               [--killswitch-table \"FAMILY TABLE\"] [--guard-file PATH]... [--no-nudge]
               [--accept-peer-loss] [--json]
options:
  --socket PATH       yipd control socket (default: yipd's control_socket=, else
                      $YIP_SOCKET, else /run/yipd/yip.sock; must be served by root)
  --config PATH       yipd config (default: /etc/yip/yipd.conf)
  --profiles PATH     client profiles.json (bundled redacted; guarded during upgrades)
  --service NAME      service name (default: yipd)
  --backend KIND      systemd, openrc or runit (default: detected)
  --service-dir DIR   runit service directory
  --target PATH       the yipd binary the service runs (default: from the service)
  --health-timeout-ms N   how long the restarted yipd has to become healthy (default:
                      4 s, or 15 s when peers that carried traffic must come back)
  --accept-peer-loss  upgrade although peers may not come back: needed across a
                      wire-protocol break (0.2.x <-> 0.3), where the whole mesh has
                      to be upgraded together; the check then skips the peers
exit codes (upgrade): 0 upgraded or installed, 2 rolled back, 3 rollback failed,
  4 refused before any change (a wire-protocol break without --accept-peer-loss),
  1 could not start (nothing changed)";

#[derive(Debug, Default, PartialEq)]
struct Args {
    command: String,
    socket: Option<PathBuf>,
    config: Option<PathBuf>,
    profiles: Option<PathBuf>,
    service: Option<String>,
    backend: Option<String>,
    service_dir: Option<PathBuf>,
    target: Option<PathBuf>,
    // doctor
    bundle: Option<PathBuf>,
    no_logs: bool,
    log_lines: Option<usize>,
    // upgrade
    binary: Option<PathBuf>,
    package: Option<PathBuf>,
    rollback_package: Option<PathBuf>,
    health_timeout_ms: Option<u64>,
    dns_link: Option<String>,
    killswitch_table: Option<String>,
    guard_files: Vec<PathBuf>,
    no_nudge: bool,
    accept_peer_loss: bool,
    json: bool,
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut it = argv.iter();
    let command = it.next().ok_or("missing command")?.clone();
    if command != "doctor" && command != "upgrade" {
        return Err(format!("unknown command '{command}'"));
    }
    let mut a = Args {
        command,
        ..Args::default()
    };
    while let Some(flag) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        let num = |v: String| v.parse::<u64>().map_err(|e| format!("{flag}: {e}"));
        match flag.as_str() {
            "--socket" => a.socket = Some(val()?.into()),
            "--config" => a.config = Some(val()?.into()),
            "--profiles" => a.profiles = Some(val()?.into()),
            "--service" => a.service = Some(val()?),
            "--backend" => a.backend = Some(val()?),
            "--service-dir" => a.service_dir = Some(val()?.into()),
            "--target" => a.target = Some(val()?.into()),
            "--bundle" => a.bundle = Some(val()?.into()),
            "--no-logs" => a.no_logs = true,
            "--log-lines" => a.log_lines = Some(num(val()?)? as usize),
            "--binary" => a.binary = Some(val()?.into()),
            "--package" => a.package = Some(val()?.into()),
            "--rollback-package" => a.rollback_package = Some(val()?.into()),
            "--health-timeout-ms" => a.health_timeout_ms = Some(num(val()?)?),
            "--dns-link" => a.dns_link = Some(val()?),
            "--killswitch-table" => a.killswitch_table = Some(val()?),
            "--guard-file" => a.guard_files.push(val()?.into()),
            "--no-nudge" => a.no_nudge = true,
            "--accept-peer-loss" => a.accept_peer_loss = true,
            "--json" => a.json = true,
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    if a.command == "upgrade" && a.binary.is_some() == a.package.is_some() {
        return Err("upgrade needs exactly one of --binary or --package".into());
    }
    if a.rollback_package.is_some() != a.package.is_some() {
        return Err(
            "--package needs --rollback-package (the package to reinstall if the upgrade fails)"
                .into(),
        );
    }
    Ok(a)
}

fn backend(a: &Args) -> Result<Option<ServiceBackend>, String> {
    let service = a.service.clone().unwrap_or_else(|| "yipd".into());
    Ok(match a.backend.as_deref() {
        None => match &a.service_dir {
            Some(d) => Some(ServiceBackend::runit(d)),
            None => ServiceBackend::detect(&service),
        },
        Some("systemd") => Some(ServiceBackend::systemd(service)),
        Some("openrc") => Some(ServiceBackend::openrc(service)),
        Some("runit") => {
            Some(ServiceBackend::runit(a.service_dir.clone().unwrap_or_else(
                || PathBuf::from("/var/service").join(&service),
            )))
        }
        Some(other) => return Err(format!("unknown backend '{other}'")),
    })
}

/// The value of the first `key=` (or alias) line of a yipd config.
fn config_value(config: &Path, keys: &[&str]) -> Option<String> {
    std::fs::read_to_string(config)
        .ok()?
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once('=')?;
            keys.contains(&k.trim())
                .then(|| v.trim().trim_matches(['"', '\'']).to_string())
        })
        .filter(|v| !v.is_empty())
}

/// `device=` from the yipd config: the tunnel link whose DNS must survive.
fn config_device(config: &Path) -> Option<String> {
    config_value(config, &["device"])
}

fn config_path(a: &Args) -> PathBuf {
    a.config
        .clone()
        .unwrap_or_else(|| PathBuf::from("/etc/yip/yipd.conf"))
}

/// The control socket: `--socket`, else yipd's own `control_socket=`, else
/// the trusted default (`$YIP_SOCKET` or /run/yipd/yip.sock; never /tmp).
/// Whatever the path, the client only talks to a socket owned and served by
/// root (or `$YIP_DAEMON_UID`): an untrusted socket fails the health check.
fn control_client(a: &Args) -> IpcClient {
    let path = a
        .socket
        .clone()
        .or_else(|| {
            config_value(&config_path(a), &["control_socket", "control"]).map(PathBuf::from)
        })
        .unwrap_or_else(IpcClient::default_socket_path);
    IpcClient::new(path)
}

async fn doctor_cmd(a: &Args, client: &IpcClient) -> Result<i32, String> {
    let runner = SystemRunner::default();
    let opts = DoctorOptions {
        yipd_config: a
            .config
            .clone()
            .unwrap_or_else(|| DoctorOptions::default().yipd_config),
        profiles: a.profiles.clone(),
        include_logs: !a.no_logs,
        log_lines: a.log_lines.unwrap_or(200),
        backend: backend(a)?,
        daemon_binary: a.target.clone(),
    };
    let (entries, secrets) = doctor::collect(
        &opts,
        &runner,
        client,
        &Redactor::new().with_names(doctor::host_names()),
    )
    .await;
    match &a.bundle {
        Some(path) => {
            doctor::write_bundle(path, &entries, &secrets).map_err(|e| e.to_string())?;
            println!(
                "wrote {} ({} files, redacted; {} secret encodings checked)",
                path.display(),
                entries.len(),
                secrets.len()
            );
        }
        None => {
            for e in entries.iter().filter(|e| {
                ["versions.txt", "service.txt", "control/status.json"].contains(&e.name.as_str())
            }) {
                println!("== {}\n{}", e.name, e.data.trim_end());
            }
            println!("\n(run with --bundle OUT.tar.gz for the full redacted archive)");
        }
    }
    Ok(0)
}

async fn upgrade_cmd(a: &Args, client: &IpcClient) -> Result<i32, String> {
    let runner: Arc<dyn CommandRunner> = Arc::new(SystemRunner::default());
    let backend =
        backend(a)?.ok_or("no systemd, OpenRC or runit service for yipd found; pass --backend")?;
    let target = a
        .target
        .clone()
        .or_else(|| backend.daemon_binary(runner.as_ref()))
        .ok_or("cannot tell which yipd binary the service runs; pass --target")?;
    let source = match (&a.binary, &a.package) {
        (Some(b), _) => UpgradeSource::Binary(b.clone()),
        (_, Some(p)) => UpgradeSource::Package {
            path: p.clone(),
            rollback: a
                .rollback_package
                .clone()
                .ok_or("--package needs --rollback-package")?,
        },
        _ => unreachable!("checked in parse_args"),
    };
    let config = config_path(a);
    let mut plan = UpgradePlan::new(backend, source, target);
    if let Some(ms) = a.health_timeout_ms {
        plan.health_timeout = Some(Duration::from_millis(ms));
    }
    plan.nudge = !a.no_nudge;
    plan.accept_peer_loss = a.accept_peer_loss;
    // run_upgrade says it (a wire-protocol break, an unreadable version)
    // before anything changes, after it checked and locked the binary.
    plan.on_notice = Some(Box::new(|msg: &str| eprintln!("yipc: WARNING: {msg}")));
    // A peer listed without endpoint= dials in: after the restart this node
    // cannot reach it, it comes back on its own schedule.
    plan.dialable = std::fs::read_to_string(&config)
        .ok()
        .map(|t| upgrade::Dialable::from_config(&t));
    plan.guards.push(Box::new(FileGuard::new(config.clone())));
    for p in a.profiles.iter().chain(&a.guard_files) {
        plan.guards.push(Box::new(FileGuard::new(p.clone())));
    }
    // #109's helper owns the kill switch's exit route and the split DNS
    // (with its DNSSEC/DoT settings): let it re-apply them. Without it,
    // keep resolved's per-link DNS by hand.
    let netguard = NetguardGuard::new(runner.clone());
    if !netguard.manages_dns() {
        let link = a
            .dns_link
            .clone()
            .or_else(|| config_device(&config))
            .unwrap_or_else(|| "yip0".into());
        plan.guards.push(Box::new(ResolvedLinkGuard {
            link,
            runner: runner.clone(),
        }));
    }
    plan.guards.push(Box::new(netguard));
    plan.guards.push(Box::new(NftTableGuard::parse(
        a.killswitch_table
            .as_deref()
            .unwrap_or("inet yip_killswitch"),
        runner.clone(),
    )));

    let report = upgrade::run_upgrade(&plan, runner.as_ref(), client)
        .await
        .map_err(|e| e.to_string())?;
    if a.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        let outcome = match &report.outcome {
            UpgradeOutcome::Upgraded => "upgraded".to_string(),
            UpgradeOutcome::InstalledNotStarted => {
                "installed (yipd was stopped and is left stopped)".to_string()
            }
            UpgradeOutcome::RolledBack { reason } => format!("ROLLED BACK ({reason})"),
            UpgradeOutcome::RollbackFailed {
                reason,
                rollback_error,
            } => format!("ROLLBACK FAILED ({reason}; rollback: {rollback_error})"),
            UpgradeOutcome::Refused { reason } => format!("REFUSED, nothing changed ({reason})"),
        };
        println!(
            "{outcome} via {}: {} -> {} in {} ms (downtime {} ms)",
            report.backend,
            report.from_version.as_deref().unwrap_or("?"),
            report.to_version.as_deref().unwrap_or("?"),
            report.total_ms,
            report.downtime_ms,
        );
        for g in &report.guards {
            println!("  guard {}: {:?}", g.guard, g.action);
        }
        for w in &report.warnings {
            println!("  warning: {w}");
        }
    }
    Ok(match report.outcome {
        UpgradeOutcome::Upgraded | UpgradeOutcome::InstalledNotStarted => 0,
        UpgradeOutcome::RolledBack { .. } => 2,
        UpgradeOutcome::RollbackFailed { .. } => 3,
        UpgradeOutcome::Refused { .. } => 4,
    })
}

#[tokio::main]
async fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() || argv.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return;
    }
    if argv[0] == "--version" || argv[0] == "-V" {
        println!("yipc {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("yipc: {e}\n{USAGE}");
            std::process::exit(64);
        }
    };
    let client = control_client(&args);
    let res = match args.command.as_str() {
        "doctor" => doctor_cmd(&args, &client).await,
        _ => upgrade_cmd(&args, &client).await,
    };
    match res {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("yipc: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn parses_doctor_and_upgrade() {
        let a = parse_args(&argv(
            "doctor --bundle /tmp/b.tgz --no-logs --log-lines 10 --socket /s --target /usr/bin/yipd",
        ))
        .unwrap();
        assert_eq!(a.bundle, Some("/tmp/b.tgz".into()));
        assert!(a.no_logs);
        assert_eq!(a.log_lines, Some(10));
        assert_eq!(a.socket, Some("/s".into()));
        assert_eq!(a.target, Some("/usr/bin/yipd".into()));

        let a = parse_args(&argv(
            "upgrade --package new.deb --rollback-package old.deb --health-timeout-ms 3000 \
             --guard-file a --guard-file b --json --no-nudge --backend runit --service-dir /sv/yipd \
             --accept-peer-loss",
        ))
        .unwrap();
        assert!(a.accept_peer_loss);
        assert_eq!(a.package, Some("new.deb".into()));
        assert_eq!(a.rollback_package, Some("old.deb".into()));
        assert_eq!(a.health_timeout_ms, Some(3000));
        assert_eq!(a.guard_files.len(), 2);
        assert!(a.json && a.no_nudge);
        assert_eq!(
            backend(&a).unwrap(),
            Some(ServiceBackend::runit("/sv/yipd"))
        );
    }

    #[test]
    fn rejects_bad_arguments() {
        for bad in [
            "",
            "frobnicate",
            "doctor --bogus",
            "doctor --bundle",
            "doctor --log-lines x",
            "upgrade",
            "upgrade --binary a --package b",
            "upgrade --binary a --rollback-package b",
            "upgrade --package a",
        ] {
            assert!(parse_args(&argv(bad)).is_err(), "{bad}");
        }
        let a = parse_args(&argv("doctor --backend upstart")).unwrap();
        assert!(backend(&a).is_err());
    }

    #[test]
    fn explicit_backends() {
        let a = parse_args(&argv("doctor --backend systemd --service yipd-test")).unwrap();
        assert_eq!(
            backend(&a).unwrap(),
            Some(ServiceBackend::systemd("yipd-test"))
        );
        let a = parse_args(&argv("doctor --backend openrc")).unwrap();
        assert_eq!(backend(&a).unwrap(), Some(ServiceBackend::openrc("yipd")));
        let a = parse_args(&argv("doctor --backend runit")).unwrap();
        assert_eq!(
            backend(&a).unwrap(),
            Some(ServiceBackend::runit("/var/service/yipd"))
        );
    }

    #[test]
    fn reads_device_from_config() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c");
        std::fs::write(&p, "local_public=x\ndevice = \"yip7\"\n").unwrap();
        assert_eq!(config_device(&p).as_deref(), Some("yip7"));
        assert_eq!(config_device(&d.path().join("none")), None);
    }

    #[test]
    fn control_socket_comes_from_flag_then_config_never_tmp() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("yipd.conf");
        std::fs::write(&cfg, "device=yip0\ncontrol_socket=/run/yipd/custom.sock\n").unwrap();
        let conf = cfg.to_string_lossy().to_string();
        let a = parse_args(&argv(&format!("doctor --config {conf}"))).unwrap();
        assert_eq!(
            control_client(&a).socket_path(),
            Path::new("/run/yipd/custom.sock")
        );
        let a = parse_args(&argv(&format!(
            "doctor --config {conf} --socket /run/x.sock"
        )))
        .unwrap();
        assert_eq!(control_client(&a).socket_path(), Path::new("/run/x.sock"));
        std::fs::write(&cfg, "device=yip0\n").unwrap();
        let a = parse_args(&argv(&format!("doctor --config {conf}"))).unwrap();
        assert!(!control_client(&a).socket_path().starts_with("/tmp"));
    }
}
