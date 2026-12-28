//! `yipc doctor --bundle`: a redacted diagnostics archive (#60).
//!
//! yipd has no `doctor` command (`yipctl` offers status, peers, routes,
//! config, ...), so the bundle is assembled here from the control socket, the
//! init system's logs and the host's network state. Structured data goes
//! through [`crate::redact`]'s allowlists (default-deny); free text is
//! scrubbed best-effort. Every file then has the [`SecretSet`] of real
//! secret values stripped (including values in key and state files the
//! config points at), and [`write_bundle`] refuses to write an archive in
//! which any of them still appears.

use crate::errors::YipError;
use crate::ipc::IpcClient;
use crate::redact::{
    Redactor, SecretSet, CONTROL_ALLOW, PROFILE_ALLOW, PROFILE_SECRETS, YIPD_CONFIG_SECRETS,
};
use crate::sysrun::CommandRunner;
use crate::upgrade::ServiceBackend;
use async_trait::async_trait;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The control-socket commands included in the bundle.
pub const CONTROL_COMMANDS: &[&str] = &[
    "status",
    "list_peers",
    "get_routes",
    "get_split_tunnel",
    "cert_status",
];

/// What goes into the bundle.
#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub yipd_config: PathBuf,
    pub profiles: Option<PathBuf>,
    pub include_logs: bool,
    pub log_lines: usize,
    pub backend: Option<ServiceBackend>,
    pub daemon_binary: Option<PathBuf>,
}

impl Default for DoctorOptions {
    fn default() -> Self {
        Self {
            yipd_config: PathBuf::from("/etc/yip/yipd.conf"),
            profiles: None,
            include_logs: true,
            log_lines: 200,
            backend: None,
            daemon_binary: None,
        }
    }
}

/// One file in the bundle, already redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleEntry {
    pub name: String,
    pub data: String,
}

/// Raw control-socket queries.
#[async_trait]
pub trait ControlQuery: Send + Sync {
    async fn query(&self, cmd: &str) -> Result<serde_json::Value, YipError>;
}

#[async_trait]
impl ControlQuery for IpcClient {
    async fn query(&self, cmd: &str) -> Result<serde_json::Value, YipError> {
        self.send_query(&serde_json::json!({ "cmd": cmd })).await
    }
}

/// Values of the secret keys in a yipd config (commented-out ones too), for
/// the [`SecretSet`], plus the secrets in files the config points at.
pub fn yipd_config_secrets(text: &str, secrets: &mut SecretSet) {
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let k = k
                .trim()
                .trim_start_matches(['#', ';', ' '])
                .to_ascii_lowercase();
            let v = v.trim().trim_matches(['"', '\'']).trim();
            let secret_key = YIPD_CONFIG_SECRETS.contains(&k.as_str());
            if secret_key {
                secrets.add_secret(v);
            }
            if v.starts_with('/') && (secret_key || FOLLOWED_FILE_KEYS.contains(&k.as_str())) {
                key_file_secrets(Path::new(v), secret_key, secrets);
            }
        }
    }
}

/// Config keys naming files that can hold secrets (yip-ctrl state, CA
/// material): their secret fields are added to the [`SecretSet`].
pub const FOLLOWED_FILE_KEYS: &[&str] = &["control_state", "cert", "roots", "control_ca"];

/// Secrets in a file the config references: JSON secret fields, `key=value`
/// secret lines, or (for a secret key's own file) the whole content.
fn key_file_secrets(path: &Path, whole_is_secret: bool, secrets: &mut SecretSet) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if !meta.is_file() || meta.len() > 1 << 20 {
        return;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    if whole_is_secret {
        secrets.add_secret(&text);
        for l in text.lines() {
            secrets.add_secret(l);
        }
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
        secrets.add_secret_fields(&v);
    } else {
        yipd_config_secrets_flat(&text, secrets);
    }
}

fn yipd_config_secrets_flat(text: &str, secrets: &mut SecretSet) {
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim().to_ascii_lowercase();
            if YIPD_CONFIG_SECRETS.contains(&k.as_str()) || PROFILE_SECRETS.contains(&k.as_str()) {
                secrets.add_secret(v);
            }
        }
    }
}

/// The machine's hostname (full and short) and the invoking user names, for
/// [`Redactor::with_names`].
pub fn host_names() -> Vec<String> {
    let mut names = Vec::new();
    for f in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(h) = std::fs::read_to_string(f) {
            let h = h.trim().to_string();
            if !h.is_empty() {
                if let Some(short) = h.split('.').next() {
                    names.push(short.to_string());
                }
                names.push(h);
            }
        }
    }
    for var in ["SUDO_USER", "USER", "LOGNAME"] {
        if let Ok(u) = std::env::var(var) {
            if u != "root" {
                names.push(u);
            }
        }
    }
    names
}

fn profile_secrets(v: &serde_json::Value, secrets: &mut SecretSet) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, val) in m {
                if PROFILE_SECRETS.contains(&k.as_str()) {
                    if let Some(s) = val.as_str() {
                        secrets.add_secret(s);
                    }
                }
                profile_secrets(val, secrets);
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| profile_secrets(x, secrets)),
        _ => {}
    }
}

fn run_text(runner: &dyn CommandRunner, program: &str, args: &[&str]) -> String {
    let cmd = std::iter::once(program)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ");
    match runner.run(program, args) {
        Ok(o) if o.success() => format!("$ {cmd}\n{}", o.stdout),
        Ok(o) => format!(
            "$ {cmd}\nexit {}\n{}{}",
            o.code.map_or_else(|| "?".into(), |c| c.to_string()),
            o.stdout,
            o.stderr
        ),
        Err(e) => format!("$ {cmd}\nunavailable: {e}\n"),
    }
}

fn os_release() -> String {
    std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                .map(|v| v.trim_matches('"').to_string())
        })
        .unwrap_or_else(|| std::env::consts::OS.to_string())
}

/// Collect the bundle. Every entry is redacted; nothing returned here holds
/// a value from the returned [`SecretSet`] (checked again by [`write_bundle`]).
pub async fn collect(
    opts: &DoctorOptions,
    runner: &dyn CommandRunner,
    control: &dyn ControlQuery,
    redactor: &Redactor,
) -> (Vec<BundleEntry>, SecretSet) {
    let mut secrets = SecretSet::new();
    let mut entries: Vec<BundleEntry> = Vec::new();
    let mut text = |name: &str, data: String| {
        entries.push(BundleEntry {
            name: name.to_string(),
            data,
        })
    };

    // Secrets first, so every later file can be checked against them.
    let config_text = std::fs::read_to_string(&opts.yipd_config);
    if let Ok(t) = &config_text {
        yipd_config_secrets(t, &mut secrets);
    }
    let profiles_json = opts.profiles.as_ref().map(|p| {
        std::fs::read_to_string(p)
            .map_err(YipError::from)
            .and_then(|t| {
                serde_json::from_str::<serde_json::Value>(&t)
                    .map_err(|e| YipError::Profile(format!("{}: {e}", p.display())))
            })
    });
    if let Some(Ok(v)) = &profiles_json {
        profile_secrets(v, &mut secrets);
    }

    // Versions and host.
    let daemon_bin = opts
        .daemon_binary
        .clone()
        .or_else(|| opts.backend.as_ref().and_then(|b| b.daemon_binary(runner)))
        .unwrap_or_else(|| PathBuf::from("yipd"));
    let mut versions = format!(
        "yipc {}\nos {} ({})\n",
        env!("CARGO_PKG_VERSION"),
        os_release(),
        std::env::consts::ARCH
    );
    versions.push_str(&run_text(
        runner,
        &daemon_bin.to_string_lossy(),
        &["--version"],
    ));
    versions.push_str(&run_text(runner, "uname", &["-srm"]));
    text("versions.txt", redactor.scrub_text(&versions));

    // Service.
    let service = match &opts.backend {
        Some(b) => format!("backend {}\n{}", b.name(), b.status_text(runner)),
        None => "backend: not detected (no systemd, OpenRC or runit service for yipd)\n".into(),
    };
    text("service.txt", redactor.scrub_text(&service));

    // Config.
    let config = match config_text {
        Ok(t) => redactor.redact_yipd_config(&t, &mut secrets),
        Err(e) => format!("unavailable ({}): {e}\n", opts.yipd_config.display()),
    };
    text("yipd.conf.redacted", config);

    // Profiles.
    if let Some(p) = profiles_json {
        let data = match p {
            Ok(v) => {
                let red = redactor.redact_json(&v, PROFILE_ALLOW, &mut secrets);
                serde_json::to_string_pretty(&red).unwrap_or_default()
            }
            Err(e) => redactor.scrub_text(&format!("unavailable: {e}\n")),
        };
        text("profiles.redacted.json", data);
    }

    // Control socket.
    for cmd in CONTROL_COMMANDS {
        let data = match control.query(cmd).await {
            Ok(v) => {
                let red = redactor.redact_json(&v, CONTROL_ALLOW, &mut secrets);
                serde_json::to_string_pretty(&red).unwrap_or_default()
            }
            Err(e) => redactor.scrub_text(&format!("{{\"unavailable\": {:?}}}", e.to_string())),
        };
        text(&format!("control/{cmd}.json"), data);
    }

    // Logs.
    if opts.include_logs {
        let logs = match &opts.backend {
            Some(b) => b
                .logs(runner, opts.log_lines)
                .unwrap_or_else(|e| format!("unavailable: {e}\n")),
            None => "unavailable: no service backend\n".into(),
        };
        text("logs/yipd.log", redactor.scrub_text(&logs));
    } else {
        text("logs/OMITTED", "logs were omitted (--no-logs)\n".into());
    }

    // Network state.
    let net: &[(&str, &str, &[&str])] = &[
        ("net/addresses.txt", "ip", &["-brief", "address"]),
        (
            "net/routes4.txt",
            "ip",
            &["-4", "route", "show", "table", "all"],
        ),
        (
            "net/routes6.txt",
            "ip",
            &["-6", "route", "show", "table", "all"],
        ),
        ("net/rules.txt", "ip", &["rule"]),
        ("net/nft.txt", "nft", &["list", "ruleset"]),
        ("net/resolved.txt", "resolvectl", &["status", "--no-pager"]),
    ];
    for (name, prog, args) in net {
        text(name, redactor.scrub_text(&run_text(runner, prog, args)));
    }

    // Last line of defence: strip any real secret that survived.
    for e in &mut entries {
        e.data = secrets.strip(&e.data);
    }
    let mut manifest = String::from(
        "yip diagnostics bundle\n\
         Redaction: config, profile and control-socket values are kept only for allowlisted\n\
         keys (default-deny). Free text (logs, command output) is scrubbed best-effort: key\n\
         material, credentials, URL queries and BIP39 phrases are removed; IP/MAC addresses,\n\
         this machine's hostname, DNS search domains and home-directory user names become\n\
         per-bundle pseudonyms (<ip4.private-xxxxxx>). Other names in free text may remain;\n\
         review before sharing. Known secret values are removed exactly, in every encoding.\n\nfiles:\n",
    );
    for e in &entries {
        manifest.push_str(&format!("  {} ({} bytes)\n", e.name, e.data.len()));
    }
    entries.insert(
        0,
        BundleEntry {
            name: "MANIFEST.txt".into(),
            data: manifest,
        },
    );
    (entries, secrets)
}

/// The names of entries that contain a secret (empty when the bundle is clean).
pub fn find_leaks(entries: &[BundleEntry], secrets: &SecretSet) -> Vec<String> {
    entries
        .iter()
        .filter(|e| !secrets.find_in(&e.data).is_empty())
        .map(|e| e.name.clone())
        .collect()
}

/// A minimal ustar archive of `entries` (all regular files, mode 0600).
pub fn tar(entries: &[BundleEntry], mtime: u64) -> Vec<u8> {
    fn octal(h: &mut [u8; 512], off: usize, len: usize, v: u64) {
        let s = format!("{:0width$o}\0", v, width = len - 1);
        h[off..off + len].copy_from_slice(s.as_bytes());
    }
    let mut out = Vec::new();
    for e in entries {
        let name = format!("yip-doctor/{}", e.name);
        let mut h = [0u8; 512];
        let nb = name.as_bytes();
        let n = nb.len().min(100);
        h[..n].copy_from_slice(&nb[..n]);
        octal(&mut h, 100, 8, 0o600);
        octal(&mut h, 108, 8, 0);
        octal(&mut h, 116, 8, 0);
        octal(&mut h, 124, 12, e.data.len() as u64);
        octal(&mut h, 136, 12, mtime);
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&b| b as u32).sum();
        let s = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(s.as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(e.data.as_bytes());
        let pad = (512 - e.data.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

/// Write the bundle as a gzip'd tar, refusing to overwrite and refusing if
/// any secret is still present. The file is created 0600.
pub fn write_bundle(
    path: &Path,
    entries: &[BundleEntry],
    secrets: &SecretSet,
) -> Result<(), YipError> {
    let leaks = find_leaks(entries, secrets);
    if !leaks.is_empty() {
        return Err(YipError::Io(format!(
            "refusing to write bundle: secret material found in {}",
            leaks.join(", ")
        )));
    }
    let mtime = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(path)
        .map_err(|e| YipError::Io(format!("creating {}: {e}", path.display())))?;
    let mut gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    gz.write_all(&tar(entries, mtime))?;
    gz.finish()?.sync_all()?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::sysrun::fake::FakeRunner;
    use crate::sysrun::CmdOutput;
    use std::io::Read;

    // Distinct, recognisable secrets: one per secret field.
    const LOCAL_PRIVATE: &str = "a1a1a1a1b2b2b2b2c3c3c3c3d4d4d4d4e5e5e5e5f6f6f6f6a7a7a7a7b8b8b8b8";
    // 128 hex characters, as `local_pq_seed` has.
    const PQ_SEED: &str = "3c4d5e6f3c4d5e6f3c4d5e6f3c4d5e6f3c4d5e6f3c4d5e6f3c4d5e6f3c4d5e6f\
                           7a8b9cad7a8b9cad7a8b9cad7a8b9cad7a8b9cad7a8b9cad7a8b9cad7a8b9cad";
    const MEMBER_SIGN: &str = "0101010102020202030303030404040405050505060606060707070708080808";
    const OBF_PSK: &str = "9f9f9f9f8e8e8e8e7d7d7d7d6c6c6c6c5b5b5b5b4a4a4a4a3939393928282828";
    const CONTROL_TICKET: &str = "yt1-TicketSecretValue-Zx9Qw8Er7Ty6";
    const CONTROL_SIGN: &str = "c0c0c0c0d1d1d1d1e2e2e2e2f3f3f3f3a4a4a4a4b5b5b5b5c6c6c6c6d7d7d7d7";
    const PBK: &str = "5e5e5e5e4d4d4d4d3c3c3c3c2b2b2b2b1a1a1a1a09090909f8f8f8f8e7e7e7e7";
    const SID: &str = "abcdef0123456789";
    const URL_PASS: &str = "UrlPassw0rdSecret";
    const UNKNOWN: &str = "FutureSecretField-QQ77-zz";
    const MNEMONIC: &str =
        "abandon ability able about above absent absorb abstract absurd abuse access accident";
    const PROFILE_LOCAL: &str = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    const PROFILE_SEED: &str = "4b5c6d7e4b5c6d7e4b5c6d7e4b5c6d7e4b5c6d7e4b5c6d7e4b5c6d7e4b5c6d7e\
                                8f9aabbc8f9aabbc8f9aabbc8f9aabbc8f9aabbc8f9aabbc8f9aabbc8f9aabbc";
    const PROFILE_MEMBER: &str = "fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321";
    const PROFILE_PSK: &str = "00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff";
    const PROFILE_TICKET: &str = "ProfileTicket-SECRET-4242-abcd";
    const PROFILE_CTRL_SIGN: &str =
        "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12";
    const UNDERLAY_IP: &str = "203.0.113.77";
    const PEER_IP: &str = "198.51.100.23";

    fn all_secrets() -> Vec<&'static str> {
        vec![
            LOCAL_PRIVATE,
            PQ_SEED,
            MEMBER_SIGN,
            OBF_PSK,
            CONTROL_TICKET,
            CONTROL_SIGN,
            PBK,
            SID,
            URL_PASS,
            UNKNOWN,
            MNEMONIC,
            PROFILE_LOCAL,
            PROFILE_SEED,
            PROFILE_MEMBER,
            PROFILE_PSK,
            PROFILE_TICKET,
            PROFILE_CTRL_SIGN,
        ]
    }

    fn config() -> String {
        format!(
            "# node A\n# local_private={LOCAL_PRIVATE}\n\
             local_private={LOCAL_PRIVATE}\n\
             local_pq_seed={PQ_SEED}\n\
             local_public=c0b221a5986e7d279d9c39040a1db1721ee57f5febb2f6be4a661aa1076e9e8a\n\
             listen={UNDERLAY_IP}:443\n\
             device=yip0\n\
             member_sign_private = \"{MEMBER_SIGN}\"\n\
             obf_psk={OBF_PSK}\n\
             control_url=https://node:{URL_PASS}@ctrl.example/v1?ticket={CONTROL_TICKET}\n\
             control_ticket={CONTROL_TICKET}\n\
             control_sign_private={CONTROL_SIGN}\n\
             rendezvous=reality://rv.example:443?pbk={PBK}&sid={SID}&sni=www.example.com\n\
             future_secret_field={UNKNOWN}\n\
             recovery_phrase={MNEMONIC}\n\
             [peer]\n\
             public_key=5c818c6d1918bb85f8d5daf927c485f1bb14fc7f1cd542723327a9aee1202d15\n\
             endpoint={PEER_IP}:443\n"
        )
    }

    fn profiles() -> String {
        serde_json::json!({
            "profiles": [{
                "id": "p1", "name": "home", "network_id": "net",
                "endpoint": format!("{PEER_IP}:443"),
                "local_private_hex": PROFILE_LOCAL,
                "local_pq_seed_hex": PROFILE_SEED,
                "member_sign_private_hex": PROFILE_MEMBER,
                "obf_psk_hex": PROFILE_PSK,
                "control_ticket": PROFILE_TICKET,
                "control_sign_private_hex": PROFILE_CTRL_SIGN,
                "control_url": format!("https://u:{URL_PASS}@ctrl.example/"),
                "split_tunnel": {"enabled": true, "mode": "Exclude", "cidrs": ["10.9.0.0/16"],
                                 "domains": ["private.example"], "apps": []},
                "some_future_key": UNKNOWN,
            }]
        })
        .to_string()
    }

    struct FakeControl;

    #[async_trait]
    impl ControlQuery for FakeControl {
        async fn query(&self, cmd: &str) -> Result<serde_json::Value, YipError> {
            match cmd {
                "status" => Ok(serde_json::json!({
                    "ok": true, "version": "0.3.0", "node_addr": "fd87:3ce6:d206:c5f4:8559:62a1:9afa:3449",
                    "device": "yip0", "public_key": LOCAL_PRIVATE, "uptime_secs": 9,
                })),
                "list_peers" => Ok(serde_json::json!({
                    "ok": true,
                    "peers": [{"alias": "b", "endpoint": format!("{PEER_IP}:443"), "state": "established",
                               "public_key": [161,161,161,161,178,178,178,178,195,195,195,195,212,212,212,212,
                                              229,229,229,229,246,246,246,246,167,167,167,167,184,184,184,184],
                               "psk": OBF_PSK}]
                })),
                _ => Err(YipError::Ipc(format!(
                    "unknown command {cmd}; ticket={CONTROL_TICKET}"
                ))),
            }
        }
    }

    fn fake_runner() -> FakeRunner {
        FakeRunner::new(|prog, args, _| {
            match (prog, args.first().copied()) {
            ("journalctl", _) => CmdOutput::ok(format!(
                "2026-12-21T10:00:00 yipd: loaded obf_psk={OBF_PSK}\n\
                 2026-12-21T10:00:01 yipd: peer {PEER_IP}:443 key {LOCAL_PRIVATE}\n\
                 2026-12-21T10:00:02 yipd: enroll https://ctrl.example/v1/enroll?ticket={CONTROL_TICKET}\n\
                 2026-12-21T10:00:03 yipd: restored from {MNEMONIC}\n\
                 2026-12-21T10:00:04 yipd: key upper {}\n",
                MEMBER_SIGN.to_uppercase()
            )),
            ("systemctl", Some("show")) => CmdOutput::ok("{ path=/usr/bin/yipd ; }"),
            ("ip", _) => CmdOutput::ok(format!(
                "default via {UNDERLAY_IP} dev eth0\n10.9.0.0/16 dev yip0\nfd00::/8 dev yip0\n"
            )),
            ("nft", _) => CmdOutput::ok(format!(
                "table inet yip_killswitch {{ chain out {{ ip daddr {PEER_IP} udp dport 443 accept }} }}\n"
            )),
            ("resolvectl", _) => CmdOutput::failed(1, "resolved not running"),
            ("/usr/bin/yipd", _) => CmdOutput::ok("yipd 0.3.0\n"),
            _ => CmdOutput::ok(""),
        }
        })
    }

    async fn build(include_logs: bool) -> (tempfile::TempDir, Vec<BundleEntry>, SecretSet) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("yipd.conf");
        let prof = dir.path().join("profiles.json");
        std::fs::write(&cfg, config()).unwrap();
        std::fs::write(&prof, profiles()).unwrap();
        let opts = DoctorOptions {
            yipd_config: cfg,
            profiles: Some(prof),
            include_logs,
            log_lines: 50,
            backend: Some(ServiceBackend::systemd("yipd")),
            daemon_binary: None,
        };
        let (entries, secrets) = collect(
            &opts,
            &fake_runner(),
            &FakeControl,
            &Redactor::with_key([3; 32]),
        )
        .await;
        (dir, entries, secrets)
    }

    /// The security property: no secret, in any form, anywhere in the archive.
    #[tokio::test]
    async fn bundle_contains_no_secret_from_any_field() {
        let (dir, entries, secrets) = build(true).await;
        let out = dir.path().join("bundle.tar.gz");
        write_bundle(&out, &entries, &secrets).unwrap();

        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(&out).unwrap())
            .read_to_end(&mut raw)
            .unwrap();
        let archive = String::from_utf8_lossy(&raw);
        for s in all_secrets() {
            for form in [s.to_string(), s.to_uppercase(), s.to_lowercase()] {
                assert!(!archive.contains(&form), "secret leaked: {form}");
            }
        }
        // The decimal byte-array form of a key from list_peers.
        assert!(!archive.contains("161,161,161,161"));
        // Underlay and overlay addresses are pseudonymised.
        assert!(!archive.contains(UNDERLAY_IP));
        assert!(!archive.contains(PEER_IP));
        assert!(!archive.contains("fd87:3ce6"));
        assert!(find_leaks(&entries, &secrets).is_empty());

        // And the bundle is still useful.
        let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
        for want in [
            "MANIFEST.txt",
            "versions.txt",
            "service.txt",
            "yipd.conf.redacted",
            "profiles.redacted.json",
            "control/status.json",
            "control/list_peers.json",
            "logs/yipd.log",
            "net/routes4.txt",
            "net/nft.txt",
            "net/resolved.txt",
        ] {
            assert!(names.contains(&want), "missing {want}");
        }
        assert!(archive.contains("device=yip0"));
        assert!(archive.contains("\"state\": \"established\""));
        assert!(archive.contains("yipd 0.3.0"));
        assert!(archive.contains("table inet yip_killswitch"));
        assert!(archive.contains("resolved not running"));
        assert!(archive.contains("\"version\": \"0.3.0\""));

        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Never overwrites.
        assert!(write_bundle(&out, &entries, &secrets).is_err());
    }

    #[tokio::test]
    async fn logs_can_be_omitted() {
        let (_d, entries, _) = build(false).await;
        assert!(entries.iter().any(|e| e.name == "logs/OMITTED"));
        assert!(!entries.iter().any(|e| e.name == "logs/yipd.log"));
    }

    #[tokio::test]
    async fn write_refuses_a_leaking_bundle() {
        let mut secrets = SecretSet::new();
        secrets.add(OBF_PSK);
        let entries = vec![BundleEntry {
            name: "x.txt".into(),
            data: format!("oops {OBF_PSK}"),
        }];
        let dir = tempfile::tempdir().unwrap();
        let e = write_bundle(&dir.path().join("b.tar.gz"), &entries, &secrets).unwrap_err();
        assert!(e.to_string().contains("x.txt"));
        assert!(!dir.path().join("b.tar.gz").exists());
    }

    #[tokio::test]
    async fn missing_inputs_are_reported_not_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let opts = DoctorOptions {
            yipd_config: dir.path().join("none.conf"),
            profiles: Some(dir.path().join("none.json")),
            include_logs: true,
            backend: None,
            ..DoctorOptions::default()
        };
        let r = FakeRunner::new(|_, _, _| CmdOutput::failed(127, "not found"));
        let (entries, _) = collect(&opts, &r, &FakeControl, &Redactor::with_key([1; 32])).await;
        let get = |n: &str| entries.iter().find(|e| e.name == n).unwrap().data.clone();
        assert!(get("yipd.conf.redacted").starts_with("unavailable"));
        assert!(get("profiles.redacted.json").contains("unavailable"));
        assert!(get("service.txt").contains("not detected"));
        assert!(get("logs/yipd.log").contains("no service backend"));
        assert!(get("net/nft.txt").contains("exit 127"));
        assert!(get("control/get_routes.json").contains("unavailable"));
        assert!(!get("control/get_routes.json").contains(CONTROL_TICKET));

        // Malformed profiles JSON.
        std::fs::write(dir.path().join("bad.json"), "{not json").unwrap();
        let opts = DoctorOptions {
            profiles: Some(dir.path().join("bad.json")),
            ..opts
        };
        let (entries, _) = collect(&opts, &r, &FakeControl, &Redactor::with_key([1; 32])).await;
        assert!(entries
            .iter()
            .any(|e| e.name == "profiles.redacted.json" && e.data.contains("unavailable")));
    }

    #[test]
    fn tar_layout_is_valid_ustar() {
        let entries = vec![
            BundleEntry {
                name: "a.txt".into(),
                data: "hello".into(),
            },
            BundleEntry {
                name: "b/c.txt".into(),
                data: "x".repeat(600),
            },
        ];
        let t = tar(&entries, 1_700_000_000);
        // header + 1 block, header + 2 blocks, 2 end blocks
        assert_eq!(t.len(), 512 * (2 + 3 + 2));
        assert_eq!(&t[..16], b"yip-doctor/a.txt");
        assert_eq!(&t[257..262], b"ustar");
        // Checksum: header bytes with the checksum field as spaces.
        let mut h = t[..512].to_vec();
        let stored = u32::from_str_radix(std::str::from_utf8(&h[148..154]).unwrap(), 8).unwrap();
        h[148..156].copy_from_slice(b"        ");
        assert_eq!(stored, h.iter().map(|&b| b as u32).sum::<u32>());
        assert_eq!(&t[512..517], b"hello");
    }

    #[test]
    fn config_secret_extraction_includes_commented_keys() {
        let mut s = SecretSet::new();
        yipd_config_secrets(&config(), &mut s);
        assert!(!s.find_in(LOCAL_PRIVATE).is_empty());
        assert!(!s.find_in(CONTROL_TICKET).is_empty());
        assert!(!s.find_in(CONTROL_SIGN).is_empty());
    }

    #[test]
    fn options_default_to_packaged_paths() {
        let d = DoctorOptions::default();
        assert_eq!(d.yipd_config, PathBuf::from("/etc/yip/yipd.conf"));
        assert!(d.include_logs);
        assert_eq!(d.log_lines, 200);
    }

    /// Short secrets, secrets in referenced state/key files, and host
    /// identifiers in free text.
    #[tokio::test]
    async fn short_secrets_key_files_and_host_names_do_not_leak() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("ctrl-state.json");
        std::fs::write(
            &state,
            r#"{"node": {"control_sign_private": "StateFileSigningSeed99", "control_public": "pubok"}}"#,
        )
        .unwrap();
        let psk_file = dir.path().join("psk.key");
        std::fs::write(&psk_file, "PskFromFile77\n").unwrap();
        let cfg = dir.path().join("yipd.conf");
        std::fs::write(
            &cfg,
            format!(
                "obf_psk=x7Q\ncontrol_state={}\nmember_sign_private={}\ndevice=yip0\n",
                state.display(),
                psk_file.display()
            ),
        )
        .unwrap();
        let runner = FakeRunner::new(|prog, _, _| {
            match prog {
            "journalctl" => CmdOutput::ok(
                "2026-12-21T10:00:00 laptop-of-zoa yipd[1]: key x7Q seed StateFileSigningSeed99 \
                 file PskFromFile77 from /home/zoa/.config/yip/profiles.json\n",
            ),
            "resolvectl" => CmdOutput::ok(
                "Link 9 (yip0)\n    DNS Servers: 10.0.0.53\n     DNS Domain: ~corp.example.com home.yip ~.\n",
            ),
            _ => CmdOutput::ok(""),
        }
        });
        let opts = DoctorOptions {
            yipd_config: cfg,
            profiles: None,
            include_logs: true,
            log_lines: 10,
            backend: Some(ServiceBackend::systemd("yipd")),
            daemon_binary: Some("/usr/bin/yipd".into()),
        };
        let r = Redactor::with_key([5; 32]).with_names([
            "laptop-of-zoa".to_string(),
            "zoa".to_string(),
            "x".to_string(),
        ]);
        let (entries, secrets) = collect(&opts, &runner, &FakeControl, &r).await;
        let all: String = entries.iter().map(|e| e.data.as_str()).collect();
        for leak in [
            "x7Q",
            "StateFileSigningSeed99",
            "PskFromFile77",
            "laptop-of-zoa",
            "/home/zoa",
            "corp.example.com",
            "home.yip",
        ] {
            assert!(!all.contains(leak), "{leak} leaked:\n{all}");
        }
        assert!(all.contains("~<domain-"));
        assert!(all.contains(" ~."));
        assert!(all.contains("/home/<user-"));
        assert!(find_leaks(&entries, &secrets).is_empty());
        assert!(entries[0].data.contains("best-effort"));
        // host_names() never panics and never returns root.
        assert!(!host_names().contains(&"root".to_string()));
    }
}
