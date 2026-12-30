//! Network-namespace integration tests for the kill switch and the
//! resolv.conf DNS fallback. They need `ip`, `nft`, `python3` and uid 0 in
//! their user namespace, so they are skipped unless `YIP_NETGUARD_NETNS=1`
//! is set. Everything happens inside throwaway network namespaces; the
//! host's firewall, routes and resolv.conf are never touched (the DNS test
//! checks the host file is unchanged).
//!
//! Run without sudo, in a user namespace of its own (a tmpfs on /run holds
//! the `ip netns` mounts):
//! ```sh
//! cargo test -p yip-netguard --test netns --no-run
//! unshare -Urnm --propagation private sh -c \
//!   'mount -t tmpfs run /run && mkdir /run/netns &&
//!    YIP_NETGUARD_NETNS=1 exec target/debug/deps/netns-<hash> --test-threads=1 --nocapture'
//! ```
//! A user namespace cannot create cgroups, so the checks that need one for
//! "yipd" print `SKIPPED (cgroup)` and are left out. CI runs the tests as
//! root with `YIP_NETGUARD_NETNS_CGROUP=1`, which makes them mandatory.
//!
//! `YIP_NETGUARD_TEST_HELPER` runs another `yip-netguard` binary instead of
//! this build's, for instance an older one, to see these tests fail on it.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The helper under test.
fn helper_bin() -> String {
    std::env::var("YIP_NETGUARD_TEST_HELPER")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_yip-netguard").to_string())
}

fn enabled() -> bool {
    if std::env::var("YIP_NETGUARD_NETNS").as_deref() != Ok("1") {
        eprintln!("skipped: set YIP_NETGUARD_NETNS=1 (see the file header)");
        return false;
    }
    let uid = Command::new("id").arg("-u").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&uid.stdout).trim(),
        "0",
        "YIP_NETGUARD_NETNS=1 needs uid 0: root, or unshare -Ur"
    );
    true
}

/// Creates a throwaway cgroup to stand in for yipd.service's. `None`, said
/// loudly, where cgroups cannot be created (a user namespace), unless
/// `YIP_NETGUARD_NETNS_CGROUP=1` makes them mandatory.
fn make_cgroup(name: &str) -> Option<PathBuf> {
    let dir = PathBuf::from("/sys/fs/cgroup").join(name);
    match std::fs::create_dir(&dir) {
        Ok(()) => Some(dir),
        Err(e) => {
            assert!(
                std::env::var("YIP_NETGUARD_NETNS_CGROUP").as_deref() != Ok("1"),
                "YIP_NETGUARD_NETNS_CGROUP=1 but {} cannot be created: {e}",
                dir.display()
            );
            eprintln!(
                "SKIPPED (cgroup): cannot create {} ({e}); the checks of yipd's cgroup match did not run",
                dir.display()
            );
            None
        }
    }
}

struct Out {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn run(program: &str, args: &[&str], envs: &[(&str, &str)]) -> Out {
    let out = Command::new(program)
        .args(args)
        .envs(envs.iter().copied())
        .output()
        .unwrap_or_else(|e| panic!("{program} {args:?}: {e}"));
    Out {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn must(program: &str, args: &[&str]) -> String {
    let o = run(program, args, &[]);
    assert!(o.ok, "{program} {args:?} failed: {}", o.stderr);
    o.stdout
}

/// Runs `args` inside namespace `ns`.
fn ns_run(ns: &str, args: &[&str], envs: &[(&str, &str)]) -> Out {
    let mut full = vec!["netns", "exec", ns];
    full.extend_from_slice(args);
    run("ip", &full, envs)
}

fn ns_must(ns: &str, args: &[&str]) -> String {
    let o = ns_run(ns, args, &[]);
    assert!(o.ok, "[{ns}] {args:?} failed: {}{}", o.stdout, o.stderr);
    o.stdout
}

fn ns_spawn(ns: &str, args: &[&str]) -> Child {
    Command::new("ip")
        .args(["netns", "exec", ns])
        .args(args)
        .stdin(Stdio::null())
        .spawn()
        .unwrap()
}

/// `ip netns exec` remounts /sys for the namespace, which drops the cgroup2
/// mount under it. This prefix mounts cgroup2 again in that command's own
/// (private) mount namespace, so the helper and nft can resolve cgroup paths.
const WITH_CGROUP2: [&str; 4] = [
    "sh",
    "-c",
    "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 cgroup2 /sys/fs/cgroup || exit 97; exec \"$@\"",
    "sh",
];

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {what}");
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

/// Deletes the namespaces (which removes their interfaces, routes, rules and
/// nft tables) and kills helper processes, even when a test panics.
struct Cleanup {
    namespaces: Vec<String>,
    children: Vec<Child>,
    dirs: Vec<PathBuf>,
    cgroups: Vec<PathBuf>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
        for ns in &self.namespaces {
            // Everything still running in it (a watcher's `nft monitor`
            // outlives the watcher), then the namespace.
            if let Ok(out) = Command::new("ip").args(["netns", "pids", ns]).output() {
                for pid in String::from_utf8_lossy(&out.stdout).split_whitespace() {
                    let _ = Command::new("kill").args(["-KILL", pid]).status();
                }
            }
            let _ = Command::new("ip").args(["netns", "del", ns]).status();
        }
        // Empty once their processes are gone; rmdir is how cgroups go away.
        for cg in &self.cgroups {
            for _ in 0..50 {
                if std::fs::remove_dir(cg).is_ok() || !cg.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        for d in &self.dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// Installs the policy routing an earlier version (a1b261e) armed with: the
/// two rules and the `unreachable` default in table 31081.
fn install_old_routing(ns: &str) {
    for fam in ["-4", "-6"] {
        ns_must(
            ns,
            &[
                "ip",
                fam,
                "route",
                "replace",
                "unreachable",
                "default",
                "table",
                "31081",
                "metric",
                "4278198272",
            ],
        );
        ns_must(
            ns,
            &[
                "ip",
                fam,
                "rule",
                "add",
                "table",
                "main",
                "suppress_prefixlength",
                "0",
                "priority",
                "31080",
            ],
        );
        ns_must(
            ns,
            &[
                "ip", fam, "rule", "add", "not", "fwmark", "0x7969", "table", "31081", "priority",
                "31081",
            ],
        );
    }
}

/// No kill-switch `ip rule`s and no routes in its table, in either family.
fn assert_no_routing(ns: &str) {
    for fam in ["-4", "-6"] {
        let rules = ns_must(ns, &["ip", fam, "rule", "show"]);
        assert!(
            !rules.contains("31080:") && !rules.contains("31081:"),
            "{fam}: {rules}"
        );
        let routes = ns_run(ns, &["ip", fam, "route", "show", "table", "31081"], &[]);
        assert!(routes.stdout.trim().is_empty(), "{fam}: {}", routes.stdout);
    }
}

const FAKE_YIPD: &str = r#"
import fcntl, os, struct, subprocess, sys
TUNSETIFF = 0x400454ca
fd = os.open("/dev/net/tun", os.O_RDWR)
# Not persistent: the interface disappears when this process dies, as yipd's does.
fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", b"yip0", 0x0001 | 0x1000))
subprocess.check_call(["ip", "addr", "add", "10.232.0.2/24", "dev", "yip0"])
subprocess.check_call(["ip", "link", "set", "yip0", "up"])
log = open(sys.argv[1], "a")
open(sys.argv[1] + ".ready", "w").close()
while True:
    pkt = os.read(fd, 65535)
    if pkt and pkt[0] >> 4 == 4:
        log.write(".".join(str(b) for b in pkt[16:20]) + "\n")
        log.flush()
"#;

const LISTENER: &str = r#"
import select, socket, sys
log = open(sys.argv[1], "a")
socks = []
for fam, addr, port in [(socket.AF_INET, "0.0.0.0", 8080), (socket.AF_INET, "0.0.0.0", 4500),
                        (socket.AF_INET, "0.0.0.0", 4501), (socket.AF_INET6, "::", 8080)]:
    s = socket.socket(fam, socket.SOCK_DGRAM)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, port))
    socks.append(s)
t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind(("0.0.0.0", 8080))
t.listen(8)
open(sys.argv[1] + ".ready", "w").close()
while True:
    ready, _, _ = select.select(socks + [t], [], [])
    for s in ready:
        if s is t:
            c, _ = t.accept()
            log.write("tcp\n")
            c.close()
        else:
            data, _ = s.recvfrom(2048)
            log.write(data.decode() + "\n")
        log.flush()
"#;

const PROBE: &str = r#"
import socket, sys
kind, host, port, payload = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
sport = int(sys.argv[5]) if len(sys.argv) > 5 else 0
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
try:
    if kind == "udp":
        s = socket.socket(fam, socket.SOCK_DGRAM)
        if sport:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", sport))
        s.sendto(payload.encode(), (host, port))
    elif kind == "tcp":
        s = socket.create_connection((host, port), timeout=1)
    else:  # loopback round trip
        r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        r.bind(("127.0.0.1", 0))
        r.settimeout(1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(payload.encode(), r.getsockname())
        assert r.recv(100).decode() == payload
    print("sent")
except Exception as e:
    print("error", e)
"#;

struct KillSwitchLab {
    client: String,
    dir: PathBuf,
    listener_log: PathBuf,
    tun_log: PathBuf,
    state_dir: PathBuf,
    run_dir: PathBuf,
    yipd_conf: PathBuf,
    cgroup: String,
    /// A real cgroup stands in for yipd's (not in a user namespace).
    cgroups: bool,
}

impl KillSwitchLab {
    fn probe(&self, kind: &str, host: &str, port: u16, payload: &str) -> String {
        let script = self.dir.join("probe.py");
        let port = port.to_string();
        ns_run(
            &self.client,
            &[
                "python3",
                script.to_str().unwrap(),
                kind,
                host,
                &port,
                payload,
            ],
            &[],
        )
        .stdout
        .trim()
        .to_string()
    }

    fn env(&self) -> [(&str, &str); 4] {
        [
            ("YIP_NETGUARD_STATE_DIR", self.state_dir.to_str().unwrap()),
            ("YIP_NETGUARD_RUN_DIR", self.run_dir.to_str().unwrap()),
            ("YIP_NETGUARD_YIPD_CONF", self.yipd_conf.to_str().unwrap()),
            ("YIP_NETGUARD_YIPD_CGROUP", self.cgroup.as_str()),
        ]
    }

    /// The command prefix: cgroup2 mounted again where there are cgroups.
    fn prefix(&self) -> Vec<&'static str> {
        if self.cgroups {
            WITH_CGROUP2.to_vec()
        } else {
            Vec::new()
        }
    }

    fn helper(&self, args: &[&str]) -> Out {
        let bin = helper_bin();
        let mut full = self.prefix();
        full.push(&bin);
        full.extend_from_slice(args);
        ns_run(&self.client, &full, &self.env())
    }

    /// Starts `yip-netguard killswitch watch` in the client namespace,
    /// polling every second.
    fn spawn_watcher(&self) -> Child {
        self.spawn_watcher_every("1")
    }

    /// Starts the watcher with a poll interval of `secs`.
    fn spawn_watcher_every(&self, secs: &str) -> Child {
        Command::new("ip")
            .args(["netns", "exec", &self.client])
            .args(self.prefix())
            .arg(helper_bin())
            .args(["killswitch", "watch", "--interval", secs])
            .envs(self.env())
            .stdin(Stdio::null())
            .spawn()
            .unwrap()
    }

    /// A UDP probe from a process inside "yipd's" cgroup, sent from local
    /// port `sport` (0: an ephemeral port).
    fn probe_as_yipd(&self, host: &str, port: u16, payload: &str, sport: u16) -> String {
        let script = format!(
            "echo $$ > /sys/fs/cgroup/{}/cgroup.procs && exec python3 {} udp {host} {port} {payload} {sport}",
            self.cgroup,
            self.dir.join("probe.py").display()
        );
        let mut full = WITH_CGROUP2.to_vec();
        full.extend_from_slice(&["sh", "-c", &script]);
        let o = ns_run(&self.client, &full, &[]);
        if !o.stderr.is_empty() {
            eprintln!("probe_as_yipd: {}", o.stderr.trim());
        }
        o.stdout.trim().to_string()
    }

    fn log_has(path: &Path, line: &str) -> bool {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(1) {
            if read(path).lines().any(|l| l == line) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    /// Whether the far side received `payload` (waits up to 1 s for it).
    fn received(&self, payload: &str) -> bool {
        Self::log_has(&self.listener_log, payload)
    }

    /// Whether the fake yipd read a packet for `dst` from the tunnel.
    fn tunnel_saw(&self, dst: &str) -> bool {
        Self::log_has(&self.tun_log, dst)
    }

    fn status(&self) -> serde_json::Value {
        let o = self.helper(&["killswitch", "status"]);
        assert!(o.ok, "status failed: {}", o.stderr);
        serde_json::from_str(o.stdout.trim()).unwrap()
    }
}

#[test]
fn kill_switch_blocks_non_tunnel_egress_after_yipd_dies() {
    if !enabled() {
        return;
    }
    let id = std::process::id();
    let client = format!("ygk-c{id}");
    let net = format!("ygk-n{id}");
    let dir = tempfile::tempdir().unwrap().keep();
    let mut cleanup = Cleanup {
        namespaces: vec![client.clone(), net.clone()],
        children: vec![],
        dirs: vec![dir.clone()],
        cgroups: vec![],
    };
    for (name, body) in [
        ("fake_yipd.py", FAKE_YIPD),
        ("listener.py", LISTENER),
        ("probe.py", PROBE),
    ] {
        std::fs::write(dir.join(name), body).unwrap();
    }

    // client ns (veth-c 10.231.0.2, fd31::2) <-> net ns (veth-n 10.231.0.1,
    // fd31::1, plus the "peer" 10.231.0.9).
    must("ip", &["netns", "add", &client]);
    must("ip", &["netns", "add", &net]);
    must(
        "ip",
        &[
            "-n", &client, "link", "add", "veth-c", "type", "veth", "peer", "name", "veth-n",
            "netns", &net,
        ],
    );
    for (ns, dev, v4s, v6) in [
        (&client, "veth-c", vec!["10.231.0.2/24"], "fd31::2/64"),
        (
            &net,
            "veth-n",
            vec!["10.231.0.1/24", "10.231.0.9/24"],
            "fd31::1/64",
        ),
    ] {
        for v4 in v4s {
            must("ip", &["-n", ns, "addr", "add", v4, "dev", dev]);
        }
        must(
            "ip",
            &["-n", ns, "-6", "addr", "add", v6, "dev", dev, "nodad"],
        );
        must("ip", &["-n", ns, "link", "set", dev, "up"]);
        must("ip", &["-n", ns, "link", "set", "lo", "up"]);
    }
    must(
        "ip",
        &[
            "-n",
            &client,
            "route",
            "add",
            "default",
            "via",
            "10.231.0.1",
        ],
    );

    let mut lab = KillSwitchLab {
        client: client.clone(),
        dir: dir.clone(),
        listener_log: dir.join("listener.log"),
        tun_log: dir.join("tun.log"),
        state_dir: dir.join("state"),
        run_dir: dir.join("run"),
        yipd_conf: dir.join("yipd.conf"),
        cgroup: format!("ygk-{id}"),
        cgroups: false,
    };
    // yipd's config names its peer; the helper takes the static underlay
    // set from it. A throwaway cgroup stands in for yipd.service's.
    std::fs::write(
        &lab.yipd_conf,
        "device=yip0\nlisten=0.0.0.0:4600\n[peer]\nendpoint=10.231.0.9:4500\n[peer]\nendpoint=peer.invalid:4502\n",
    )
    .unwrap();
    if let Some(cg_dir) = make_cgroup(&lab.cgroup) {
        cleanup.cgroups.push(cg_dir);
        lab.cgroups = true;
    }
    cleanup.children.push(ns_spawn(
        &net,
        &[
            "python3",
            dir.join("listener.py").to_str().unwrap(),
            lab.listener_log.to_str().unwrap(),
        ],
    ));
    wait_for("listener", || dir.join("listener.log.ready").exists());

    // Unarmed: plain egress works (so the blocked results below mean something).
    assert_eq!(lab.probe("udp", "10.231.0.1", 8080, "pre-arm"), "sent");
    assert!(lab.received("pre-arm"), "baseline egress must work");

    // "yipd" up with its tunnel.
    let mut yipd = ns_spawn(
        &client,
        &[
            "python3",
            dir.join("fake_yipd.py").to_str().unwrap(),
            lab.tun_log.to_str().unwrap(),
        ],
    );
    wait_for("fake yipd", || dir.join("tun.log.ready").exists());

    let arm = ["killswitch", "arm", "--tunnel", "yip0"];
    // Never arm in the root namespace: that would cut the host's network.
    assert_eq!(
        ns_must(&client, &["ip", "netns", "identify"]).trim(),
        client,
        "the helper must run inside the test namespace"
    );
    let o = lab.helper(&arm);
    assert!(o.ok, "arm failed: {}", o.stderr);
    let st = lab.status();
    assert_eq!(st["armed"], true);
    assert!(st["error"].is_null(), "{st}");
    // No policy routing: the table alone blocks.
    assert_no_routing(&client);
    // The summary the app reads without the helper.
    let summary: serde_json::Value =
        serde_json::from_str(&read(&lab.run_dir.join("status.json"))).unwrap();
    assert_eq!(summary["armed"], true, "{summary}");
    assert!(!summary.to_string().contains("10.231.0.9"), "{summary}");

    // Armed, yipd running.
    assert!(lab
        .probe("udp", "10.231.0.1", 8080, "armed-leak")
        .starts_with("error"));
    assert!(lab
        .probe("tcp", "10.231.0.1", 8080, "x")
        .starts_with("error"));
    assert!(lab
        .probe("udp", "fd31::1", 8080, "armed-leak6")
        .starts_with("error"));
    assert_eq!(
        lab.probe("udp", "10.231.0.9", 4500, "armed-underlay"),
        "sent"
    );
    assert!(lab
        .probe("udp", "10.231.0.9", 4501, "armed-other-port")
        .starts_with("error"));
    assert_eq!(lab.probe("loop", "127.0.0.1", 0, "loopback"), "sent");
    // Mesh traffic goes into the tunnel; internet traffic (no exit node)
    // goes nowhere.
    assert_eq!(lab.probe("udp", "10.232.0.7", 9, "mesh"), "sent");
    assert!(lab
        .probe("udp", "198.51.100.1", 9, "internet")
        .starts_with("error"));
    assert!(
        lab.tunnel_saw("10.232.0.7"),
        "mesh traffic enters the tunnel"
    );
    assert!(!lab.tunnel_saw("198.51.100.1"));
    // The underlay packet reached the peer over the physical link.
    assert!(lab.received("armed-underlay"));
    assert!(!lab.tunnel_saw("10.231.0.9"));
    assert!(!lab.received("armed-leak"));
    assert!(!lab.received("armed-leak6"));
    assert!(!lab.received("armed-other-port"));
    assert!(!read(&lab.listener_log).contains("tcp"));
    if lab.cgroups {
        // yipd's tunnel socket (its cgroup, from its listen port) reaches a
        // peer port that is in no static set: endpoints yipd learns at
        // runtime keep working.
        assert_eq!(
            lab.probe_as_yipd("10.231.0.9", 4501, "yipd-learned-peer", 4600),
            "sent"
        );
        assert!(lab.received("yipd-learned-peer"));
        assert!(!lab.tunnel_saw("10.231.0.9"));
        // yipd's other sockets do not get a pass: a DNS forward (ephemeral
        // source port) to a non-underlay address is dropped like anything else.
        assert!(lab
            .probe_as_yipd("10.231.0.1", 8080, "yipd-dns-forward", 0)
            .starts_with("error"));
        assert!(!lab.received("yipd-dns-forward"));
    } else {
        eprintln!("SKIPPED (cgroup): yipd's runtime-learned peer and its other sockets");
    }
    // The host-name peer in yipd.conf was never resolved into the global set.
    let table = ns_must(&client, &["nft", "list", "table", "inet", "yip_killswitch"]);
    assert!(table.contains("10.231.0.9 . 4500"), "{table}");
    assert!(!table.contains("4502"), "{table}");

    // The watcher keeps it in force from here on.
    cleanup.children.push(lab.spawn_watcher());

    // yipd dies; its tunnel goes with it.
    yipd.kill().unwrap();
    yipd.wait().unwrap();
    wait_for("yip0 to disappear", || {
        !ns_run(&client, &["ip", "link", "show", "yip0"], &[]).ok
    });

    let blocked_before = lab.status()["status"]["blocked_packets"].as_u64().unwrap();
    assert!(lab
        .probe("udp", "10.231.0.1", 8080, "dead-leak")
        .starts_with("error"));
    assert!(lab
        .probe("tcp", "10.231.0.1", 8080, "x")
        .starts_with("error"));
    assert!(lab
        .probe("udp", "fd31::1", 8080, "dead-leak6")
        .starts_with("error"));
    // Internet-bound traffic is dropped by the table, tunnel or not.
    assert!(lab
        .probe("udp", "198.51.100.1", 8080, "dead-internet")
        .starts_with("error"));
    // The underlay stays open so a restarted yipd can reconnect.
    assert_eq!(
        lab.probe("udp", "10.231.0.9", 4500, "dead-underlay"),
        "sent"
    );
    assert!(lab.received("dead-underlay"));
    assert!(!lab.received("dead-leak"));
    assert!(!lab.received("dead-leak6"));
    assert!(!lab.received("dead-internet"));
    assert!(!read(&lab.listener_log).contains("tcp"));
    let st = lab.status();
    assert_eq!(st["armed"], true, "the table outlives yipd");

    // A firewall reload that flushes everything: the watcher re-arms.
    ns_must(&client, &["nft", "flush", "ruleset"]);
    wait_for("the watcher to re-arm after flush ruleset", || {
        ns_run(&client, &["nft", "list", "tables"], &[])
            .stdout
            .contains("yip_killswitch")
    });
    assert!(lab
        .probe("udp", "10.231.0.1", 8080, "after-flush-leak")
        .starts_with("error"));
    assert!(!lab.received("after-flush-leak"));
    assert!(st["status"]["blocked_packets"].as_u64().unwrap() > blocked_before);

    // Re-arming (a GUI restart, new peers) is idempotent: still one table
    // and one copy of each rule.
    let o = lab.helper(&arm);
    assert!(o.ok, "re-arm failed: {}", o.stderr);
    let o = lab.helper(&arm);
    assert!(o.ok);
    let tables = ns_must(&client, &["nft", "list", "tables"]);
    assert_eq!(tables.matches("yip_killswitch").count(), 1, "{tables}");
    assert_no_routing(&client);
    assert!(lab
        .probe("udp", "10.231.0.1", 8080, "rearmed-leak")
        .starts_with("error"));
    assert!(!lab.received("rearmed-leak"));

    // yipd comes back: mesh traffic enters its new tunnel.
    let _ = std::fs::remove_file(dir.join("tun.log.ready"));
    cleanup.children.push(ns_spawn(
        &client,
        &[
            "python3",
            dir.join("fake_yipd.py").to_str().unwrap(),
            lab.tun_log.to_str().unwrap(),
        ],
    ));
    wait_for("restarted fake yipd", || dir.join("tun.log.ready").exists());
    wait_for("mesh traffic to enter the restarted tunnel", || {
        lab.probe("udp", "10.232.0.8", 9, "after-restart");
        read(&lab.tun_log).lines().any(|l| l == "10.232.0.8")
    });
    assert!(lab
        .probe("udp", "10.231.0.1", 8080, "restarted-leak")
        .starts_with("error"));
    assert!(!lab.received("restarted-leak"));

    // Allow LAN: the on-link private network is reachable, DNS to it is
    // not, and the "internet" still is not.
    let lan_arm = ["killswitch", "arm", "--tunnel", "yip0", "--allow-lan"];
    let o = lab.helper(&lan_arm);
    assert!(o.ok, "arm --allow-lan failed: {}", o.stderr);
    assert_eq!(lab.probe("udp", "10.231.0.1", 8080, "lan-ok"), "sent");
    assert!(
        lab.received("lan-ok"),
        "--allow-lan must let LAN traffic out"
    );
    assert!(lab
        .probe("udp", "10.231.0.1", 53, "lan-dns")
        .starts_with("error"));
    assert!(lab.status()["error"].is_null());

    // Forwarded traffic, from a "container" namespace behind the client.
    let cont = format!("ygk-f{id}");
    must("ip", &["netns", "add", &cont]);
    cleanup.namespaces.push(cont.clone());
    must(
        "ip",
        &[
            "-n", &client, "link", "add", "veth-f", "type", "veth", "peer", "name", "veth-p",
            "netns", &cont,
        ],
    );
    must(
        "ip",
        &[
            "-n",
            &client,
            "addr",
            "add",
            "10.233.0.1/24",
            "dev",
            "veth-f",
        ],
    );
    must("ip", &["-n", &client, "link", "set", "veth-f", "up"]);
    must(
        "ip",
        &["-n", &cont, "addr", "add", "10.233.0.2/24", "dev", "veth-p"],
    );
    must("ip", &["-n", &cont, "link", "set", "veth-p", "up"]);
    must("ip", &["-n", &cont, "link", "set", "lo", "up"]);
    must(
        "ip",
        &["-n", &cont, "route", "add", "default", "via", "10.233.0.1"],
    );
    must(
        "ip",
        &[
            "-n",
            &net,
            "route",
            "add",
            "10.233.0.0/24",
            "via",
            "10.231.0.2",
        ],
    );
    ns_must(&client, &["sysctl", "-qw", "net.ipv4.ip_forward=1"]);
    let probe = dir.join("probe.py");
    let from_container = |payload: &str, port: &str| {
        ns_must(
            &cont,
            &[
                "python3",
                probe.to_str().unwrap(),
                "udp",
                "10.231.0.1",
                port,
                payload,
            ],
        )
    };
    from_container("fwd-blocked", "8080");
    assert!(
        !lab.received("fwd-blocked"),
        "forwarding stays blocked without --allow-forward"
    );
    let mut fwd_arm = lan_arm.to_vec();
    fwd_arm.push("--allow-forward");
    let o = lab.helper(&fwd_arm);
    assert!(o.ok, "arm --allow-forward failed: {}", o.stderr);
    from_container("fwd-ok", "8080");
    assert!(
        lab.received("fwd-ok"),
        "--allow-forward must forward to the LAN"
    );

    // Back to the defaults: the LAN is blocked again.
    let o = lab.helper(&arm);
    assert!(o.ok, "re-arm failed: {}", o.stderr);
    assert!(lab
        .probe("udp", "10.231.0.1", 8080, "lan-again")
        .starts_with("error"));
    from_container("fwd-again", "8080");
    assert!(!lab.received("lan-again") && !lab.received("fwd-again"));

    // Disarm restores normal egress and removes everything.
    let o = lab.helper(&["killswitch", "disarm"]);
    assert!(o.ok, "disarm failed: {}", o.stderr);
    let o = lab.helper(&["killswitch", "disarm"]);
    assert!(o.ok, "second disarm must be a no-op: {}", o.stderr);
    assert_eq!(lab.status()["armed"], false);
    assert!(!ns_must(&client, &["nft", "list", "tables"]).contains("yip_killswitch"));
    assert_no_routing(&client);
    assert_eq!(lab.probe("udp", "10.231.0.1", 8080, "disarmed"), "sent");
    assert!(lab.received("disarmed"));
    assert!(!lab.state_dir.join("killswitch.json").exists());
}

const STUB_DNS: &str = r#"
import socket, struct, sys
RECORDS = {"laptop.home.yip": "10.233.0.42", "nas.home.yip": "10.233.0.43"}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 53))
open(sys.argv[2], "w").close()
while True:
    q, addr = s.recvfrom(512)
    tid, flags, qd = struct.unpack(">HHH", q[:6])
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode().lower())
        i += 1 + q[i]
    qtype = struct.unpack(">H", q[i + 1:i + 3])[0]
    question = q[12:i + 5]
    name = ".".join(labels)
    ip = RECORDS.get(name)
    if ip and qtype == 1:
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton(ip)
        resp = struct.pack(">HHHHHH", tid, 0x8580, 1, 1, 0, 0) + question + ans
    elif ip:
        resp = struct.pack(">HHHHHH", tid, 0x8580, 1, 0, 0, 0) + question
    else:
        resp = struct.pack(">HHHHHH", tid, 0x8583, 1, 0, 0, 0) + question
    s.sendto(resp, addr)
"#;

#[test]
fn resolv_conf_fallback_resolves_mesh_names_and_restores() {
    if !enabled() {
        return;
    }
    let host_before = std::fs::read("/etc/resolv.conf").ok();
    let ns = format!("ygk-d{}", std::process::id());
    let dir = tempfile::tempdir().unwrap().keep();
    let mut cleanup = Cleanup {
        namespaces: vec![ns.clone()],
        children: vec![],
        dirs: vec![dir.clone()],
        cgroups: vec![],
    };

    // The helper edits this file (YIP_NETGUARD_RESOLV_CONF), never the
    // host's. Lookups see it bind-mounted over /etc/resolv.conf in their
    // own mount namespace (`ip netns exec` makes one per command), which
    // works as root and in a user namespace alike.
    let etc_ns = dir.join("etc");
    std::fs::create_dir(&etc_ns).unwrap();
    let original = format!(
        "# sentinel {ns}\nsearch example.org\nnameserver 192.0.2.53\noptions timeout:1 attempts:1\n"
    );
    std::fs::write(etc_ns.join("resolv.conf"), &original).unwrap();
    let resolv = etc_ns.join("resolv.conf");
    let resolv_s = resolv.to_str().unwrap().to_string();
    let with_resolv = |args: &[&str]| -> Out {
        let mut full = vec![
            "sh",
            "-c",
            "mount --bind \"$0\" /etc/resolv.conf && exec \"$@\"",
            resolv_s.as_str(),
        ];
        full.extend_from_slice(args);
        ns_run(&ns, &full, &[])
    };

    must("ip", &["netns", "add", &ns]);
    must("ip", &["-n", &ns, "link", "set", "lo", "up"]);
    must("ip", &["-n", &ns, "link", "add", "yip0", "type", "dummy"]);
    must(
        "ip",
        &["-n", &ns, "addr", "add", "10.233.0.1/24", "dev", "yip0"],
    );
    must("ip", &["-n", &ns, "link", "set", "yip0", "up"]);
    let seen = with_resolv(&["cat", "/etc/resolv.conf"]);
    assert!(
        seen.ok && seen.stdout.contains(&format!("sentinel {ns}")),
        "lookups must see the test's resolv.conf: {}{}",
        seen.stdout,
        seen.stderr
    );

    std::fs::write(dir.join("stub.py"), STUB_DNS).unwrap();
    let ready = dir.join("stub.ready");
    cleanup.children.push(ns_spawn(
        &ns,
        &[
            "python3",
            dir.join("stub.py").to_str().unwrap(),
            "10.233.0.1",
            ready.to_str().unwrap(),
        ],
    ));
    wait_for("stub DNS", || ready.exists());

    let state = dir.join("state");
    let env = [
        ("YIP_NETGUARD_STATE_DIR", state.to_str().unwrap()),
        ("YIP_NETGUARD_RESOLV_CONF", resolv_s.as_str()),
    ];
    let getent = |name: &str| with_resolv(&["getent", "hosts", name]);
    let helper = helper_bin();
    assert!(!getent("laptop.home.yip").ok, "not resolvable before apply");

    // The server comes from a yipd `dns status` reply, as it will once
    // yip#375 lands; the domain comes from its mesh_domain.
    let status = r#"{"ok":true,"enabled":true,"listen_addr":"10.233.0.1:53","os_backend":"none","mesh_domain":"home.yip"}"#;
    let apply = [
        helper.as_str(),
        "dns",
        "apply",
        "--link",
        "yip0",
        "--yipd-status",
        status,
        "--backend",
        "resolv-conf",
    ];
    let o = ns_run(&ns, &apply, &env);
    assert!(o.ok, "dns apply failed: {}", o.stderr);
    let o = ns_run(&ns, &apply, &env);
    assert!(o.ok, "second apply failed: {}", o.stderr);
    let applied = read(&etc_ns.join("resolv.conf"));
    assert!(applied.starts_with("# BEGIN yip-netguard"), "{applied}");
    assert_eq!(
        applied.matches("# BEGIN yip-netguard").count(),
        1,
        "{applied}"
    );
    assert!(applied.contains("nameserver 10.233.0.1\nsearch home.yip example.org\n"));

    let o = getent("laptop.home.yip");
    assert!(o.ok, "mesh name must resolve: {}", o.stderr);
    assert!(o.stdout.starts_with("10.233.0.42"), "{}", o.stdout);
    let o = getent("nas");
    assert!(
        o.ok && o.stdout.starts_with("10.233.0.43"),
        "short name via search: {}",
        o.stdout
    );

    // `dns restore` (yipd restarts and upgrades) re-applies the saved
    // config after the managed block was lost.
    std::fs::write(etc_ns.join("resolv.conf"), &original).unwrap();
    assert!(!getent("laptop.home.yip").ok, "lost with the block");
    let o = ns_run(&ns, &[helper.as_str(), "dns", "restore"], &env);
    assert!(o.ok, "dns restore failed: {}", o.stderr);
    assert_eq!(
        read(&etc_ns.join("resolv.conf")),
        applied,
        "restored as applied"
    );
    assert!(getent("laptop.home.yip").ok, "resolves again after restore");

    let o = ns_run(&ns, &[helper.as_str(), "dns", "revert"], &env);
    assert!(o.ok, "dns revert failed: {}", o.stderr);
    assert_eq!(
        read(&etc_ns.join("resolv.conf")),
        original,
        "restored exactly"
    );
    assert!(!getent("laptop.home.yip").ok, "not resolvable after revert");
    assert!(!state.join("dns.json").exists());

    assert_eq!(
        std::fs::read("/etc/resolv.conf").ok(),
        host_before,
        "host resolv.conf untouched"
    );
    drop(cleanup);
}

const FAR_LISTENER: &str = r#"
import select, socket, sys
log = open(sys.argv[1], "a")
udp, tcp = [], []
for fam, addr in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")]:
    for port in (4500, 4501, 9999):
        s = socket.socket(fam, socket.SOCK_DGRAM)
        if fam == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((addr, port))
        udp.append(s)
    t = socket.socket(fam, socket.SOCK_STREAM)
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6:
        t.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    t.bind((addr, 8443))
    t.listen(8)
    tcp.append(t)
open(sys.argv[1] + ".ready", "w").close()
while True:
    ready, _, _ = select.select(udp + tcp, [], [])
    for s in ready:
        if s in tcp:
            c, _ = s.accept()
            log.write("tcp8443\n")
            c.close()
        else:
            data, _ = s.recvfrom(2048)
            log.write(data.decode() + "\n")
        log.flush()
"#;

/// Sends to destinations the kill switch must block, every 20 ms, and
/// counts its rounds in argv[1].
const GENERATOR: &str = r#"
import os, socket, sys, time
targets = [("10.234.0.9", 9999), ("2001:db8:34::9", 9999), ("fd34::9", 9999), ("10.234.0.9", 4501)]
n = 0
while True:
    for host, port in targets:
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        try:
            s = socket.socket(fam, socket.SOCK_DGRAM)
            s.sendto(b"leak", (host, port))
            s.close()
        except OSError:
            pass
    try:
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        t.settimeout(0.02)
        t.connect(("10.234.0.9", 9999))
    except OSError:
        pass
    finally:
        t.close()
    n += 1
    # Replaced in one step: a reader must never see the file while it is empty.
    with open(sys.argv[1] + ".new", "w") as f:
        f.write(str(n))
    os.replace(sys.argv[1] + ".new", sys.argv[1])
    time.sleep(0.02)
"#;

/// Packets the router forwarded from the client other than the allowed
/// underlay and control traffic.
fn router_leaks(router: &str) -> u64 {
    let chain = ns_must(
        router,
        &["nft", "list", "chain", "inet", "ygk_leak", "seen"],
    );
    chain
        .lines()
        .find(|l| l.contains("counter") && !l.contains("accept"))
        .and_then(|l| {
            let mut it = l.split_whitespace();
            it.find(|w| *w == "packets").and_then(|_| it.next())
        })
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no leak counter in:\n{chain}"))
}

/// The peers and the control server sit behind a router, as they do on a
/// real network (the earlier version's `unreachable` policy route made
/// yipd's own sends to them fail before nft saw them). Runs with the
/// client's reverse-path filter off, strict and loose.
#[test]
fn routed_peers_stay_reachable_and_nothing_else_leaks() {
    if !enabled() {
        return;
    }
    for rp in ["0", "1", "2"] {
        routed_lab(rp);
    }
}

fn routed_lab(rp: &str) {
    eprintln!("== routed lab, rp_filter={rp}");
    let id = std::process::id();
    let client = format!("ygr-c{id}-{rp}");
    let router = format!("ygr-r{id}-{rp}");
    let far = format!("ygr-f{id}-{rp}");
    let dir = tempfile::tempdir().unwrap().keep();
    let mut cleanup = Cleanup {
        namespaces: vec![client.clone(), router.clone(), far.clone()],
        children: vec![],
        dirs: vec![dir.clone()],
        cgroups: vec![],
    };
    for (name, body) in [
        ("fake_yipd.py", FAKE_YIPD),
        ("far.py", FAR_LISTENER),
        ("probe.py", PROBE),
        ("gen.py", GENERATOR),
    ] {
        std::fs::write(dir.join(name), body).unwrap();
    }

    // client (veth-c) <-> (veth-r) router (veth-r2) <-> (veth-f) far.
    for ns in [&client, &router, &far] {
        must("ip", &["netns", "add", ns]);
        must("ip", &["-n", ns, "link", "set", "lo", "up"]);
        // No duplicate address detection on the links made below: a
        // tentative link-local address can't send neighbour solicitations,
        // which loses the first IPv6 packets.
        ns_must(
            ns,
            &[
                "sysctl",
                "-qw",
                "net.ipv6.conf.all.accept_dad=0",
                "net.ipv6.conf.default.accept_dad=0",
            ],
        );
    }
    must(
        "ip",
        &[
            "-n", &client, "link", "add", "veth-c", "type", "veth", "peer", "name", "veth-r",
            "netns", &router,
        ],
    );
    must(
        "ip",
        &[
            "-n", &router, "link", "add", "veth-r2", "type", "veth", "peer", "name", "veth-f",
            "netns", &far,
        ],
    );
    for (ns, dev, addrs) in [
        (
            &client,
            "veth-c",
            vec!["10.231.0.2/24", "2001:db8:31::2/64"],
        ),
        (
            &router,
            "veth-r",
            vec!["10.231.0.1/24", "2001:db8:31::1/64"],
        ),
        (
            &router,
            "veth-r2",
            vec!["10.234.0.1/24", "2001:db8:34::1/64", "fd34::1/64"],
        ),
        (
            &far,
            "veth-f",
            vec!["10.234.0.9/24", "2001:db8:34::9/64", "fd34::9/64"],
        ),
    ] {
        for a in addrs {
            if a.contains(':') {
                must(
                    "ip",
                    &["-n", ns, "-6", "addr", "add", a, "dev", dev, "nodad"],
                );
            } else {
                must("ip", &["-n", ns, "addr", "add", a, "dev", dev]);
            }
        }
        must("ip", &["-n", ns, "link", "set", dev, "up"]);
    }
    ns_must(
        &router,
        &[
            "sysctl",
            "-qw",
            "net.ipv4.ip_forward=1",
            "net.ipv6.conf.all.forwarding=1",
        ],
    );
    for (ns, v4, v6) in [
        (&client, "10.231.0.1", "2001:db8:31::1"),
        (&far, "10.234.0.1", "2001:db8:34::1"),
    ] {
        must("ip", &["-n", ns, "route", "add", "default", "via", v4]);
        must(
            "ip",
            &["-n", ns, "-6", "route", "add", "default", "via", v6],
        );
    }
    for key in ["all", "default", "veth-c"] {
        ns_must(
            &client,
            &[
                "sysctl",
                "-qw",
                &format!("net.ipv4.conf.{key}.rp_filter={rp}"),
            ],
        );
    }
    // The router counts what it forwards from the client, apart from the
    // underlay peers and the control server.
    let leak_rules = "table inet ygk_leak {
  chain seen {
    type filter hook forward priority 0; policy accept;
    iifname \"veth-r\" ip daddr 10.234.0.9 udp dport 4500 accept
    iifname \"veth-r\" ip6 daddr { 2001:db8:34::9, fd34::9 } udp dport 4500 accept
    iifname \"veth-r\" ip daddr 10.234.0.9 tcp dport 8443 accept
    iifname \"veth-r\" counter
  }
}
";
    std::fs::write(dir.join("leak.nft"), leak_rules).unwrap();
    ns_must(
        &router,
        &["nft", "-f", dir.join("leak.nft").to_str().unwrap()],
    );

    let mut lab = KillSwitchLab {
        client: client.clone(),
        dir: dir.clone(),
        listener_log: dir.join("far.log"),
        tun_log: dir.join("tun.log"),
        state_dir: dir.join("state"),
        run_dir: dir.join("run"),
        yipd_conf: dir.join("yipd.conf"),
        cgroup: format!("ygr-{id}-{rp}"),
        cgroups: false,
    };
    if let Some(cg) = make_cgroup(&lab.cgroup) {
        cleanup.cgroups.push(cg);
        lab.cgroups = true;
    }
    // Peers by address in both families, one of them on a ULA (fd00::/8,
    // which the mesh drops would otherwise catch), and an IP-literal
    // control server.
    std::fs::write(
        &lab.yipd_conf,
        "device=yip0\nlisten=0.0.0.0:4600\ncontrol_url=https://10.234.0.9:8443/\n\
         [peer]\nendpoint=10.234.0.9:4500\n[peer]\nendpoint=[2001:db8:34::9]:4500\n\
         [peer]\nendpoint=[fd34::9]:4500\n",
    )
    .unwrap();
    cleanup.children.push(ns_spawn(
        &far,
        &[
            "python3",
            dir.join("far.py").to_str().unwrap(),
            lab.listener_log.to_str().unwrap(),
        ],
    ));
    wait_for("far listener", || dir.join("far.log.ready").exists());
    for (host, payload) in [
        ("10.234.0.9", "pre4"),
        ("2001:db8:34::9", "pre6"),
        ("fd34::9", "preula"),
    ] {
        // Neighbour discovery on two hops may drop the very first packet.
        wait_for(&format!("{host}: routing before arming"), || {
            lab.probe("udp", host, 4500, payload) == "sent" && lab.received(payload)
        });
    }

    // Returns the fake yipd's pid (`ip netns exec` execs the command).
    let spawn_yipd = |cleanup: &mut Cleanup| -> String {
        let _ = std::fs::remove_file(dir.join("tun.log.ready"));
        let child = ns_spawn(
            &client,
            &[
                "python3",
                dir.join("fake_yipd.py").to_str().unwrap(),
                lab.tun_log.to_str().unwrap(),
            ],
        );
        wait_for("fake yipd", || dir.join("tun.log.ready").exists());
        let pid = child.id().to_string();
        cleanup.children.push(child);
        pid
    };
    let mut yipd = spawn_yipd(&mut cleanup);
    assert_eq!(
        ns_must(&client, &["ip", "netns", "identify"]).trim(),
        client,
        "the helper must run inside the test namespace"
    );

    // An earlier version's policy routing is still there (an upgrade):
    // the routed peers are cut off until arming removes it.
    install_old_routing(&client);
    assert!(lab
        .probe("udp", "10.234.0.9", 4500, "old")
        .starts_with("error"));

    let arm = ["killswitch", "arm", "--tunnel", "yip0"];
    let o = lab.helper(&arm);
    assert!(o.ok, "arm failed: {}", o.stderr);

    // The peers behind the router, in both families and on the ULA, and
    // the control server.
    for (host, payload) in [
        ("10.234.0.9", "u4"),
        ("2001:db8:34::9", "u6"),
        ("fd34::9", "ula"),
    ] {
        assert_eq!(
            lab.probe("udp", host, 4500, payload),
            "sent",
            "{host}:4500 must be reachable"
        );
        assert!(lab.received(payload), "{host}:4500 must be reachable");
    }
    assert_eq!(lab.probe("tcp", "10.234.0.9", 8443, "x"), "sent");
    assert!(KillSwitchLab::log_has(&lab.listener_log, "tcp8443"));
    // Arming removed the old rules and routes, and installed none.
    assert_no_routing(&client);
    // A peer behind the router that yipd learned at runtime (no static
    // entry): yipd's tunnel socket, by cgroup and listen port, reaches it.
    if lab.cgroups {
        assert_eq!(
            lab.probe_as_yipd("10.234.0.9", 4501, "learned", 4600),
            "sent"
        );
        assert!(lab.received("learned"));
    } else {
        eprintln!("SKIPPED (cgroup): a runtime-learned peer behind the router");
    }
    // Other ports on the same hosts stay blocked.
    for (host, payload) in [
        ("10.234.0.9", "x4"),
        ("2001:db8:34::9", "x6"),
        ("fd34::9", "xula"),
    ] {
        assert!(lab.probe("udp", host, 4501, payload).starts_with("error"));
        assert!(!lab.received(payload));
    }

    // Nothing else reaches the router while the kill switch is re-armed,
    // yipd stops, restarts, is killed, and the default route changes.
    let leaks = router_leaks(&router);
    let ticks = dir.join("gen.ticks");
    let mut generator = ns_spawn(
        &client,
        &[
            "python3",
            dir.join("gen.py").to_str().unwrap(),
            ticks.to_str().unwrap(),
        ],
    );
    let ticks_now = || read(&ticks).trim().parse::<u64>().unwrap_or(0);
    wait_for("the generator", || ticks_now() > 2);
    let w = lab.spawn_watcher();
    let first_watcher = w.id().to_string();
    cleanup.children.push(w);
    for _ in 0..3 {
        assert!(lab.helper(&arm).ok);
    }
    // SIGTERM, a restart, then SIGKILL.
    must("kill", &["-TERM", &yipd]);
    wait_for("yip0 to go", || {
        !ns_run(&client, &["ip", "link", "show", "yip0"], &[]).ok
    });
    std::thread::sleep(Duration::from_millis(1500));
    yipd = spawn_yipd(&mut cleanup);
    std::thread::sleep(Duration::from_millis(1500));
    must("kill", &["-KILL", &yipd]);
    wait_for("yip0 to go", || {
        !ns_run(&client, &["ip", "link", "show", "yip0"], &[]).ok
    });
    // A new default route (another uplink, say) takes over.
    must(
        "ip",
        &[
            "-n",
            &client,
            "route",
            "add",
            "default",
            "via",
            "10.231.0.1",
            "metric",
            "5",
        ],
    );
    must(
        "ip",
        &[
            "-n",
            &client,
            "-6",
            "route",
            "add",
            "default",
            "via",
            "2001:db8:31::1",
            "metric",
            "5",
        ],
    );
    std::thread::sleep(Duration::from_millis(1500));
    spawn_yipd(&mut cleanup);
    std::thread::sleep(Duration::from_millis(1500));
    let before = ticks_now();
    wait_for("the generator to keep sending", || ticks_now() > before);
    let _ = generator.kill();
    let _ = generator.wait();
    assert_eq!(
        router_leaks(&router),
        leaks,
        "packets other than the underlay reached the router (rp_filter={rp})"
    );
    // The peers are still reachable after all that.
    assert_eq!(lab.probe("udp", "2001:db8:34::9", 4500, "after6"), "sent");
    assert!(lab.received("after6"));

    // Another program flushes the ruleset (a firewall reload). The watcher
    // polls only once a minute here (the longest it allows), so a quick re-arm comes from the
    // nftables event. Nothing blocks between the flush and the re-arm; the
    // router counts what got out in that gap.
    must("kill", &[&first_watcher]);
    let watcher = lab.spawn_watcher_every("60");
    let watcher_pid = watcher.id().to_string();
    cleanup.children.push(watcher);
    // A flush right after the watcher (and its `nft monitor`) started,
    // possibly before the monitor subscribed: the passes it does shortly
    // after each start catch it, well before the 60 s poll.
    std::thread::sleep(Duration::from_millis(100));
    let t0 = Instant::now();
    ns_must(&client, &["nft", "flush", "ruleset"]);
    wait_for(
        "a re-arm after a flush right at the watcher's start",
        || {
            ns_run(&client, &["nft", "list", "tables"], &[])
                .stdout
                .contains("yip_killswitch")
        },
    );
    eprintln!(
        "flush at start (rp_filter={rp}): re-armed after {:?}",
        t0.elapsed()
    );
    std::thread::sleep(Duration::from_millis(1500));
    let mut generator = ns_spawn(
        &client,
        &[
            "python3",
            dir.join("gen.py").to_str().unwrap(),
            ticks.to_str().unwrap(),
        ],
    );
    let has_table = || {
        ns_run(&client, &["nft", "list", "tables"], &[])
            .stdout
            .contains("yip_killswitch")
    };
    let flush_and_time = |what: &str| -> (Duration, u64) {
        let leaks_before = router_leaks(&router);
        let t0 = Instant::now();
        ns_must(&client, &["nft", "flush", "ruleset"]);
        let start = Instant::now();
        while !has_table() {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{what}: no re-arm within 5 s of a flush (the poll is 60 s, so the event did not work)"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let gap = t0.elapsed();
        std::thread::sleep(Duration::from_millis(200));
        let leaked = router_leaks(&router) - leaks_before;
        eprintln!("{what}: re-armed {gap:?} after the flush; {leaked} packets got out meanwhile");
        (gap, leaked)
    };
    // Upper limits: the re-arm within a second of the flush, and fewer
    // packets out than the generator sends in a second (about 250).
    const MAX_GAP: Duration = Duration::from_secs(1);
    const MAX_LEAKED: u64 = 250;
    for i in 0..5 {
        let (gap, leaked) = flush_and_time(&format!("flush {i} (rp_filter={rp})"));
        assert!(gap < MAX_GAP, "flush {i}: re-armed after {gap:?}");
        assert!(leaked < MAX_LEAKED, "flush {i}: {leaked} packets got out");
        std::thread::sleep(Duration::from_millis(300));
    }
    // The event source ends (killed): it is started again, and the next
    // flush is still re-armed at once.
    must("pkill", &["-KILL", "-P", &watcher_pid, "-x", "nft"]);
    std::thread::sleep(Duration::from_millis(2000));
    let (gap, leaked) = flush_and_time(&format!(
        "flush after nft monitor was killed (rp_filter={rp})"
    ));
    assert!(gap < MAX_GAP && leaked < MAX_LEAKED, "{gap:?}, {leaked}");
    let _ = generator.kill();
    let _ = generator.wait();

    // An earlier version's rules put back while armed: disarm removes them.
    install_old_routing(&client);
    let o = lab.helper(&["killswitch", "disarm"]);
    assert!(o.ok, "disarm failed: {}", o.stderr);
    assert_no_routing(&client);

    // Exit-node mode is refused and leaves nothing behind.
    let o = lab.helper(&["killswitch", "arm", "--tunnel", "yip0", "--exit-node"]);
    assert!(!o.ok, "an exit node must be refused: {}", o.stdout);
    assert!(o.stderr.contains("exit node"), "{}", o.stderr);
    assert!(!ns_must(&client, &["nft", "list", "tables"]).contains("yip_killswitch"));
    assert_no_routing(&client);
    assert!(!lab.state_dir.join("killswitch.json").exists());
    drop(cleanup);
}
