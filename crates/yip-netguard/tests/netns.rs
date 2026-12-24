//! Network-namespace integration tests for the kill switch and the
//! resolv.conf DNS fallback. They need root, `ip`, `nft` and `python3`, so
//! they are skipped unless `YIP_NETGUARD_NETNS=1` is set. Everything happens
//! inside throwaway namespaces; the host's firewall, routes and resolv.conf
//! are never touched (the DNS test checks the host file is unchanged).
//!
//! Run:
//! ```sh
//! cargo test -p yip-netguard --test netns --no-run
//! sudo YIP_NETGUARD_NETNS=1 target/debug/deps/netns-<hash> --test-threads=1 --nocapture
//! ```

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const HELPER: &str = env!("CARGO_BIN_EXE_yip-netguard");

fn enabled() -> bool {
    if std::env::var("YIP_NETGUARD_NETNS").as_deref() != Ok("1") {
        eprintln!("skipped: set YIP_NETGUARD_NETNS=1 and run as root");
        return false;
    }
    let uid = Command::new("id").arg("-u").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&uid.stdout).trim(),
        "0",
        "YIP_NETGUARD_NETNS=1 needs root"
    );
    true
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
    yipd_conf: PathBuf,
    cgroup: String,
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

    fn env(&self) -> [(&str, &str); 3] {
        [
            ("YIP_NETGUARD_STATE_DIR", self.state_dir.to_str().unwrap()),
            ("YIP_NETGUARD_YIPD_CONF", self.yipd_conf.to_str().unwrap()),
            ("YIP_NETGUARD_YIPD_CGROUP", self.cgroup.as_str()),
        ]
    }

    fn helper(&self, args: &[&str]) -> Out {
        let mut full = WITH_CGROUP2.to_vec();
        full.push(HELPER);
        full.extend_from_slice(args);
        ns_run(&self.client, &full, &self.env())
    }

    /// Starts `yip-netguard killswitch watch` in the client namespace.
    fn spawn_watcher(&self) -> Child {
        Command::new("ip")
            .args(["netns", "exec", &self.client])
            .args(WITH_CGROUP2)
            .arg(HELPER)
            .args(["killswitch", "watch", "--interval", "1"])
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

    let lab = KillSwitchLab {
        client: client.clone(),
        dir: dir.clone(),
        listener_log: dir.join("listener.log"),
        tun_log: dir.join("tun.log"),
        state_dir: dir.join("state"),
        yipd_conf: dir.join("yipd.conf"),
        cgroup: format!("ygk-{id}"),
    };
    // yipd's config names its peer; the helper takes the static underlay
    // set from it. A throwaway cgroup stands in for yipd.service's.
    std::fs::write(
        &lab.yipd_conf,
        "device=yip0\nlisten=0.0.0.0:4600\n[peer]\nendpoint=10.231.0.9:4500\n[peer]\nendpoint=peer.invalid:4502\n",
    )
    .unwrap();
    let cg_dir = PathBuf::from("/sys/fs/cgroup").join(&lab.cgroup);
    std::fs::create_dir(&cg_dir).unwrap();
    cleanup.cgroups.push(cg_dir);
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

    let arm = ["killswitch", "arm", "--tunnel", "yip0", "--exit-node"];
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
    // Both rules, whole, for IPv4 and (where the namespace has it) IPv6:
    // the watcher would re-arm every pass if the kernel's own printing of
    // a rule did not match what the status expects.
    assert_eq!(st["status"]["ip_rules"], true, "{st}");
    assert_ne!(st["status"]["ip6_rules"], false, "{st}");
    assert!(st["error"].is_null(), "{st}");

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
    // Tunnel egress: mesh traffic and, in exit-node mode, internet traffic
    // both go into the tunnel.
    assert_eq!(lab.probe("udp", "10.232.0.7", 9, "mesh"), "sent");
    assert_eq!(lab.probe("udp", "198.51.100.1", 9, "internet"), "sent");
    assert!(
        lab.tunnel_saw("10.232.0.7"),
        "mesh traffic enters the tunnel"
    );
    assert!(
        lab.tunnel_saw("198.51.100.1"),
        "exit-node traffic enters the tunnel"
    );
    // Loop prevention: the underlay packet reached the peer over the
    // physical link instead of being routed into the tunnel.
    assert!(lab.received("armed-underlay"));
    assert!(!lab.tunnel_saw("10.231.0.9"));
    assert!(!lab.received("armed-leak"));
    assert!(!lab.received("armed-leak6"));
    assert!(!lab.received("armed-other-port"));
    assert!(!read(&lab.listener_log).contains("tcp"));
    // yipd's tunnel socket (its cgroup, from its listen port) reaches a
    // peer port that is in no static set: endpoints yipd learns at runtime
    // keep working.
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
    // Internet-bound traffic hits the unreachable default instead of main.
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
    assert!(
        o.stderr.contains("exit route"),
        "warns that yip0 is gone: {}",
        o.stderr
    );
    let o = lab.helper(&arm);
    assert!(o.ok);
    let tables = ns_must(&client, &["nft", "list", "tables"]);
    assert_eq!(tables.matches("yip_killswitch").count(), 1, "{tables}");
    let rules = ns_must(&client, &["ip", "-4", "rule", "show"]);
    assert_eq!(rules.matches("31080:").count(), 1, "{rules}");
    assert_eq!(rules.matches("31081:").count(), 1, "{rules}");
    assert!(lab
        .probe("udp", "10.231.0.1", 8080, "rearmed-leak")
        .starts_with("error"));
    assert!(!lab.received("rearmed-leak"));

    // yipd comes back: the watcher restores the exit route into the new
    // tunnel by itself.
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
    wait_for("exit traffic to enter the restarted tunnel", || {
        lab.probe("udp", "198.51.100.3", 9, "after-restart");
        read(&lab.tun_log).lines().any(|l| l == "198.51.100.3")
    });
    assert!(lab
        .probe("udp", "10.231.0.1", 8080, "restarted-leak")
        .starts_with("error"));
    assert!(!lab.received("restarted-leak"));

    // Allow LAN: the on-link private network is reachable, DNS to it is
    // not, and the "internet" still is not.
    let lan_arm = [
        "killswitch",
        "arm",
        "--tunnel",
        "yip0",
        "--exit-node",
        "--allow-lan",
    ];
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
    let rules = ns_must(&client, &["ip", "-6", "rule", "show"]);
    assert!(
        !rules.contains("31080:") && !rules.contains("31081:"),
        "{rules}"
    );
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
    let etc_ns = PathBuf::from("/etc/netns").join(&ns);
    let dir = tempfile::tempdir().unwrap().keep();
    let mut cleanup = Cleanup {
        namespaces: vec![ns.clone()],
        children: vec![],
        dirs: vec![dir.clone(), etc_ns.clone()],
        cgroups: vec![],
    };

    // `ip netns exec` bind-mounts /etc/netns/<ns>/resolv.conf over
    // /etc/resolv.conf, so the helper edits this file, never the host's.
    std::fs::create_dir_all(&etc_ns).unwrap();
    let original = format!(
        "# sentinel {ns}\nsearch example.org\nnameserver 192.0.2.53\noptions timeout:1 attempts:1\n"
    );
    std::fs::write(etc_ns.join("resolv.conf"), &original).unwrap();

    must("ip", &["netns", "add", &ns]);
    must("ip", &["-n", &ns, "link", "set", "lo", "up"]);
    must("ip", &["-n", &ns, "link", "add", "yip0", "type", "dummy"]);
    must(
        "ip",
        &["-n", &ns, "addr", "add", "10.233.0.1/24", "dev", "yip0"],
    );
    must("ip", &["-n", &ns, "link", "set", "yip0", "up"]);
    assert!(
        ns_must(&ns, &["cat", "/etc/resolv.conf"]).contains(&format!("sentinel {ns}")),
        "the namespace must see its own resolv.conf before the helper may write it"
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
    let env = [("YIP_NETGUARD_STATE_DIR", state.to_str().unwrap())];
    let getent = |name: &str| ns_run(&ns, &["getent", "hosts", name], &[]);
    assert!(!getent("laptop.home.yip").ok, "not resolvable before apply");

    // The server comes from a yipd `dns status` reply, as it will once
    // yip#375 lands; the domain comes from its mesh_domain.
    let status = r#"{"ok":true,"enabled":true,"listen_addr":"10.233.0.1:53","os_backend":"none","mesh_domain":"home.yip"}"#;
    let apply = [
        HELPER,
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
    let o = ns_run(&ns, &[HELPER, "dns", "restore"], &env);
    assert!(o.ok, "dns restore failed: {}", o.stderr);
    assert_eq!(
        read(&etc_ns.join("resolv.conf")),
        applied,
        "restored as applied"
    );
    assert!(getent("laptop.home.yip").ok, "resolves again after restore");

    let o = ns_run(&ns, &[HELPER, "dns", "revert"], &env);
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
