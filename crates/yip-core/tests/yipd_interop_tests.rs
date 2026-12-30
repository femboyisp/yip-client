//! The phone engine against a matching yipd, over real UDP and a real TUN
//! device on yipd's side.
//!
//! Needs root in a network namespace of its own and the yip binaries, so the
//! tests are ignored by default:
//!
//! ```sh
//! cargo test -p yip-core --test yipd_interop_tests --no-run
//! unshare -Urnm env YIP_BIN_DIR=/path/to/yip/bin \
//!   target/debug/deps/yipd_interop_tests-<hash> --ignored --test-threads=1
//! ```
#![cfg(target_os = "linux")]

use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddr};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use yip_core::certificate::hex_encode;
use yip_core::mobile::channel::{EgressProtector, MockPacketChannel, MockPacketController};
use yip_core::mobile::ctrl::enroll_with_controller;
use yip_core::mobile::handshake::WireHandshake;
use yip_core::mobile::rendezvous::{decode, encode, RendezvousMessage};
use yip_core::mobile::{MobileConfig, MobileTunnelEngine, MobileTunnelHandle};
use yip_proto::ctrl::{CtrlPeer, NetmapDelta};

const NET: &str = "0123456789abcdef0123456789abcdef";
const PORT: u16 = 7000;

fn bin(name: &str) -> PathBuf {
    PathBuf::from(std::env::var("YIP_BIN_DIR").expect("set YIP_BIN_DIR")).join(name)
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().expect("run command");
    assert!(
        out.status.success(),
        "{:?}: {}",
        cmd.get_program(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn ip(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[derive(Clone)]
struct Keys {
    private: String,
    public: String,
    pq_seed: String,
    pq_public: String,
    addr: Ipv6Addr,
}

impl Keys {
    fn new() -> Self {
        let text = run(Command::new(bin("yipd")).arg("--genkey"));
        let get = |k: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(&format!("{k}=")))
                .unwrap_or_else(|| panic!("--genkey has no {k}"))
                .to_string()
        };
        let public = get("public");
        let addr = run(Command::new(bin("yipd")).args(["--addr", &public]));
        Keys {
            private: get("private"),
            pq_seed: get("local_pq_seed"),
            pq_public: get("pq_public"),
            addr: addr.parse().expect("overlay address"),
            public,
        }
    }

    fn as_ctrl_peer(&self, endpoint: Option<SocketAddr>) -> CtrlPeer {
        CtrlPeer {
            node_id: self.public[..16].into(),
            public_key: self.public.clone(),
            sign_pubkey: "00".repeat(32),
            pq_public_key: Some(self.pq_public.clone()),
            name: Some("yipd".into()),
            ipv4: None,
            ipv6: format!("{}/128", self.addr),
            routes_v4: Vec::new(),
            routes_v6: Vec::new(),
            endpoint: endpoint.map(|e| e.to_string()),
            cert_hex: None,
            online: true,
        }
    }
}

/// A child that dies with the test, its log kept for the failure message.
struct Daemon {
    child: Child,
    dir: tempfile::TempDir,
}

impl Daemon {
    fn spawn(name: &str, args: &[&str], env: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let log = std::fs::File::create(dir.path().join("log")).unwrap();
        let child = Command::new(bin(name))
            .args(args)
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap_or_else(|e| panic!("start {name}: {e}"));
        Daemon { child, dir }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("log")).unwrap_or_default()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            let log = self.log();
            let tail: Vec<&str> = log.lines().rev().take(30).collect();
            for line in tail.iter().rev() {
                eprintln!("  | {line}");
            }
        }
    }
}

/// yipd with a TUN device `yip0` that carries its overlay address.
struct Yipd {
    _daemon: Daemon,
    _conf: tempfile::TempDir,
}

impl Yipd {
    async fn start(keys: &Keys, extra: &str, env: &[(&str, &str)]) -> Self {
        ip(&["link", "set", "lo", "up"]);
        let conf = tempfile::tempdir().unwrap();
        let path = conf.path().join("yipd.conf");
        let sock = conf.path().join("yip.sock");
        std::fs::write(
            &path,
            format!(
                "local_private={}\nlocal_public={}\nlocal_pq_seed={}\n\
                 device=yip0\ndevice_kind=tun\nmtu=1400\ncontrol_socket={}\n{extra}",
                keys.private,
                keys.public,
                keys.pq_seed,
                sock.display()
            ),
        )
        .unwrap();
        // The previous test's device goes when its daemon has gone.
        for _ in 0..50 {
            if !ip(&["link", "show", "yip0"]) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut daemon = Daemon::spawn("yipd", &[path.to_str().unwrap()], env);
        for _ in 0..100 {
            if ip(&["link", "show", "yip0"]) {
                break;
            }
            if let Some(status) = daemon.child.try_wait().unwrap() {
                panic!("yipd exited ({status}):\n{}", daemon.log());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let addr = format!("{}/128", keys.addr);
        ip(&["-6", "addr", "add", &addr, "dev", "yip0", "nodad"]);
        assert!(ip(&["link", "set", "yip0", "up"]));
        ip(&["-6", "route", "add", "fd00::/8", "dev", "yip0"]);
        Yipd {
            _daemon: daemon,
            _conf: conf,
        }
    }
}

fn udp6(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    let mut udp = Vec::new();
    udp.extend_from_slice(&PORT.to_be_bytes());
    udp.extend_from_slice(&PORT.to_be_bytes());
    udp.extend_from_slice(&len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&u32::from(len).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    pseudo.extend_from_slice(&udp);
    let mut sum: u32 = pseudo
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let check = match !(sum as u16) {
        0 => 0xffff,
        c => c,
    };
    udp[6..8].copy_from_slice(&check.to_be_bytes());
    let mut pkt = vec![0x60, 0, 0, 0];
    pkt.extend_from_slice(&len.to_be_bytes());
    pkt.extend_from_slice(&[17, 64]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&udp);
    pkt
}

/// The phone: engine, its app side, and its keys.
struct Phone {
    keys: Keys,
    handle: MobileTunnelHandle,
    app: MockPacketController,
}

impl Phone {
    fn new(keys: Keys, tweak: impl FnOnce(&mut MobileConfig)) -> Self {
        let (channel, app) = MockPacketChannel::pair(4096);
        let mut config = MobileConfig {
            network_id: NET.into(),
            overlay_ipv6: format!("{}/128", keys.addr),
            local_private: keys.private.clone(),
            local_public: keys.public.clone(),
            local_pq_seed: keys.pq_seed.clone(),
            mtu: 1400,
            keepalive_interval_secs: 20,
            ..MobileConfig::default()
        };
        tweak(&mut config);
        let engine = MobileTunnelEngine::with_bind_addr_str(
            Box::new(channel),
            EgressProtector::new(None),
            config,
            Vec::new(),
            "127.0.0.1:0",
        )
        .expect("create the phone engine");
        Phone {
            keys,
            handle: engine.start(),
            app,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.handle.local_addr().unwrap()
    }

    fn knows(&self, peer: CtrlPeer) {
        self.handle.apply_netmap_delta(NetmapDelta {
            dns: None,
            rev: 1,
            full_snapshot: true,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: vec![peer],
            remove_peers: Vec::new(),
            keepalive: false,
            relays: None,
        });
    }

    async fn send(&self, to: &Keys, payload: &[u8]) {
        self.app
            .send_inbound(&udp6(self.keys.addr, to.addr, payload))
            .await
            .unwrap();
    }

    /// The next UDP payload on the test port, skipping what the kernel sends
    /// on its own (router solicitations and the like).
    async fn recv(&mut self, wait: Duration) -> Option<Vec<u8>> {
        let end = tokio::time::Instant::now() + wait;
        loop {
            let pkt = tokio::time::timeout_at(end, self.app.recv_outbound())
                .await
                .ok()?
                .ok()?;
            if pkt.len() > 48 && pkt[6] == 17 && pkt[42..44] == PORT.to_be_bytes() {
                return Some(pkt[48..].to_vec());
            }
        }
    }
}

impl Drop for Phone {
    fn drop(&mut self) {
        self.handle.stop();
    }
}

/// An application on yipd's machine.
async fn app_socket(keys: &Keys) -> UdpSocket {
    for _ in 0..40 {
        if let Ok(s) = UdpSocket::bind((keys.addr, PORT)).await {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no overlay address on yip0");
}

async fn app_recv(sock: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(wait, sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    buf.truncate(n);
    Some(buf)
}

/// Phone to yipd until one arrives; how long that took.
async fn until_phone_reaches(
    phone: &Phone,
    to: &Keys,
    sock: &UdpSocket,
    limit: Duration,
) -> Duration {
    let start = Instant::now();
    while start.elapsed() < limit {
        phone.send(to, b"probe-up").await;
        if app_recv(sock, Duration::from_millis(250)).await.is_some() {
            return start.elapsed();
        }
    }
    panic!(
        "nothing from the phone reached yipd in {limit:?}; {:?}",
        phone.handle.stats().peers
    );
}

async fn until_yipd_reaches(phone: &mut Phone, sock: &UdpSocket, limit: Duration) -> Duration {
    let start = Instant::now();
    let to = (phone.keys.addr, PORT);
    while start.elapsed() < limit {
        sock.send_to(b"probe-down", to).await.unwrap();
        if phone.recv(Duration::from_millis(250)).await.is_some() {
            return start.elapsed();
        }
    }
    panic!(
        "nothing from yipd reached the phone in {limit:?}; {:?}",
        phone.handle.stats().peers
    );
}

/// Drop what is still on its way, so the next step counts only its own.
async fn drain(phone: &mut Phone, sock: &UdpSocket) {
    while phone.recv(Duration::from_millis(300)).await.is_some() {}
    while app_recv(sock, Duration::from_millis(50)).await.is_some() {}
}

/// `count` packets of `size` bytes each way, `pause` apart, each checked
/// byte for byte. Returns how many arrived (up, down).
async fn bulk(
    phone: &mut Phone,
    to: &Keys,
    sock: &UdpSocket,
    size: usize,
    count: u32,
) -> (usize, usize) {
    bulk_paced(phone, to, sock, size, count, Duration::ZERO).await
}

async fn bulk_paced(
    phone: &mut Phone,
    to: &Keys,
    sock: &UdpSocket,
    size: usize,
    count: u32,
    pause: Duration,
) -> (usize, usize) {
    drain(phone, sock).await;
    let body = |i: u32| {
        let mut b = i.to_be_bytes().to_vec();
        b.resize(size, i as u8);
        b
    };
    let index = |p: &[u8]| {
        let i = u32::from_be_bytes(p[..4].try_into().unwrap());
        assert_eq!(p, body(i), "packet {i} changed on the way");
        i
    };
    let (mut up, mut down) = (HashSet::new(), HashSet::new());
    for i in 0..count {
        tokio::time::sleep(pause).await;
        phone.send(to, &body(i)).await;
        sock.send_to(&body(i), (phone.keys.addr, PORT))
            .await
            .unwrap();
        if let Some(p) = app_recv(sock, Duration::from_millis(1)).await {
            up.insert(index(&p));
        }
        if let Some(p) = phone.recv(Duration::from_millis(1)).await {
            down.insert(index(&p));
        }
    }
    while let Some(p) = app_recv(sock, Duration::from_millis(400)).await {
        up.insert(index(&p));
    }
    while let Some(p) = phone.recv(Duration::from_millis(400)).await {
        down.insert(index(&p));
    }
    (up.len(), down.len())
}

fn peer_block(peer: &Keys, endpoint: SocketAddr) -> String {
    format!(
        "[peer]\npublic_key={}\npq_public_key={}\nendpoint={endpoint}\n",
        peer.public, peer.pq_public
    )
}

fn free_port() -> SocketAddr {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap()
}

/// A NAT between the phone and yipd whose outside port can change.
struct Nat {
    inside: SocketAddr,
    outside: Arc<Mutex<Arc<UdpSocket>>>,
    phone: Arc<Mutex<Option<SocketAddr>>>,
    front: Arc<UdpSocket>,
    yipd: SocketAddr,
    first_bytes: Arc<Mutex<HashSet<u8>>>,
}

impl Nat {
    async fn new(yipd: SocketAddr) -> Self {
        ip(&["link", "set", "lo", "up"]);
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let nat = Nat {
            inside: front.local_addr().unwrap(),
            outside: Arc::new(Mutex::new(Arc::new(
                UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            ))),
            phone: Arc::default(),
            front,
            yipd,
            first_bytes: Arc::default(),
        };
        let seen = nat.first_bytes.clone();
        let (front, out, phone) = (nat.front.clone(), nat.outside.clone(), nat.phone.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, from)) = front.recv_from(&mut buf).await {
                *phone.lock().unwrap() = Some(from);
                seen.lock().unwrap().insert(buf[0]);
                let sock = out.lock().unwrap().clone();
                let _ = sock.send_to(&buf[..n], yipd).await;
            }
        });
        nat.pump_back(nat.outside.lock().unwrap().clone());
        nat
    }

    fn pump_back(&self, sock: Arc<UdpSocket>) {
        let (front, out, phone) = (self.front.clone(), self.outside.clone(), self.phone.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            // A replaced mapping forwards nothing.
            while let Ok((n, _)) = sock.recv_from(&mut buf).await {
                if !Arc::ptr_eq(&sock, &out.lock().unwrap()) {
                    break;
                }
                let to = *phone.lock().unwrap();
                if let Some(to) = to {
                    let _ = front.send_to(&buf[..n], to).await;
                }
            }
        });
    }

    fn mapped(&self) -> SocketAddr {
        self.outside.lock().unwrap().local_addr().unwrap()
    }

    async fn remap(&self) {
        let new = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        *self.outside.lock().unwrap() = new.clone();
        self.pump_back(new);
    }
}

/// Obfuscated: the same checks, and nothing on the wire reads as yip.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn obfuscated_mesh_works_and_the_phone_moves() {
    let (a, b) = (Keys::new(), Keys::new());
    let psk = "5a".repeat(32);
    let mut phone = Phone::new(a.clone(), |c| c.obf_psk = psk.clone());
    let listen = free_port();
    let nat = Nat::new(listen).await;
    phone.knows(b.as_ctrl_peer(Some(nat.inside)));
    let conf = format!(
        "listen={listen}\nobf_psk={psk}\n{}",
        peer_block(&a, nat.mapped())
    );
    let yipd = Yipd::start(&b, &conf, &[("YIP_REKEY_INTERVAL_MS", "2000")]).await;
    let sock = app_socket(&b).await;
    until_phone_reaches(&phone, &b, &sock, SOON).await;
    until_yipd_reaches(&mut phone, &sock, SOON).await;
    for size in [64, 1352] {
        let pause = Duration::from_millis(2);
        let got = bulk_paced(&mut phone, &b, &sock, size, 1500, pause).await;
        eprintln!("{size} bytes: {got:?} of 1500");
        assert!(got.0 >= 1480 && got.1 >= 1480, "{size}: {got:?} of 1500");
    }
    assert!(rekeys(&yipd) >= 2);
    nat.remap().await;
    drain(&mut phone, &sock).await;
    until_phone_reaches(&phone, &b, &sock, SOON).await;
    let down = until_yipd_reaches(&mut phone, &sock, SOON).await;
    eprintln!("after the move: down {down:?}");
    // The first byte of a datagram is its type without the envelope.
    let firsts = nat.first_bytes.lock().unwrap().clone();
    assert!(firsts.len() > 200, "first bytes seen: {}", firsts.len());
}

/// A mesh with a CA whose members only know a relay, as a site ticket or
/// yip-ca set it up.
struct SignedMesh {
    dir: tempfile::TempDir,
    ca_private: String,
    ca_public: String,
    network: String,
    relay: SocketAddr,
    roots: String,
}

impl SignedMesh {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let text = run(Command::new(bin("yip-ca")).arg("genkey"));
        let get = |k: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(k))
                .unwrap()
                .to_string()
        };
        let (ca_private, ca_public) = (get("ca_private="), get("ca_public="));
        let network =
            run(Command::new(bin("yip-ca")).args(["network-id", "--ca-public", &ca_public]));
        let network = network.rsplit('=').next().unwrap().trim().to_string();
        let relay = free_port();
        // The relay checks records against the keys in the root set.
        let root = Keys::new();
        let list = dir.path().join("roots.in");
        std::fs::write(&list, format!("{ca_public} {relay} {}\n", root.pq_public)).unwrap();
        let roots = run(Command::new(bin("yip-ca")).args([
            "sign-roots",
            "--roots",
            list.to_str().unwrap(),
            "--version",
            "1",
            "--ca-private",
            &ca_private,
        ]));
        std::fs::create_dir(dir.path().join("roots")).unwrap();
        std::fs::write(dir.path().join(format!("roots/{network}.roots")), &roots).unwrap();
        SignedMesh {
            dir,
            ca_private,
            ca_public,
            network,
            relay,
            roots,
        }
    }

    fn start_relay(&self, psk: Option<&str>) -> Daemon {
        ip(&["link", "set", "lo", "up"]);
        let (listen, roots) = (self.relay.to_string(), self.dir.path().join("roots"));
        let mut args = vec!["--listen-udp", &listen, "--roots-dir"];
        args.push(roots.to_str().unwrap());
        args.extend(psk.iter().flat_map(|k| ["--obf-psk", k]));
        Daemon::spawn("yip-rendezvous", &args, &[])
    }

    /// `keys`' certificate and the seed of its record-signing key.
    fn enrol(&self, keys: &Keys) -> (String, String) {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        let sign = ed25519_dalek::SigningKey::from_bytes(&seed);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let cert = run(Command::new(bin("yip-ca")).args([
            "sign-cert",
            "--member",
            &keys.public,
            "--member-sign",
            &hex(sign.verifying_key().as_bytes()),
            "--network",
            &self.network,
            "--days",
            "1",
            "--pq-key",
            &keys.pq_public,
            "--ca-private",
            &self.ca_private,
        ]));
        (cert, hex(&seed))
    }
}

async fn signed_mesh_through_a_relay(psk: Option<&str>, block_direct: bool) {
    let mesh = SignedMesh::new();
    let _relay = mesh.start_relay(psk);
    let (a, b) = (Keys::new(), Keys::new());
    let ((cert_a, sign_a), (cert_b, sign_b)) = (mesh.enrol(&a), mesh.enrol(&b));
    let mut phone = Phone::new(a.clone(), |c| {
        c.network_id = mesh.network.clone();
        c.endpoint = mesh.relay.to_string();
        c.ca_public = mesh.ca_public.clone();
        c.roots = mesh.roots.clone();
        c.cert = cert_a;
        c.member_sign_private = sign_a;
        c.obf_psk = psk.unwrap_or_default().into();
        // The relay is asked for the peer's address at this pace.
        c.keepalive_interval_secs = 5;
    });
    let listen = free_port();
    if block_direct {
        // Only the relay's port carries traffic between the two.
        let rules = format!(
            "add table inet t; add chain inet t c {{ type filter hook output priority 0; }}; \
             add rule inet t c udp sport {0} udp dport {1} drop; \
             add rule inet t c udp sport {1} udp dport {0} drop",
            phone.addr().port(),
            listen.port()
        );
        run(Command::new("nft").arg(rules));
    }
    let conf = format!(
        "listen={listen}\nrendezvous={}\nca_public={}\ncert={cert_b}\nroots={}\n\
         member_sign_private={sign_b}\nnetwork_id={}\n{}{}",
        mesh.relay,
        mesh.ca_public,
        mesh.roots,
        mesh.network,
        psk.map(|k| format!("obf_psk={k}\n")).unwrap_or_default(),
        // yipd takes a relayed handshake from a member it has heard of only:
        // from gossip, a controller, or as here.
        if block_direct {
            format!(
                "[peer]\npublic_key={}\npq_public_key={}\n",
                a.public, a.pq_public
            )
        } else {
            String::new()
        },
    );
    let _yipd = Yipd::start(&b, &conf, &[]).await;
    let sock = app_socket(&b).await;
    phone.knows(CtrlPeer {
        cert_hex: Some(cert_b),
        ..b.as_ctrl_peer(None)
    });
    let up = until_phone_reaches(&phone, &b, &sock, Duration::from_secs(20)).await;
    let down = until_yipd_reaches(&mut phone, &sock, SOON).await;
    eprintln!("up after {up:?}, down after {down:?}");
    // Paced: the relay forwards at most 64 messages a second for one member,
    // and yipd adds repair packets to its data.
    let pause = Duration::from_millis(if block_direct { 50 } else { 0 });
    let got = bulk_paced(&mut phone, &b, &sock, 1200, 150, pause).await;
    eprintln!("{got:?} of 150; {:?}", phone.handle.stats().peers);
    assert!(got.0 >= 147 && got.1 >= 147, "{got:?} of 150");
    if block_direct {
        // Direct packets pass again: the session moves off the relay.
        run(Command::new("nft").arg("delete table inet t"));
        let direct = listen.to_string();
        let start = Instant::now();
        while phone.handle.stats().peers[0].endpoint != direct {
            assert!(
                start.elapsed() < Duration::from_secs(45),
                "still on the relay"
            );
            // The relayed session carries traffic meanwhile.
            until_phone_reaches(&phone, &b, &sock, SOON).await;
            until_yipd_reaches(&mut phone, &sock, SOON).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        eprintln!("direct after {:?}", start.elapsed());
        until_phone_reaches(&phone, &b, &sock, SOON).await;
        until_yipd_reaches(&mut phone, &sock, SOON).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn signed_mesh_finds_the_peer_through_the_relay() {
    signed_mesh_through_a_relay(None, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn signed_mesh_over_the_relay_only() {
    signed_mesh_through_a_relay(None, true).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn obfuscated_signed_mesh_over_the_relay_only() {
    signed_mesh_through_a_relay(Some(&"5a".repeat(32)), true).await;
}

const SOON: Duration = Duration::from_secs(12);

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn phone_initiates_and_bulk_crosses_both_ways() {
    let (a, b) = (Keys::new(), Keys::new());
    let mut phone = Phone::new(a.clone(), |_| ());
    let listen = free_port();
    phone.knows(b.as_ctrl_peer(Some(listen)));
    let conf = format!("listen={listen}\n{}", peer_block(&a, phone.addr()));
    let _yipd = Yipd::start(&b, &conf, &[]).await;
    let sock = app_socket(&b).await;
    until_phone_reaches(&phone, &b, &sock, SOON).await;
    until_yipd_reaches(&mut phone, &sock, SOON).await;
    // Small, and as large as the device takes (1400 less the headers).
    for size in [64, 1352] {
        let got = bulk(&mut phone, &b, &sock, size, 500).await;
        eprintln!("{size} bytes: {got:?} of 500");
        assert!(got.0 >= 495 && got.1 >= 495, "{size}: {got:?} of 500");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn yipd_initiates() {
    let (a, b) = (Keys::new(), Keys::new());
    let mut phone = Phone::new(a.clone(), |_| ());
    let listen = free_port();
    phone.knows(b.as_ctrl_peer(Some(listen)));
    let conf = format!("listen={listen}\n{}", peer_block(&a, phone.addr()));
    let _yipd = Yipd::start(&b, &conf, &[]).await;
    let sock = app_socket(&b).await;
    let took = until_yipd_reaches(&mut phone, &sock, SOON).await;
    eprintln!("yipd reached the phone after {took:?}");
    until_phone_reaches(&phone, &b, &sock, SOON).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn yipd_starts_after_the_phones_first_init() {
    let (a, b) = (Keys::new(), Keys::new());
    let mut phone = Phone::new(a.clone(), |_| ());
    let listen = free_port();
    phone.knows(b.as_ctrl_peer(Some(listen)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    phone.send(&b, b"nobody there yet").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let conf = format!("listen={listen}\n{}", peer_block(&a, phone.addr()));
    let _yipd = Yipd::start(&b, &conf, &[]).await;
    let sock = app_socket(&b).await;
    let took = until_phone_reaches(&phone, &b, &sock, Duration::from_secs(20)).await;
    eprintln!("phone reached yipd after {took:?}");
    until_yipd_reaches(&mut phone, &sock, SOON).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn traffic_goes_on_across_yipd_rekeys() {
    let (a, b) = (Keys::new(), Keys::new());
    let mut phone = Phone::new(a.clone(), |_| ());
    let listen = free_port();
    phone.knows(b.as_ctrl_peer(Some(listen)));
    let conf = format!("listen={listen}\n{}", peer_block(&a, phone.addr()));
    let yipd = Yipd::start(&b, &conf, &[("YIP_REKEY_INTERVAL_MS", "2000")]).await;
    let sock = app_socket(&b).await;
    until_phone_reaches(&phone, &b, &sock, SOON).await;
    until_yipd_reaches(&mut phone, &sock, SOON).await;
    let got = bulk_paced(&mut phone, &b, &sock, 600, 4000, Duration::from_millis(2)).await;
    let rekeys = rekeys(&yipd);
    eprintln!("{got:?} of 4000 across {rekeys} rekeys");
    assert!(got.0 >= 3950 && got.1 >= 3950, "{got:?} of 4000");
    assert!(rekeys >= 2, "yipd rekeyed {rekeys} times");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn the_phone_moves_to_another_address() {
    let (a, b) = (Keys::new(), Keys::new());
    let mut phone = Phone::new(a.clone(), |_| ());
    let listen = free_port();
    let nat = Nat::new(listen).await;
    phone.knows(b.as_ctrl_peer(Some(nat.inside)));
    let conf = format!("listen={listen}\n{}", peer_block(&a, nat.mapped()));
    let _yipd = Yipd::start(&b, &conf, &[]).await;
    let sock = app_socket(&b).await;
    until_phone_reaches(&phone, &b, &sock, SOON).await;
    until_yipd_reaches(&mut phone, &sock, SOON).await;
    for _ in 0..2 {
        nat.remap().await;
        drain(&mut phone, &sock).await;
        let up = until_phone_reaches(&phone, &b, &sock, SOON).await;
        let down = until_yipd_reaches(&mut phone, &sock, SOON).await;
        eprintln!("after the move: up {up:?}, down {down:?}");
    }
    assert_eq!(nat.yipd, listen);
}

/// How often yipd has rekeyed, from its Prometheus metrics.
fn rekeys(yipd: &Yipd) -> u64 {
    let sock = yipd._conf.path().join("yip.sock");
    let text = run(Command::new(bin("yipd")).arg0("yipctl").args([
        "-c",
        sock.to_str().unwrap(),
        "metrics",
    ]));
    text.lines()
        .find_map(|l| l.strip_prefix("yip_crypto_rekeys_total "))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("no rekey count in:\n{text}"))
}

/// Both enrol with yip-ctrl, get each other from it, and talk.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root in a network namespace and YIP_BIN_DIR"]
async fn enrolled_with_yip_ctrl_the_phone_and_yipd_meet() {
    ip(&["link", "set", "lo", "up"]);
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("ctrl.db");
    let db = db.to_str().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, "interop-admin-token-0123456789abcdef").unwrap();
    std::fs::set_permissions(&token, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let listen = free_port();
    let url = format!("http://{listen}");
    let ctrl = |args: &[&str]| run(Command::new(bin("yip-ctrl")).args(args));
    let field = |json: &str, name: &str| {
        let v: serde_json::Value = serde_json::from_str(json).expect("yip-ctrl prints JSON");
        v[name]
            .as_str()
            .unwrap_or_else(|| panic!("no {name} in {json}"))
            .to_string()
    };
    let created = ctrl(&["mesh", "create", "--db", db, "--name", "interop"]);
    let mesh = field(&created, "mesh_id");
    let ticket = || {
        let out = ctrl(&["ticket", "create", "--db", db, "--mesh", &mesh]);
        field(&out, "ticket")
    };
    let _ctrl = Daemon::spawn(
        "yip-ctrl",
        &[
            "serve",
            "--listen",
            &listen.to_string(),
            "--db",
            db,
            "--admin-token-file",
            token.to_str().unwrap(),
        ],
        &[],
    );
    for _ in 0..100 {
        if std::net::TcpStream::connect(listen).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let b = Keys::new();
    let b_listen = free_port();
    let extra = format!(
        "listen={b_listen}\ncontrol_url={url}\ncontrol_ticket={}\ncontrol_endpoint={b_listen}\n",
        ticket()
    );
    let _yipd = Yipd::start(&b, &extra, &[]).await;

    let (phone_url, phone_ticket) = (url.clone(), ticket());
    let enrolled = tokio::task::spawn_blocking(move || {
        enroll_with_controller(&phone_url, &phone_ticket, Some("phone".into()), None)
    })
    .await
    .unwrap()
    .expect("enrol the phone");
    let device = &enrolled.keys;
    let public = hex_encode(&device.local_public);
    let a = Keys {
        private: hex_encode(&device.local_private),
        pq_seed: hex_encode(&device.local_pq_seed),
        pq_public: hex_encode(&device.pq_public_key),
        addr: run(Command::new(bin("yipd")).args(["--addr", &public]))
            .parse()
            .unwrap(),
        public,
    };
    let mut phone = Phone::new(a, |c| {
        c.control_url = url;
        c.control_mesh_id = enrolled.response.mesh_id.clone();
        c.control_node_id = enrolled.response.node_id.clone();
        c.control_sign_private = hex_encode(&device.sign_private);
    });
    let sock = app_socket(&b).await;
    let up = until_phone_reaches(&phone, &b, &sock, SOON).await;
    let down = until_yipd_reaches(&mut phone, &sock, SOON).await;
    eprintln!("up after {up:?}, down after {down:?}");
    let got = bulk(&mut phone, &b, &sock, 1200, 500).await;
    assert!(got.0 >= 490 && got.1 >= 490, "{got:?} of 500");
}

/// The phone keeps sending, yipd has forgotten the session: the phone makes a
/// new one by itself.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn the_phone_comes_back_after_yipd_restarts() {
    let (a, b) = (Keys::new(), Keys::new());
    let phone = Phone::new(a.clone(), |_| ());
    let listen = free_port();
    phone.knows(b.as_ctrl_peer(Some(listen)));
    let conf = format!("listen={listen}\n{}", peer_block(&a, phone.addr()));
    let yipd = Yipd::start(&b, &conf, &[]).await;
    let sock = app_socket(&b).await;
    until_phone_reaches(&phone, &b, &sock, SOON).await;

    drop((yipd, sock));
    let _yipd = Yipd::start(&b, &conf, &[]).await;
    let sock = app_socket(&b).await;
    let took = until_phone_reaches(&phone, &b, &sock, Duration::from_secs(40)).await;
    eprintln!("phone reached the restarted yipd after {took:?}");
}

/// A report of another address does not move a session that works.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn a_reported_address_does_not_move_a_working_session() {
    let (a, b) = (Keys::new(), Keys::new());
    let mut phone = Phone::new(a.clone(), |_| ());
    let listen = free_port();
    phone.knows(b.as_ctrl_peer(Some(listen)));
    let conf = format!("listen={listen}\n{}", peer_block(&a, phone.addr()));
    let _yipd = Yipd::start(&b, &conf, &[]).await;
    let sock = app_socket(&b).await;
    until_phone_reaches(&phone, &b, &sock, SOON).await;
    let elsewhere = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    phone.knows(b.as_ctrl_peer(Some(elsewhere.local_addr().unwrap())));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let got = bulk(&mut phone, &b, &sock, 600, 200).await;
    assert_eq!(got, (200, 200));
    assert_eq!(phone.handle.stats().peers[0].endpoint, listen.to_string());
    let mut buf = [0u8; 64];
    assert!(elsewhere.try_recv(&mut buf).is_err(), "sent it elsewhere");
}

/// The peer's address is known, but it was away, and the relay does not know
/// it: the phone goes back to the address.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn the_phone_returns_to_the_known_address_after_the_relay() {
    let (a, b) = (Keys::new(), Keys::new());
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap().to_string();
    let mut phone = Phone::new(a.clone(), |c| c.endpoint = relay_addr);
    let listen = free_port();
    phone.knows(b.as_ctrl_peer(Some(listen)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    phone.send(&b, b"nobody there yet").await;
    // By now the handshake goes over the relay.
    tokio::time::sleep(Duration::from_secs(8)).await;
    // yipd does not know where the phone is.
    let conf = format!(
        "listen={listen}\n[peer]\npublic_key={}\npq_public_key={}\n",
        a.public, a.pq_public
    );
    let _yipd = Yipd::start(&b, &conf, &[]).await;
    let sock = app_socket(&b).await;
    let took = until_phone_reaches(&phone, &b, &sock, Duration::from_secs(30)).await;
    eprintln!("phone reached yipd after {took:?}");
    until_yipd_reaches(&mut phone, &sock, SOON).await;
}

/// yipd comes back at another address, which the controller reports.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs yipd and a network namespace"]
async fn the_phone_follows_yipd_restarted_at_another_address() {
    let (a, b) = (Keys::new(), Keys::new());
    let phone = Phone::new(a.clone(), |_| ());
    let listen = free_port();
    phone.knows(b.as_ctrl_peer(Some(listen)));
    // yipd does not know where the phone is.
    let peer = format!(
        "[peer]\npublic_key={}\npq_public_key={}\n",
        a.public, a.pq_public
    );
    let yipd = Yipd::start(&b, &format!("listen={listen}\n{peer}"), &[]).await;
    let sock = app_socket(&b).await;
    until_phone_reaches(&phone, &b, &sock, SOON).await;
    drop((yipd, sock));
    let moved = free_port();
    assert_ne!(moved, listen);
    phone.knows(b.as_ctrl_peer(Some(moved)));
    let _yipd = Yipd::start(&b, &format!("listen={moved}\n{peer}"), &[]).await;
    let sock = app_socket(&b).await;
    let took = until_phone_reaches(&phone, &b, &sock, Duration::from_secs(40)).await;
    eprintln!("phone reached yipd at its new address after {took:?}");
}

/// The peer came over the relay, which then goes away: the phone tries the
/// address it knows.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes most of a minute"]
async fn the_phone_leaves_a_dead_relay_for_the_known_address() {
    let key = |hex: &str| {
        let byte = |i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        std::array::from_fn::<u8, 32, _>(byte)
    };
    ip(&["link", "set", "lo", "up"]);
    let (a, b) = (Keys::new(), Keys::new());
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap().to_string();
    let direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let phone = Phone::new(a.clone(), |c| c.endpoint = relay_addr);
    phone.knows(b.as_ctrl_peer(Some(direct.local_addr().unwrap())));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let peer_public = key(&b.public);
    let peer_node = yip_membership::node_id(&peer_public);
    let (pending, init) = WireHandshake::start_initiator(
        &key(&b.private),
        &phone.handle.local_public_key(),
        phone.handle.local_pq_ek(),
        b"",
        1,
    )
    .unwrap();
    for payload in init {
        let mut buf = Vec::new();
        encode(
            &RendezvousMessage::RelayDeliver {
                src: peer_node,
                payload,
            },
            &mut buf,
        );
        relay.send_to(&buf, phone.addr()).await.unwrap();
    }
    let mut buf = [0u8; 4096];
    let answer = tokio::time::timeout(SOON, async {
        let mut reassembler = yip_wire::fragment::HandshakeReassembler::new();
        loop {
            let (n, from) = relay.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, phone.addr());
            if let Some(RendezvousMessage::RelaySend { dst, payload, .. }) = decode(&buf[..n]) {
                assert_eq!(dst, peer_node);
                if let Some(answer) = reassembler.process_datagram(&payload).unwrap() {
                    return answer;
                }
            }
        }
    })
    .await
    .expect("no complete answer over the relay");
    pending.complete_initiator(&answer).unwrap();
    // From here on nobody answers. Wait for the whole direct Init, even
    // when the fragments arrive in different polling intervals.
    let start = Instant::now();
    let mut reassembler = yip_wire::fragment::HandshakeReassembler::new();
    let init = 'wait: loop {
        assert!(start.elapsed() < Duration::from_secs(60), "never tried it");
        while let Ok((n, from)) = direct.try_recv_from(&mut buf) {
            assert_eq!(from, phone.addr());
            if let Some(init) = reassembler
                .process_datagram_from(Some(from), &buf[..n])
                .unwrap()
            {
                break 'wait init;
            }
        }
        phone.send(&b, b"anybody").await;
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    assert_eq!(init[0], 0, "a handshake");
    assert!(yip_core::mobile::handshake::init_mac1_ok(
        &yip_crypto::cookie::Mac1Key::new(&peer_public),
        &init,
    ));
    eprintln!("phone tried the address after {:?}", start.elapsed());
}
