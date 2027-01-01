//! Which peer a phone's packets go to, and which packets it takes from a peer.

use std::net::Ipv6Addr;
use std::time::Duration;

use yip_core::mobile::channel::{MockPacketChannel, MockPacketController};
use yip_core::mobile::{EgressProtector, MobileConfig, MobileTunnelEngine, MobileTunnelHandle};
use yip_proto::addr::node_addr;
use yip_proto::ctrl::{CtrlPeer, NetmapDelta};

struct Node {
    handle: MobileTunnelHandle,
    apps: MockPacketController,
    addr: Ipv6Addr,
}

impl Node {
    fn start() -> Self {
        let (channel, apps) = MockPacketChannel::pair(16);
        let handle = MobileTunnelEngine::with_bind_addr_str(
            Box::new(channel),
            EgressProtector::new(None),
            MobileConfig {
                keepalive_interval_secs: 0,
                ..MobileConfig::default()
            },
            Vec::new(),
            "127.0.0.1:0",
        )
        .expect("engine")
        .start();
        let addr = node_addr(&handle.local_public_key());
        Self { handle, apps, addr }
    }

    /// Tells this node about `others`, without any assigned address or route.
    async fn knows(&self, others: &[&Node]) {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let peers = others.iter().map(|o| CtrlPeer {
            node_id: String::new(),
            public_key: hex(&o.handle.local_public_key()),
            sign_pubkey: "00".repeat(32),
            pq_public_key: Some(hex(o.handle.local_pq_ek())),
            name: None,
            ipv4: None,
            ipv6: String::new(),
            routes_v4: Vec::new(),
            routes_v6: Vec::new(),
            endpoint: o.handle.local_addr().map(|a| a.to_string()),
            cert_hex: None,
            online: true,
        });
        self.handle.apply_netmap_delta(NetmapDelta {
            dns: None,
            rev: 1,
            full_snapshot: true,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: peers.collect(),
            remove_peers: Vec::new(),
            keepalive: false,
            relays: None,
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while self.handle.stats().peer_routes.len() < others.len() {
            assert!(tokio::time::Instant::now() < deadline, "peers not taken");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn nothing_arrives(&mut self) {
        let got = tokio::time::timeout(Duration::from_millis(300), self.apps.recv_outbound());
        assert!(got.await.is_err(), "a packet arrived");
    }

    async fn arrives(&mut self, pkt: &[u8]) {
        let got = tokio::time::timeout(Duration::from_secs(5), self.apps.recv_outbound());
        assert_eq!(got.await.expect("in time").expect("a packet"), pkt);
    }
}

fn packet(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0, 0, 0, 59, 64];
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(payload);
    p
}

/// Sends until `to` got a packet: the first one only starts the handshake.
async fn connect(from: &Node, to: &mut Node) {
    let pkt = packet(from.addr, to.addr, b"hello");
    for _ in 0..50 {
        from.apps.send_inbound(&pkt).await.unwrap();
        let got = tokio::time::timeout(Duration::from_millis(100), to.apps.recv_outbound());
        if let Ok(got) = got.await {
            assert_eq!(got.unwrap(), pkt);
            return;
        }
    }
    panic!("no session");
}

#[tokio::test]
async fn packets_go_to_the_peer_that_has_the_address() {
    let phone = Node::start();
    let (mut a, mut b) = (Node::start(), Node::start());
    a.knows(&[&phone]).await;
    b.knows(&[&phone]).await;
    phone.knows(&[&a, &b]).await;

    let mut routes = [a.addr, b.addr].map(|addr| format!("{addr}/128"));
    routes.sort();
    assert_eq!(phone.handle.stats().peer_routes, routes);

    connect(&phone, &mut a).await;
    connect(&phone, &mut b).await;
    for (to, payload) in [(a.addr, b"to-a"), (b.addr, b"to-b")] {
        let pkt = packet(phone.addr, to, payload);
        phone.apps.send_inbound(&pkt).await.unwrap();
        let (owner, other) = if to == a.addr {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        owner.arrives(&pkt).await;
        other.nothing_arrives().await;
    }

    // Nobody has this address.
    let lost = packet(phone.addr, "fd12::1".parse().unwrap(), b"lost");
    phone.apps.send_inbound(&lost).await.unwrap();
    a.nothing_arrives().await;
    b.nothing_arrives().await;
}

#[tokio::test]
async fn a_lone_peer_without_routes_gets_every_packet() {
    let mut phone = Node::start();
    let mut a = Node::start();
    a.knows(&[&phone]).await;
    phone.knows(&[&a]).await;
    connect(&phone, &mut a).await;
    let pkt = packet(phone.addr, "fd00:7969:70::9".parse().unwrap(), b"assigned");
    phone.apps.send_inbound(&pkt).await.unwrap();
    a.arrives(&pkt).await;
    let back = packet("fd00:7969:70::9".parse().unwrap(), phone.addr, b"back");
    a.apps.send_inbound(&back).await.unwrap();
    phone.arrives(&back).await;
}

#[tokio::test]
async fn packets_keep_the_source_address_of_their_sender() {
    let mut phone = Node::start();
    let (mut a, mut b) = (Node::start(), Node::start());
    a.knows(&[&phone]).await;
    b.knows(&[&phone]).await;
    phone.knows(&[&a, &b]).await;
    connect(&phone, &mut a).await;
    connect(&phone, &mut b).await;

    let refused = [
        b.addr,
        phone.addr,
        "fd00:7969:70::1".parse().unwrap(), // the phone's configured address
        "fe80::1".parse().unwrap(),
        "ff02::1".parse().unwrap(),
        "::1".parse().unwrap(),
        "::ffff:10.0.0.1".parse().unwrap(),
        "fd34::1".parse().unwrap(), // nobody known here
    ];
    for src in refused {
        let pkt = packet(src, phone.addr, b"refused");
        a.apps.send_inbound(&pkt).await.unwrap();
    }
    phone.nothing_arrives().await;
    let pkt = packet(a.addr, phone.addr, b"taken");
    a.apps.send_inbound(&pkt).await.unwrap();
    phone.arrives(&pkt).await;
}

#[tokio::test]
async fn a_tunnel_keeps_its_sessions_on_a_new_interface() {
    let mut phone = Node::start();
    let mut a = Node::start();
    a.knows(&[&phone]).await;
    phone.knows(&[&a]).await;
    connect(&phone, &mut a).await;

    let sessions = phone.handle.stats().tx_packets;
    let (channel, apps) = MockPacketChannel::pair(16);
    assert!(phone.handle.replace_channel(Box::new(channel)));
    phone.apps = apps;

    let out = packet(phone.addr, a.addr, b"out");
    phone.apps.send_inbound(&out).await.unwrap();
    a.arrives(&out).await;
    let back = packet(a.addr, phone.addr, b"back");
    a.apps.send_inbound(&back).await.unwrap();
    phone.arrives(&back).await;
    let sent = phone.handle.stats().tx_packets - sessions;
    assert!(sent <= 2, "no new handshake: {sent} datagrams");
}
