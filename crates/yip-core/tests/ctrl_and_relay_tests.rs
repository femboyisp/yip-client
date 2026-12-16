//! Tests for `yip-ctrl` on-device enrollment (#75), resumable NDJSON sync, and
//! multi-relay sharding / dual registration / failover (#89).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use yip_core::mobile::channel::{EgressProtector, MockPacketChannel};
use yip_core::mobile::ctrl::{enroll_with_controller, parse_ctrl_url, CtrlSyncClient, DeviceKeys};
use yip_core::mobile::engine::MobileTunnelEngine;
use yip_core::mobile::relay_set::{
    resolve_relay_uri, RelaySet, ACTIVE_FAILOVER_DURATION, IDLE_FAILOVER_DURATION,
};
use yip_core::mobile::rendezvous::{decode as rdv_decode, encode as rdv_encode, RendezvousMessage};
use yip_core::mobile::{parse_mobile_ticket, MobileConfig};
use yip_proto::ctrl::{
    parse_yip_sig_header, CtrlEnrollRequest, CtrlEnrollResponse, CtrlPeer, NetmapDelta,
    RelayEndpoint,
};

#[test]
fn parse_ctrl_url_handles_variants_and_rejects_invalid() {
    let ep = parse_ctrl_url("http://127.0.0.1:8080").unwrap();
    assert_eq!(ep.host_port, "127.0.0.1:8080");
    assert_eq!(ep.host_header, "127.0.0.1:8080");
    assert_eq!(ep.base_path, "");

    let ep2 = parse_ctrl_url("http://ctrl.example.com/api/").unwrap();
    assert_eq!(ep2.host_port, "ctrl.example.com:80");
    assert_eq!(ep2.base_path, "/api");

    let ep3 = parse_ctrl_url("10.0.0.5:9090").unwrap();
    assert_eq!(ep3.host_port, "10.0.0.5:9090");

    assert!(parse_ctrl_url("https://ctrl.example.com").is_err());
    assert!(parse_ctrl_url("http://").is_err());
}

#[test]
fn key_free_ctrl_ticket_uri_parses_without_private_keys() {
    let uri =
        "yip://join?net=mesh-42&name=HomeMesh&ctrl=http://127.0.0.1:8080&control_ticket=tkt-abc";
    let json = parse_mobile_ticket(uri).expect("parse key-free ctrl uri");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["name"], "HomeMesh");
    assert_eq!(v["network_id"], "mesh-42");
    assert!(v["local_private_hex"].is_null());
    assert!(v["member_sign_private_hex"].is_null());
}

#[test]
fn relay_set_dual_tracking_migration_and_failover() {
    let r1: SocketAddr = "198.51.100.1:4444".parse().unwrap();
    let r2: SocketAddr = "198.51.100.2:4444".parse().unwrap();
    let r3: SocketAddr = "198.51.100.3:4444".parse().unwrap();

    // Fallback to legacy single endpoint when relays list is empty.
    let legacy = RelaySet::from_config(&[], "udp://198.51.100.1:4444");
    assert_eq!(legacy.all_addrs(), vec![r1]);
    assert!(legacy.contains_addr(r1));
    assert!(!legacy.contains_addr(r2));

    // Ordered pair with deduplication.
    let mut set = RelaySet::from_config(
        &[
            "198.51.100.1:4444".into(),
            "198.51.100.2:4444".into(),
            "198.51.100.1:4444".into(),
        ],
        "",
    );
    assert_eq!(set.all_addrs(), vec![r1, r2]);
    assert_eq!(set.primary_addr(), Some(r1));

    let t0 = Instant::now();
    // Both healthy: shared selection picks primary (r1).
    assert_eq!(set.select_relay_for_peer(&[r1, r2], true, t0), Some(r1));
    // Peer only on secondary (r2): picks shared relay r2!
    assert_eq!(set.select_relay_for_peer(&[r2], true, t0), Some(r2));

    // Probe sent to r1 at t0; after ACTIVE_FAILOVER_DURATION (11s) while carrying traffic,
    // r1 is unhealthy and selection fails over to r2!
    set.mark_probe_sent(r1, t0);
    let t_before = t0 + Duration::from_secs(5);
    assert_eq!(
        set.select_relay_for_peer(&[r1, r2], true, t_before),
        Some(r1)
    );

    let t_active_fail = t0 + ACTIVE_FAILOVER_DURATION + Duration::from_secs(1);
    assert_eq!(
        set.select_relay_for_peer(&[r1, r2], true, t_active_fail),
        Some(r2)
    );
    // While idle (< 30s), r1 is still within IDLE_FAILOVER_DURATION.
    assert_eq!(
        set.select_relay_for_peer(&[r1, r2], false, t_active_fail),
        Some(r1)
    );
    let t_idle_fail = t0 + IDLE_FAILOVER_DURATION + Duration::from_secs(1);
    assert_eq!(
        set.select_relay_for_peer(&[r1, r2], false, t_idle_fail),
        Some(r2)
    );

    // Reply from r1 restores health.
    set.record_reply(r1, t_idle_fail);
    assert_eq!(
        set.select_relay_for_peer(&[r1, r2], true, t_idle_fail),
        Some(r1)
    );

    // Netmap migration moves network from [r1, r2] to [r2, r3], preserving r2's state.
    let changed = set.apply_netmap_relays(&[
        RelayEndpoint {
            id: "relay-2".into(),
            uri: r2.to_string(),
        },
        RelayEndpoint {
            id: "relay-3".into(),
            uri: r3.to_string(),
        },
    ]);
    assert!(changed);
    assert_eq!(set.all_addrs(), vec![r2, r3]);
    assert!(!set.contains_addr(r1));
    assert!(set.contains_addr(r3));
    // Re-applying identical set returns false.
    assert!(!set.apply_netmap_relays(&[
        RelayEndpoint {
            id: "relay-2".into(),
            uri: r2.to_string(),
        },
        RelayEndpoint {
            id: "relay-3".into(),
            uri: r3.to_string(),
        },
    ]));
    assert!(resolve_relay_uri("").is_none());
}

#[tokio::test]
async fn enroll_with_controller_sends_public_keys_only_and_syncs_deltas() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Mock HTTP/1.1 yip-ctrl handling /v1/enroll, /v1/meshes/{id}/heartbeat, and /v1/meshes/{id}/sync.
    let server = tokio::spawn(async move {
        let mut enrolled_pub: Option<String> = None;
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut reader = BufReader::new(&mut stream);
            let mut first = String::new();
            if reader.read_line(&mut first).await.unwrap_or(0) == 0 {
                continue;
            }
            let parts: Vec<&str> = first.split_whitespace().collect();
            let (method, target) = (parts[0].to_string(), parts[1].to_string());
            let mut content_len = 0usize;
            let mut auth_hdr = None;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap_or(0);
                if n == 0 || line.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if k.eq_ignore_ascii_case("authorization") {
                        auth_hdr = Some(v.trim().to_string());
                    }
                }
            }
            let mut body = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body).await;
            }

            if method == "POST" && target == "/v1/enroll" {
                let req: CtrlEnrollRequest = serde_json::from_slice(&body).unwrap();
                assert_eq!(req.ticket, "tkt-secret-1");
                assert_eq!(req.public_key.len(), 64);
                assert_eq!(req.sign_pubkey.len(), 64);
                assert!(req.pq_public_key.is_some());
                // Ensure the JSON payload never contains private key fields.
                let body_str = String::from_utf8_lossy(&body);
                assert!(!body_str.contains("private"));
                enrolled_pub = Some(req.public_key.clone());

                let resp = CtrlEnrollResponse {
                    mesh_id: "0123456789abcdef0123456789abcdef".into(),
                    node_id: "node-abc".into(),
                    ipv4: Some("10.42.0.2/16".into()),
                    ipv6: "fd00::2/128".into(),
                    ca_addr: None,
                    ca_pubkeys: Vec::new(),
                    bootstrap_token_hex: None,
                    revision: 1,
                };
                let json = serde_json::to_string(&resp).unwrap();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    json.len(),
                    json
                );
                let _ = stream.write_all(http.as_bytes()).await;
            } else if method == "POST" && target.ends_with("/heartbeat") {
                assert!(parse_yip_sig_header(auth_hdr.as_deref().unwrap()).is_ok());
                let resp = r#"{"ok":true}"#;
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp.len(),
                    resp
                );
                let _ = stream.write_all(http.as_bytes()).await;
            } else if method == "GET" && target.contains("/sync") {
                assert!(parse_yip_sig_header(auth_hdr.as_deref().unwrap()).is_ok());
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";
                let _ = stream.write_all(hdr.as_bytes()).await;
                let delta = NetmapDelta {
                    rev: 2,
                    full_snapshot: true,
                    self_ipv4: Some("10.42.0.2/16".into()),
                    self_ipv6: Some("fd00::2/128".into()),
                    upsert_peers: vec![CtrlPeer {
                        node_id: "peer-1".into(),
                        public_key: enrolled_pub.clone().unwrap_or_else(|| "aa".repeat(32)),
                        sign_pubkey: "bb".repeat(32),
                        pq_public_key: None,
                        name: Some("laptop".into()),
                        ipv4: Some("10.42.0.3/16".into()),
                        ipv6: "fd00::3/128".into(),
                        routes_v4: Vec::new(),
                        routes_v6: Vec::new(),
                        endpoint: Some("198.51.100.9:443".into()),
                        cert_hex: None,
                        online: true,
                    }],
                    remove_peers: Vec::new(),
                    keepalive: false,
                    relays: Some(vec![RelayEndpoint {
                        id: "r1".into(),
                        uri: "198.51.100.1:4444".into(),
                    }]),
                };
                let line = format!("{}\n", serde_json::to_string(&delta).unwrap());
                // Split one NDJSON frame across 2 chunks to verify proxy-safe buffering.
                let mid = line.len() / 2;
                let p1 = &line[..mid];
                let p2 = &line[mid..];
                let chunked = format!(
                    "{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    p1.len(),
                    p1,
                    p2.len(),
                    p2
                );
                let _ = stream.write_all(chunked.as_bytes()).await;
                let _ = stream.flush().await;
            }
        }
    });

    let url = format!("http://{addr}");
    let enrolled = tokio::task::spawn_blocking(move || {
        enroll_with_controller(&url, "tkt-secret-1", Some("phone".into()), None)
    })
    .await
    .unwrap()
    .expect("enroll must succeed");

    assert_eq!(
        enrolled.response.mesh_id,
        "0123456789abcdef0123456789abcdef"
    );
    assert_eq!(enrolled.response.node_id, "node-abc");
    assert!(!format!("{:?}", enrolled.keys).contains("private"));

    let (sync_client, mut rx) = CtrlSyncClient::start(
        enrolled.control_url.clone(),
        enrolled.response.mesh_id.clone(),
        enrolled.response.node_id.clone(),
        enrolled.keys.signing_key(),
        0,
        None,
    )
    .expect("start ctrl sync");

    let delta = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("delta timeout")
        .expect("delta received");
    assert_eq!(delta.rev, 2);
    assert_eq!(sync_client.last_rev(), 2);
    assert_eq!(delta.relays.as_ref().unwrap().len(), 1);
    sync_client.stop();
    server.abort();
}

#[tokio::test]
async fn engine_dual_registers_on_relay_pair_and_migrates_on_netmap_delta() {
    let relay_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = relay_a.local_addr().unwrap();
    let addr_b = relay_b.local_addr().unwrap();
    let addr_c = relay_c.local_addr().unwrap();

    let (channel, _ctrl) = MockPacketChannel::pair(16);
    let config = MobileConfig {
        network_id: "0123456789abcdef0123456789abcdef".into(),
        relays: vec![addr_a.to_string(), addr_b.to_string()],
        keepalive_interval_secs: 0,
        ..MobileConfig::default()
    };

    let engine = MobileTunnelEngine::new(
        Box::new(channel),
        EgressProtector::new(None),
        config,
        Vec::new(),
    )
    .expect("create engine");
    let handle = engine.start();

    // Both Relay A (primary) and Relay B (secondary) must receive Register!
    let mut buf_a = [0u8; 512];
    let mut buf_b = [0u8; 512];
    let (na, client_addr) =
        tokio::time::timeout(Duration::from_secs(2), relay_a.recv_from(&mut buf_a))
            .await
            .expect("relay A register timeout")
            .unwrap();
    let (nb, _) = tokio::time::timeout(Duration::from_secs(2), relay_b.recv_from(&mut buf_b))
        .await
        .expect("relay B register timeout")
        .unwrap();
    assert!(matches!(
        rdv_decode(&buf_a[..na]),
        Some(RendezvousMessage::Register { .. })
    ));
    assert!(matches!(
        rdv_decode(&buf_b[..nb]),
        Some(RendezvousMessage::Register { .. })
    ));

    // Secondary Relay B sends PeerInfo for a remote peer -> engine must accept from Relay B!
    let remote_keys = DeviceKeys::generate().unwrap();
    let remote_node = yip_membership::node_id(&remote_keys.local_public);
    let mut info_buf = Vec::new();
    rdv_encode(
        &RendezvousMessage::PeerInfo {
            node: remote_node,
            reflexive: "198.51.100.55:443".parse().unwrap(),
            record: None,
        },
        &mut info_buf,
    );
    relay_b.send_to(&info_buf, client_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        handle
            .stats()
            .peers
            .iter()
            .any(|p| p.endpoint == "198.51.100.55:443"),
        "engine must accept PeerInfo from secondary relay"
    );

    // Controller moves the network to Relay C via NetmapDelta -> Relay C immediately receives Register!
    handle.apply_netmap_delta(NetmapDelta {
        rev: 10,
        full_snapshot: false,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: Vec::new(),
        remove_peers: Vec::new(),
        keepalive: false,
        relays: Some(vec![RelayEndpoint {
            id: "relay-c".into(),
            uri: addr_c.to_string(),
        }]),
    });

    let mut buf_c = [0u8; 512];
    let (nc, _) = tokio::time::timeout(Duration::from_secs(2), relay_c.recv_from(&mut buf_c))
        .await
        .expect("relay C register timeout after netmap migration")
        .unwrap();
    assert!(matches!(
        rdv_decode(&buf_c[..nc]),
        Some(RendezvousMessage::Register { .. })
    ));

    handle.stop();
}
