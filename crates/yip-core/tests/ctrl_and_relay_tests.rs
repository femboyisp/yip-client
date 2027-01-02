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
    is_valid_relay_addr, resolve_relay_uri, resolve_relay_uri_async, RelaySet,
    ACTIVE_FAILOVER_DURATION, IDLE_FAILOVER_DURATION, MAX_RELAYS,
};
use yip_core::mobile::rendezvous::{decode as rdv_decode, encode as rdv_encode, RendezvousMessage};
use yip_core::mobile::{parse_mobile_ticket, MobileConfig, NetworkTicket};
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
    assert!(parse_ctrl_url("http://127.0.0.1:8080\r\nX-Injected: 1").is_err());
    assert!(parse_ctrl_url("http://bad host:8080").is_err());
}

#[test]
fn key_free_ctrl_ticket_uri_parses_without_private_keys() {
    let uri =
        "yip://join?net=mesh-42&name=HomeMesh&ctrl=http://127.0.0.1:8080&control_ticket=tkt-abc";
    let json = parse_mobile_ticket(uri).expect("parse key-free ctrl uri");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["name"], "HomeMesh");
    assert_eq!(v["network_id"], "mesh-42");
    assert_eq!(v["control_url"], "http://127.0.0.1:8080");
    assert_eq!(v["control_ticket"], "tkt-abc");
    assert!(v["local_private_hex"].is_null());
    assert!(v["member_sign_private_hex"].is_null());

    // Ensure Debug impls redact all secret fields.
    let cfg = MobileConfig {
        local_private: "super-secret-local".into(),
        local_pq_seed: "super-secret-seed".into(),
        member_sign_private: "super-secret-member".into(),
        obf_psk: "super-secret-psk".into(),
        control_sign_private: "super-secret-ctrl".into(),
        ..MobileConfig::default()
    };
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("super-secret"));
    assert!(dbg.contains("<redacted>"));

    let tkt = NetworkTicket {
        v: 2,
        name: "n".into(),
        network_id: "net".into(),
        route_mode: "MeshOnly".into(),
        endpoint: None,
        seeds: None,
        created_at: None,
        overlay_ipv6: None,
        ca_public: None,
        cert: None,
        roots: None,
        local_private: Some("priv-secret".into()),
        local_pq_seed: Some("seed-secret".into()),
        member_sign_private: Some("sign-secret".into()),
        obf_psk: Some("psk-secret".into()),
        control_url: Some("http://127.0.0.1:8080".into()),
        control_ticket: Some("ticket-secret".into()),
        exit_gateway_endpoint: None,
        exit_gateway_public_key: None,
        exit_gateway_pq_public_key: None,
    };
    let tdbg = format!("{tkt:?}");
    assert!(!tdbg.contains("secret"));
    assert!(tdbg.contains("<redacted>"));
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
    // Empty or invalid relay update must NOT wipe the working relay set.
    assert!(!set.apply_netmap_relays(&[]));
    assert_eq!(set.all_addrs(), vec![r2, r3]);

    // MAX_RELAYS cap and invalid address filtering.
    assert!(!is_valid_relay_addr("0.0.0.0:4444".parse().unwrap(), None));
    assert!(!is_valid_relay_addr(
        "198.51.100.1:0".parse().unwrap(),
        None
    ));
    assert!(!is_valid_relay_addr(
        "224.0.0.1:4444".parse().unwrap(),
        None
    ));
    assert!(!is_valid_relay_addr(
        "255.255.255.255:4444".parse().unwrap(),
        None
    ));
    assert!(!is_valid_relay_addr(r1, Some(r1)));
    assert!(is_valid_relay_addr(
        "[2001:db8::1]:4444".parse().unwrap(),
        None
    ));
    assert!(!is_valid_relay_addr("[::]:4444".parse().unwrap(), None));
    assert!(!is_valid_relay_addr(
        "[ff02::1]:4444".parse().unwrap(),
        None
    ));

    let capped = RelaySet::from_config(&[r1.to_string(), r2.to_string(), r3.to_string()], "");
    assert_eq!(capped.slots().len(), MAX_RELAYS);

    // Degraded shared relay fallback and unknown-peer fallback.
    let mut degraded = RelaySet::from_config(&[r1.to_string(), r2.to_string()], "");
    degraded.mark_probe_sent(r1, t0);
    degraded.mark_probe_sent(r2, t0);
    assert_eq!(
        degraded.select_relay_for_peer(&[r2], true, t_idle_fail),
        Some(r2)
    );
    assert_eq!(
        degraded.select_relay_for_peer(&[], true, t_idle_fail),
        Some(r1)
    );
    assert!(resolve_relay_uri("").is_none());
}

#[tokio::test]
async fn resolve_relay_uri_async_handles_literals_and_invalid() {
    assert_eq!(
        resolve_relay_uri_async("udp://198.51.100.1:4444").await,
        Some("198.51.100.1:4444".parse().unwrap())
    );
    assert!(resolve_relay_uri_async("localhost:4444").await.is_some());
    assert!(resolve_relay_uri_async("").await.is_none());
    assert!(resolve_relay_uri_async("0.0.0.0:4444").await.is_none());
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
                    netmap_pubkey: None,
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
                    dns: None,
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
    assert!(format!("{sync_client:?}").contains("CtrlSyncClient"));
    assert_eq!(delta.relays.as_ref().unwrap().len(), 1);
    sync_client.stop();

    // Validation rejects CR/LF in mesh_id or node_id.
    assert!(CtrlSyncClient::start(
        enrolled.control_url.clone(),
        "bad\r\nmesh".into(),
        "node-1".into(),
        enrolled.keys.signing_key(),
        0,
        None,
    )
    .is_err());

    // Non-200 enroll response surfaces HTTP error cleanly.
    let err_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let err_addr = err_listener.local_addr().unwrap();
    let err_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = err_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninvalid ticket";
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    let err_url = format!("http://{err_addr}");
    let err_res = tokio::task::spawn_blocking(move || {
        enroll_with_controller(&err_url, "bad-ticket", None, None)
    })
    .await
    .unwrap();
    assert!(err_res.unwrap_err().contains("HTTP 401"));
    let _ = err_srv.await;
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
    handle.lookup_peers(vec![remote_node]);
    tokio::time::sleep(Duration::from_millis(50)).await;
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
        dns: None,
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

    // Upsert 2 peers via NetmapDelta, then verify full_snapshot prunes revoked peer
    // and remove_peers removes the remaining peer.
    let k1 = DeviceKeys::generate().unwrap();
    let k2 = DeviceKeys::generate().unwrap();
    let hex_pk = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let pk1_hex = hex_pk(&k1.local_public);
    let pk2_hex = hex_pk(&k2.local_public);
    let make_peer = |id: &str, pk: &str, ep: &str| CtrlPeer {
        node_id: id.into(),
        public_key: pk.into(),
        sign_pubkey: "cc".repeat(32),
        pq_public_key: None,
        name: Some(id.into()),
        ipv4: None,
        ipv6: "fd00::9/128".into(),
        routes_v4: Vec::new(),
        routes_v6: Vec::new(),
        endpoint: Some(ep.into()),
        cert_hex: None,
        online: true,
    };

    // Keepalive delta is a no-op.
    handle.apply_netmap_delta(NetmapDelta {
        dns: None,
        rev: 11,
        full_snapshot: false,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: Vec::new(),
        remove_peers: Vec::new(),
        keepalive: true,
        relays: None,
    });

    // Authoritative full_snapshot adds peer1 + peer2 and prunes earlier unverified peers.
    handle.apply_netmap_delta(NetmapDelta {
        dns: None,
        rev: 12,
        full_snapshot: true,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: vec![
            make_peer("p1", &pk1_hex, "198.51.100.11:443"),
            make_peer("p2", &pk2_hex, "198.51.100.12:443"),
        ],
        remove_peers: Vec::new(),
        keepalive: false,
        relays: None,
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let peers_after_snap = handle.stats().peers;
    assert_eq!(peers_after_snap.len(), 2);
    // The controller's name is shown as unverified; no handshake yet, so
    // the handshake age means nothing.
    assert!(peers_after_snap
        .iter()
        .all(|p| p.name_unverified && !p.handshake_seen));
    // Never measured: None, written as JSON null (not 0).
    assert!(peers_after_snap.iter().all(|p| p.rtt_ms.is_none()));
    let json = serde_json::to_value(&peers_after_snap[0]).unwrap();
    assert!(json["rtt_ms"].is_null());

    // Measured below the estimator's 1 ms resolution: Some(0.0), not "not
    // measured". A feedback report in the same millisecond as the send.
    {
        use yip_core::mobile::session::{PqNoiseResponderKeys, YipWireSession};
        use yip_crypto::{generate_keypair, generate_pq_keypair_for_algo, PqKemAlgorithm};
        let init_kp = generate_keypair();
        let resp_kp = generate_keypair();
        let (pq_ek, pq_dk) = generate_pq_keypair_for_algo(PqKemAlgorithm::MlKem768);
        let (mut ws, _responder) = YipWireSession::establish_pqnoise_pair(
            PqKemAlgorithm::MlKem768,
            &init_kp.private,
            PqNoiseResponderKeys {
                static_priv: &resp_kp.private,
                static_pub: &resp_kp.public,
                pq_ek: pq_ek.as_bytes(),
                pq_dk: &pq_dk.to_bytes(),
            },
            &[0x44u8; 32],
            0x1234,
        )
        .expect("wire session");
        ws.rtt.on_send(1, 1_000);
        ws.rtt.on_feedback(1, 1_000);
        assert_eq!(ws.rtt.srtt_ms(), Some(0));
        let lan = &peers_after_snap[0];
        let mut pid = [0u8; 8];
        for (i, b) in pid.iter_mut().enumerate() {
            *b = u8::from_str_radix(&lan.id[i * 2..i * 2 + 2], 16).unwrap();
        }
        handle.attach_wire_session(pid, ws);
        let after = handle.stats().peers;
        let lan_after = after.iter().find(|p| p.id == lan.id).unwrap();
        assert_eq!(lan_after.rtt_ms, Some(0.0), "below 1 ms is a reading");
        assert!(lan_after.handshake_seen);
        let json = serde_json::to_value(lan_after).unwrap();
        assert_eq!(json["rtt_ms"], serde_json::json!(0.0));
        assert!(after
            .iter()
            .filter(|p| p.id != lan.id)
            .all(|p| p.rtt_ms.is_none()));
    }

    // Next full_snapshot keeps only peer1 -> peer2 must be pruned!
    handle.apply_netmap_delta(NetmapDelta {
        dns: None,
        rev: 13,
        full_snapshot: true,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: vec![make_peer("p1", &pk1_hex, "198.51.100.11:443")],
        remove_peers: Vec::new(),
        keepalive: false,
        relays: None,
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let peers_after_prune = handle.stats().peers;
    assert_eq!(peers_after_prune.len(), 1);
    assert_eq!(peers_after_prune[0].endpoint, "198.51.100.11:443");

    // Incremental remove_peers removes peer1.
    handle.apply_netmap_delta(NetmapDelta {
        dns: None,
        rev: 14,
        full_snapshot: false,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: Vec::new(),
        remove_peers: vec![pk1_hex],
        keepalive: false,
        relays: None,
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(handle.stats().peers.is_empty());

    handle.stop();
}

#[tokio::test]
async fn engine_auto_ctrl_sync_and_keepalive_dual_probe() {
    let relay_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = relay_a.local_addr().unwrap();
    let addr_b = relay_b.local_addr().unwrap();

    // Mock yip-ctrl serving a keepalive frame + snapshot with relays [addr_a, addr_b].
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut reader = BufReader::new(&mut stream);
            let mut first = String::new();
            if reader.read_line(&mut first).await.unwrap_or(0) == 0 {
                continue;
            }
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap_or(0);
                if n == 0 || line.trim().is_empty() {
                    break;
                }
            }
            if first.starts_with("POST ") {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"ok\":true}")
                    .await;
            } else if first.starts_with("GET ") {
                let ka = NetmapDelta {
                    dns: None,
                    rev: 1,
                    full_snapshot: false,
                    self_ipv4: None,
                    self_ipv6: None,
                    upsert_peers: Vec::new(),
                    remove_peers: Vec::new(),
                    keepalive: true,
                    relays: None,
                };
                let snap = NetmapDelta {
                    dns: None,
                    rev: 2,
                    full_snapshot: true,
                    self_ipv4: None,
                    self_ipv6: None,
                    upsert_peers: Vec::new(),
                    remove_peers: Vec::new(),
                    keepalive: false,
                    relays: Some(vec![
                        RelayEndpoint {
                            id: "ra".into(),
                            uri: addr_a.to_string(),
                        },
                        RelayEndpoint {
                            id: "rb".into(),
                            uri: addr_b.to_string(),
                        },
                    ]),
                };
                let l1 = format!("{}\n", serde_json::to_string(&ka).unwrap());
                let l2 = format!("{}\n", serde_json::to_string(&snap).unwrap());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    l1.len(),
                    l1,
                    l2.len(),
                    l2
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
        }
    });

    let keys = DeviceKeys::generate().unwrap();
    let hex_32 = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let (channel, _ctrl) = MockPacketChannel::pair(16);
    let config = MobileConfig {
        network_id: "0123456789abcdef0123456789abcdef".into(),
        local_public: hex_32(&keys.local_public),
        control_url: format!("http://{ctrl_addr}"),
        control_mesh_id: "mesh-auto".into(),
        control_node_id: "node-auto".into(),
        control_sign_private: hex_32(&keys.sign_private),
        keepalive_interval_secs: 1,
        ..MobileConfig::default()
    };

    let engine = MobileTunnelEngine::new(
        Box::new(channel),
        EgressProtector::new(None),
        config,
        Vec::new(),
    )
    .expect("create auto-sync engine");
    let handle = engine.start();

    // Auto-sync receives [addr_a, addr_b] -> both relays receive Register, and keepalive tick
    // fires within ~1.2 s sending another Register + self-Lookup probe.
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), relay_a.recv_from(&mut buf))
        .await
        .expect("relay_a register via auto ctrl sync")
        .unwrap();
    assert!(matches!(
        rdv_decode(&buf[..n]),
        Some(RendezvousMessage::Register { .. })
    ));
    // Wait for keepalive tick (1 s) to exercise the dual-relay keepalive + probe path.
    tokio::time::sleep(Duration::from_millis(1_150)).await;
    handle.stop();
    srv.abort();
}

#[tokio::test]
async fn engine_ca_netmap_cert_verification_and_shared_relay_forwarding() {
    use ed25519_dalek::{Signer, SigningKey};
    use yip_membership::cert::cert_signing_body;
    use yip_membership::Cert;

    let relay_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = relay_a.local_addr().unwrap();
    let addr_b = relay_b.local_addr().unwrap();

    let ca_sk = SigningKey::from_bytes(&[0x44; 32]);
    let ca_pub = ca_sk.verifying_key().to_bytes();
    let net_id = [0x22; 16];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let make_signed_cert = |member_pk: [u8; 32], sign_pk: [u8; 32]| -> String {
        let mut cert = Cert {
            version: 1,
            network_id: net_id,
            member_pubkey: member_pk,
            member_sign_pubkey: sign_pk,
            not_before: now.saturating_sub(60),
            not_after: now + 3_600,
            tags: Vec::new(),
            ca_sig: [0u8; 64],
        };
        let body = cert_signing_body(&cert);
        cert.ca_sig = ca_sk.sign(&body).to_bytes();
        let mut out = Vec::new();
        cert.encode(&mut out);
        out.iter().map(|b| format!("{b:02x}")).collect()
    };
    let hex_32 = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();

    let self_keys = DeviceKeys::generate().unwrap();
    let self_cert_hex = make_signed_cert(self_keys.local_public, self_keys.sign_public);

    let (channel, controller) = MockPacketChannel::pair(16);
    let config = MobileConfig {
        network_id: net_id.iter().map(|b| format!("{b:02x}")).collect(),
        ca_public: hex_32(&ca_pub),
        cert: self_cert_hex,
        member_sign_private: hex_32(&self_keys.sign_private),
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
    .expect("create CA-backed engine");
    let handle = engine.start();

    let mut buf = [0u8; 4096];
    let (_, client_addr) =
        tokio::time::timeout(Duration::from_secs(2), relay_b.recv_from(&mut buf))
            .await
            .expect("relay_b register")
            .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), relay_a.recv_from(&mut buf)).await;

    // 1. Valid CA-signed peer is accepted; unsigned/forged peer is rejected.
    let valid_peer = DeviceKeys::generate().unwrap();
    let forged_peer = DeviceKeys::generate().unwrap();
    let (valid_pq_ek, _) = yip_crypto::derive_pq_keypair(
        &valid_peer.local_private,
        yip_crypto::PqKemAlgorithm::MlKem768,
    );
    let valid_pq_ek_hex: String = valid_pq_ek
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let valid_cert_hex = make_signed_cert(valid_peer.local_public, valid_peer.sign_public);
    let valid_node = yip_membership::node_id(&valid_peer.local_public);

    handle.apply_netmap_delta(NetmapDelta {
        dns: None,
        rev: 1,
        full_snapshot: true,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: vec![
            CtrlPeer {
                node_id: "valid".into(),
                public_key: hex_32(&valid_peer.local_public),
                sign_pubkey: hex_32(&valid_peer.sign_public),
                pq_public_key: Some(valid_pq_ek_hex),
                name: Some("valid".into()),
                ipv4: None,
                ipv6: "fd00::10/128".into(),
                routes_v4: Vec::new(),
                routes_v6: Vec::new(),
                endpoint: None, // forces relay path (port 0)
                cert_hex: Some(valid_cert_hex),
                online: true,
            },
            CtrlPeer {
                node_id: "forged".into(),
                public_key: hex_32(&forged_peer.local_public),
                sign_pubkey: hex_32(&forged_peer.sign_public),
                pq_public_key: None,
                name: Some("forged".into()),
                ipv4: None,
                ipv6: "fd00::11/128".into(),
                routes_v4: Vec::new(),
                routes_v6: Vec::new(),
                endpoint: Some("198.51.100.99:443".into()),
                cert_hex: None,
                online: true,
            },
        ],
        remove_peers: Vec::new(),
        keepalive: false,
        relays: None,
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(handle.stats().peers.len(), 1);

    // 2. Relay B sends a RelayDeliver + PunchHint from valid_peer -> records Relay B in seen_relays.
    let mut deliver_buf = Vec::new();
    rdv_encode(
        &RendezvousMessage::RelayDeliver {
            src: valid_node,
            payload: vec![0u8; 8],
        },
        &mut deliver_buf,
    );
    relay_b.send_to(&deliver_buf, client_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 3. Inject an outbound IPv6 mesh packet to valid_peer (fd00::10) -> engine forwards RelaySend via shared Relay B!
    let mut ipv6_pkt = vec![0u8; 48];
    ipv6_pkt[0] = 0x60;
    ipv6_pkt[24] = 0xfd;
    ipv6_pkt[39] = 0x10;
    controller.send_inbound(&ipv6_pkt).await.unwrap();

    let mut got_relay_send = false;
    for _ in 0..12 {
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(500), relay_b.recv_from(&mut buf)).await
        {
            if matches!(
                rdv_decode(&buf[..n]),
                Some(RendezvousMessage::RelaySend { .. })
            ) {
                got_relay_send = true;
                break;
            }
        }
    }
    assert!(
        got_relay_send,
        "outbound packet to relay-only peer must use shared Relay B"
    );

    // 4. Exercise ctrl.rs error paths: oversized Content-Length and closed sync port reconnect.
    let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let big_addr = big_listener.local_addr().unwrap();
    let big_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = big_listener.accept().await {
            // Read the whole request (headers, then the body its
            // Content-Length announces) before answering. A reply sent with
            // request bytes still unread lets the later close turn into a
            // TCP reset, and on Windows a reset discards the reply the
            // client has not read yet.
            let mut req = Vec::new();
            let mut b = [0u8; 2048];
            let read_all = async {
                loop {
                    let n = s.read(&mut b).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&b[..n]);
                    let text = String::from_utf8_lossy(&req);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let body_len = text[..end]
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if req.len() >= end + 4 + body_len {
                            break;
                        }
                    }
                }
            };
            let _ = tokio::time::timeout(Duration::from_secs(5), read_all).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n")
                .await;
            let _ = s.flush().await;
            // Then wait for the client to close first (it rejects the
            // Content-Length without reading a body), so our close never
            // races its read of the reply.
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while s.read(&mut b).await.map(|n| n > 0).unwrap_or(false) {}
            })
            .await;
        }
    });
    let big_url = format!("http://{big_addr}");
    let big_res =
        tokio::task::spawn_blocking(move || enroll_with_controller(&big_url, "tkt", None, None))
            .await
            .unwrap();
    let big_err = big_res.unwrap_err();
    assert!(big_err.contains("too large"), "{big_err}");
    let _ = big_srv.await;

    handle.stop();
}

#[test]
fn relay_uri_sync_resolution_and_relay_set_accessors() {
    assert_eq!(resolve_relay_uri(""), None);
    assert_eq!(resolve_relay_uri("   "), None);
    assert_eq!(resolve_relay_uri("udp://127.0.0.1:0"), None);
    assert_eq!(resolve_relay_uri("udp://224.0.0.1:4444"), None);
    assert_eq!(
        resolve_relay_uri("udp://127.0.0.1:4444"),
        Some("127.0.0.1:4444".parse().unwrap())
    );
    // Hostname resolution path (lines 86-95)
    let resolved_host = resolve_relay_uri("localhost:4444");
    assert!(resolved_host.is_some());
    assert_eq!(resolved_host.unwrap().port(), 4444);

    let a: SocketAddr = "198.51.100.1:4444".parse().unwrap();
    let b: SocketAddr = "198.51.100.2:4444".parse().unwrap();
    let c: SocketAddr = "198.51.100.3:4444".parse().unwrap();
    let mut set = RelaySet::from_config(&[], "");
    assert_eq!(set.primary_addr(), None);
    assert!(!set.contains_addr(a));

    assert!(set.apply_resolved_relays(
        vec![
            ("r1".into(), a.to_string(), a),
            ("r2".into(), b.to_string(), b),
        ],
        None,
    ));
    assert_eq!(set.primary_addr(), Some(a));
    assert!(set.contains_addr(a));
    assert!(set.contains_addr(b));
    assert!(!set.contains_addr(c));

    // Unknown address is a no-op.
    let t0 = Instant::now();
    set.mark_probe_sent(c, t0);
    set.record_reply(c, t0);

    // When primary (a) fails active deadline, select_relay_for_peer falls back to healthy b,
    // and when peer only shares unhealthy (a), it still selects (a) as shared fallback.
    set.mark_probe_sent(a, t0);
    set.record_reply(b, t0 + Duration::from_secs(5));
    let t_fail = t0 + Duration::from_secs(15);
    assert_eq!(set.select_relay_for_peer(&[], true, t_fail), Some(b));
    assert_eq!(set.select_relay_for_peer(&[c], true, t_fail), Some(b));
    assert_eq!(set.select_relay_for_peer(&[a], true, t_fail), Some(a));
}

#[test]
fn profile_store_mnemonic_backup_and_crypto_workers_updates() {
    use yip_core::mnemonic::MnemonicBackupStatus;
    use yip_core::profile::{Profile, ProfileStore, RouteMode};

    let tmp_path = std::env::temp_dir().join("yip-test-profile-store-cov.json");
    let mut store = ProfileStore::new(tmp_path);
    let profile = Profile::new(
        "TestMesh".into(),
        "0123456789abcdef0123456789abcdef".into(),
        RouteMode::MeshOnly,
    );
    let pid = profile.id.clone();
    store.add(profile).expect("add profile");

    let status = MnemonicBackupStatus {
        profile_id: pid.clone(),
        backed_up: true,
        verified_at: Some("2026-12-16T00:00:00Z".into()),
        fingerprint: "abcd1234".into(),
    };
    let updated = store
        .update_mnemonic_backup_status(&pid, status.clone())
        .expect("update mnemonic backup status");
    assert_eq!(updated.mnemonic_backup, Some(status.clone()));
    assert!(store
        .update_mnemonic_backup_status("nonexistent", status)
        .is_err());

    let updated_workers = store
        .update_crypto_workers(&pid, 4)
        .expect("update crypto workers");
    assert_eq!(updated_workers.crypto_workers, 4);
    assert!(store.update_crypto_workers("nonexistent", 2).is_err());
}

#[tokio::test]
async fn ctrl_sync_handles_http_error_backoff_and_active_stop() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let mut req_idx = 0usize;
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.starts_with("POST ") {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
                continue;
            }
            req_idx += 1;
            if req_idx == 1 {
                // Trigger non-200 sync error + reconnect backoff path
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            } else {
                // Hold stream open after sending headers + one delta so stop() exercises Shutdown::Both
                let delta =
                    r#"{"rev":1,"full_snapshot":false,"keepalive":false,"upsert_peers":[]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\n\r\n",
                    delta.len() + 1,
                    delta
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    });

    let keys = DeviceKeys::generate().expect("generate keys");
    let (client, mut rx) = CtrlSyncClient::start(
        format!("http://{addr}"),
        "0123456789abcdef0123456789abcdef".into(),
        "node-err-test".into(),
        keys.signing_key(),
        0,
        None,
    )
    .expect("start ctrl sync");

    // Wait for the reconnect after the 503 to deliver rev=1
    let delta = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for reconnect delta")
        .expect("delta received");
    assert_eq!(delta.rev, 1);

    // Calling stop() while the stream is open must unblock immediately via Shutdown::Both.
    client.stop();
    server.abort();
}

#[tokio::test]
async fn engine_relay_migration_re_looks_up_known_peers_and_fires_probe_timer() {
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

    let mut buf = [0u8; 2048];
    let _ = tokio::time::timeout(Duration::from_secs(2), relay_a.recv_from(&mut buf))
        .await
        .expect("initial register on relay A");
    let _ = tokio::time::timeout(Duration::from_secs(2), relay_b.recv_from(&mut buf))
        .await
        .expect("initial register on relay B");

    // First delta populates known_peer_nodes with a peer.
    let peer_pub = "42".repeat(32);
    let delta1 = NetmapDelta {
        dns: None,
        rev: 1,
        full_snapshot: false,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: vec![CtrlPeer {
            node_id: "peer-1".into(),
            public_key: peer_pub,
            sign_pubkey: "cc".repeat(32),
            pq_public_key: None,
            name: Some("peer-1".into()),
            ipv4: None,
            ipv6: "fd00::42/128".into(),
            routes_v4: Vec::new(),
            routes_v6: Vec::new(),
            endpoint: None,
            cert_hex: None,
            online: true,
        }],
        remove_peers: vec![],
        relays: None,
        keepalive: false,
    };
    handle.apply_netmap_delta(delta1);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Second delta migrates relays to [relay_b, relay_c] -> re-looks up known_peer_nodes on both!
    let delta2 = NetmapDelta {
        dns: None,
        rev: 2,
        full_snapshot: false,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: vec![],
        remove_peers: vec![],
        relays: Some(vec![
            RelayEndpoint {
                id: "b".into(),
                uri: format!("udp://{addr_b}"),
            },
            RelayEndpoint {
                id: "c".into(),
                uri: format!("udp://{addr_c}"),
            },
        ]),
        keepalive: false,
    };
    handle.apply_netmap_delta(delta2);

    // Relay C must receive Register, self-Lookup, and peer Lookup.
    let mut got_peer_lookup = false;
    for _ in 0..6 {
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(400), relay_c.recv_from(&mut buf)).await
        {
            if let Some(RendezvousMessage::Lookup { node }) = rdv_decode(&buf[..n]) {
                if node != [0u8; 16] {
                    got_peer_lookup = true;
                }
            }
        }
    }
    assert!(
        got_peer_lookup,
        "relay C must receive Lookup after migration"
    );

    // Wait for the 4s probe_interval tick to fire once.
    let mut got_probe = false;
    for _ in 0..3 {
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_secs(5), relay_c.recv_from(&mut buf)).await
        {
            if matches!(
                rdv_decode(&buf[..n]),
                Some(RendezvousMessage::Lookup { .. })
            ) {
                got_probe = true;
                break;
            }
        }
    }
    assert!(got_probe, "4s probe timer must send self-Lookup to relay C");
    handle.stop();
}

#[tokio::test]
async fn a_network_change_opens_a_new_socket_and_registers_at_once() {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (channel, _ctrl) = MockPacketChannel::pair(16);
    let config = MobileConfig {
        network_id: "0123456789abcdef0123456789abcdef".into(),
        relays: vec![relay.local_addr().unwrap().to_string()],
        keepalive_interval_secs: 0,
        ..MobileConfig::default()
    };
    let handle = MobileTunnelEngine::new(
        Box::new(channel),
        EgressProtector::new(None),
        config,
        Vec::new(),
    )
    .expect("create engine")
    .start();

    let mut buf = [0u8; 512];
    let mut registered_from = async || {
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .expect("no registration")
            .unwrap();
        assert!(matches!(
            rdv_decode(&buf[..n]),
            Some(RendezvousMessage::Register { .. })
        ));
        from.port()
    };
    let before = registered_from().await;
    assert_eq!(handle.local_addr().unwrap().port(), before);

    handle.network_changed();
    let after = registered_from().await;
    assert_ne!(after, before, "still the old socket");
    assert_eq!(handle.local_addr().unwrap().port(), after);
    handle.stop();
}

#[tokio::test]
async fn relays_that_did_not_resolve_are_looked_up_again() {
    let (a, b): (SocketAddr, SocketAddr) = (
        "198.51.100.1:4444".parse().unwrap(),
        "198.51.100.2:4444".parse().unwrap(),
    );
    // Started without a network: the name has no address yet.
    let mut set = RelaySet::from_config(&["relay.invalid:4444".into(), b.to_string()], "");
    assert_eq!(set.all_addrs(), [b]);
    assert!(set.has_unresolved());
    let found = |addr| vec![(None, "relay.invalid:4444".to_string(), addr)];
    assert!(set.refresh(found(a)));
    assert_eq!(set.all_addrs(), [a, b], "primary first, the other one kept");
    assert!(!set.has_unresolved());
    assert!(!set.refresh(Vec::new()), "a failed lookup changes nothing");
    assert_eq!(set.all_addrs(), [a, b]);

    let mut set = RelaySet::from_config(&[], &a.to_string());
    assert!(!set.has_unresolved());
    let again = set.wanted().resolve().await;
    assert!(!set.refresh(again), "the same address");
    assert!(!RelaySet::from_config(&[], "").has_unresolved());

    set.mark_probe_sent(a, Instant::now() - Duration::from_secs(60));
    assert!(!set.slots()[0].is_healthy(false, Instant::now()));
    set.network_changed(Instant::now());
    assert!(set.slots()[0].is_healthy(false, Instant::now()));
}

#[test]
fn a_fallback_does_not_hide_a_relay_that_did_not_resolve() {
    use std::time::{Duration, Instant};
    use yip_core::mobile::relay_set::RelaySet;

    let mut set = RelaySet::from_config(&["relay.invalid:4444".into()], "192.0.2.1:4444");
    assert_eq!(set.slots().len(), 1);
    assert!(set.has_unresolved());

    // Looked up again after growing pauses, and soon after a network change.
    let start = Instant::now();
    let at = |secs| start + Duration::from_secs(secs);
    assert!(set.lookup_due(at(0)));
    assert!(!set.lookup_due(at(19)));
    assert!(set.lookup_due(at(20)));
    assert!(!set.lookup_due(at(59)));
    assert!(set.lookup_due(at(60)));
    set.network_changed(at(61));
    assert!(!set.lookup_due(at(80)));
    assert!(set.lookup_due(at(81)));

    let addr = "192.0.2.2:4444".parse().unwrap();
    assert!(set.refresh(vec![(None, "relay.invalid:4444".into(), addr)]));
    assert_eq!(set.all_addrs(), vec![addr]);
    assert!(!set.lookup_due(at(1000)));
}

#[tokio::test]
async fn a_relay_that_moved_to_anothers_address_gives_up_its_old_one() {
    use yip_core::mobile::relay_set::RelaySet;

    let same = "192.0.2.1:4444";
    let uris = [same.to_string(), format!("udp://{same}")];
    let mut set = RelaySet::from_config(&uris, "");
    let old = "192.0.2.9:4444".parse().unwrap();
    assert!(set.refresh(vec![(None, uris[1].clone(), old)]));
    assert_eq!(set.all_addrs(), vec![same.parse().unwrap(), old]);

    let found = set.wanted().resolve().await;
    assert!(set.refresh(found));
    assert_eq!(set.all_addrs(), vec![same.parse().unwrap()]);
}
