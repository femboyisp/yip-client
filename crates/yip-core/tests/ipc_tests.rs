#![cfg(unix)]

use std::path::PathBuf;
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixListener;
use yip_core::errors::YipError;
use yip_core::ipc::{DaemonStatus, IpcClient, PeerInfo};
use yip_core::mock::MockYipd;
use yip_core::telemetry::{TelemetryEngine, TelemetrySnapshot};

/// Trust the test user to serve sockets: tests are not root.
fn trusted(path: impl Into<std::path::PathBuf>) -> IpcClient {
    use std::os::unix::fs::MetadataExt;
    let dir = tempdir().unwrap();
    let uid = std::fs::metadata(dir.path()).unwrap().uid();
    IpcClient::new(path).with_trust(yip_core::control::DaemonTrust::root_only().with_uid(uid))
}

#[tokio::test]
async fn test_ipc_client_connection_lifecycle() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("yipd.sock");
    let mock = MockYipd::bind(&socket_path).await.unwrap();

    let client = trusted(socket_path.clone());
    assert_eq!(client.socket_path(), socket_path.as_path());

    // 1. Negotiate hello v1
    let version = client.hello().await.expect("failed to negotiate hello");
    assert_eq!(version, 1);

    // 2. Status (running yipd is connected)
    let status = client.status().await.expect("failed to query status");
    assert!(status.connected);
    assert_eq!(status.overlay_ip.as_deref(), Some("fd00:yip:4f9a::2a"));
    assert_eq!(status.network_id.as_deref(), Some("e4f892a0b1c2d3e4"));

    // 3. List peers
    let peers = client.list_peers().await.expect("failed to list peers");
    assert_eq!(peers.len(), 2);
    assert_eq!(peers[0].name, "core-relay-us-east");
    assert_eq!(peers[0].ip, "fd00:yip:4f9a::1");
    assert_eq!(peers[0].rtt_ms, Some(6.2));
    assert_eq!(peers[0].rx_bytes, Some(18400000));
    assert_eq!(peers[0].tx_bytes, Some(4200000));
    assert!(peers[0].direct);

    assert_eq!(peers[1].name, "home-nas");
    assert_eq!(peers[1].ip, "fd00:yip:4f9a::12");
    assert_eq!(peers[1].rtt_ms, Some(3.1));
    assert_eq!(peers[1].rx_bytes, Some(5800000));
    assert_eq!(peers[1].tx_bytes, Some(1200000));
    assert!(peers[1].direct);

    // 4. Split tunnel query + update round-trip across connections
    let st = client
        .get_split_tunnel()
        .await
        .expect("failed to get split tunnel");
    assert!(!st.enabled);

    let new_cfg = yip_core::profile::SplitTunnelConfig {
        enabled: true,
        mode: yip_core::profile::SplitMode::Include,
        cidrs: vec!["10.42.0.0/16".to_string()],
        domains: vec!["internal.example".to_string()],
        apps: vec!["firefox".to_string()],
    };
    client
        .set_split_tunnel(&new_cfg)
        .await
        .expect("failed to set split tunnel");
    let st2 = client
        .get_split_tunnel()
        .await
        .expect("failed to get updated split tunnel");
    assert!(st2.enabled);
    assert_eq!(st2.mode, "include");
    assert_eq!(st2.cidrs, vec!["10.42.0.0/16"]);
    assert_eq!(st2.domains, vec!["internal.example"]);
    assert_eq!(st2.apps, vec!["firefox"]);

    // 5. Subscribe to v1 telemetry stream
    let mut sub = client
        .subscribe(500, true)
        .await
        .expect("failed to subscribe");
    let frame = sub
        .next_frame()
        .await
        .expect("failed to read telemetry frame")
        .expect("expected initial telemetry frame");
    assert_eq!(frame.seq, 0);
    assert!(frame.peers.is_some());
    sub.unsubscribe().await.expect("failed to unsubscribe");

    // 6. Reload (v1 without path)
    let reload_msg = client.reload().await.expect("failed to reload");
    assert!(reload_msg.contains("reloaded"));

    // 7. Disconnected status reflection
    mock.set_connected(false);
    let status = client.status().await.expect("failed to query status");
    assert!(!status.connected);
    assert_eq!(status.overlay_ip, None);
}

#[tokio::test]
async fn test_ipc_client_nonexistent_socket_fails() {
    let client = trusted(PathBuf::from("/nonexistent/yipd.sock"));
    let err = client.status().await.unwrap_err();
    match err {
        YipError::Ipc(msg) => assert!(msg.contains("yipd is not running"), "{msg}"),
        other => panic!("expected YipError::Ipc, got {other:?}"),
    }
}

#[tokio::test]
async fn test_ipc_client_server_error_response() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("error.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let resp = b"{\"status\":\"error\",\"message\":\"profile not found\"}\n";
            let _ = stream.write_all(resp).await;
        }
    });

    let client = trusted(&socket_path);
    let err = client.status().await.unwrap_err();
    match err {
        YipError::Ipc(msg) => assert_eq!(msg, "profile not found"),
        other => panic!("expected YipError::Ipc, got {other:?}"),
    }
}

#[tokio::test]
async fn test_ipc_client_server_error_default_message() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("error_no_msg.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let resp = b"{\"status\":\"error\"}\n";
            let _ = stream.write_all(resp).await;
        }
    });

    let client = trusted(&socket_path);
    let err = client.status().await.unwrap_err();
    match err {
        YipError::Ipc(msg) => assert_eq!(msg, "unknown error"),
        other => panic!("expected YipError::Ipc, got {other:?}"),
    }
}

#[tokio::test]
async fn test_ipc_client_invalid_json_response() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("invalid_json.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let resp = b"not json at all\n";
            let _ = stream.write_all(resp).await;
        }
    });

    let client = trusted(&socket_path);
    let err = client.status().await.unwrap_err();
    match err {
        YipError::Ipc(msg) => assert!(msg.contains("Invalid response JSON")),
        other => panic!("expected YipError::Ipc, got {other:?}"),
    }
}

#[tokio::test]
async fn test_ipc_client_empty_response_eof() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("empty_eof.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            drop(stream);
        }
    });

    let client = trusted(&socket_path);
    let err = client.status().await.unwrap_err();
    match err {
        YipError::Ipc(msg) => assert_eq!(msg, "Empty response from yipd"),
        other => panic!("expected YipError::Ipc, got {other:?}"),
    }
}

#[tokio::test]
async fn test_ipc_client_list_peers_invalid_peers_format() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("bad_peers.sock");
    serve_once(
        &socket_path,
        b"{\"status\":\"ok\",\"peers\":{\"not\":\"a list\"}}\n",
    );

    let client = trusted(&socket_path);
    let err = client.list_peers().await.unwrap_err();
    match err {
        YipError::Ipc(msg) => assert!(msg.contains("Failed to parse peers")),
        other => panic!("expected YipError::Ipc, got {other:?}"),
    }
}

#[test]
fn test_ipc_types_serde_and_debug() {
    let status = DaemonStatus {
        connected: true,
        overlay_ip: Some("fd00::1".to_string()),
        network_id: Some("net-123".to_string()),
        active_kem: Some("ML-KEM-768 (FIPS 203)".to_string()),
        crypto_workers: 4,
    };
    let json = serde_json::to_string(&status).unwrap();
    let deserialized: DaemonStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(status, deserialized);
    assert_eq!(format!("{status:?}"), format!("{deserialized:?}"));

    let peer = PeerInfo {
        name: "test-peer".to_string(),
        ip: "10.0.0.1".to_string(),
        rtt_ms: Some(12.5),
        rx_bytes: Some(1000),
        tx_bytes: Some(2000),
        direct: true,
        kem_algo: "ML-KEM-768".to_string(),
        pqc_hybrid: true,
        ..Default::default()
    };
    let json_peer = serde_json::to_string(&peer).unwrap();
    let deserialized_peer: PeerInfo = serde_json::from_str(&json_peer).unwrap();
    assert_eq!(peer, deserialized_peer);
    assert_eq!(format!("{peer:?}"), format!("{deserialized_peer:?}"));

    let client = trusted("/tmp/test.sock");
    assert!(format!("{client:?}").contains("IpcClient"));
    let cloned_client = client.clone();
    assert_eq!(cloned_client.socket_path(), client.socket_path());
}

#[test]
fn test_telemetry_engine_rolling_samples() {
    let mut engine = TelemetryEngine::new(3);
    assert_eq!(engine.max_samples(), 3);
    assert!(engine.samples().is_empty());

    // 1. Add first sample: 25.0 / 100.0 -> 25
    engine.record_sample(25.0, 100.0);
    assert_eq!(engine.samples(), &[25]);

    // 2. Add second sample: 50.0 / 100.0 -> 50
    engine.record_sample(50.0, 100.0);
    assert_eq!(engine.samples(), &[25, 50]);

    // 3. Add third sample: 75.0 / 100.0 -> 75
    engine.record_sample(75.0, 100.0);
    assert_eq!(engine.samples(), &[25, 50, 75]);

    // 4. Exceed capacity: oldest (25) evicted, 100 appended
    engine.record_sample(100.0, 100.0);
    assert_eq!(engine.samples(), &[50, 75, 100]);

    // 5. Clamping upper bound: 150.0 / 100.0 -> 100
    engine.record_sample(150.0, 100.0);
    assert_eq!(engine.samples(), &[75, 100, 100]);

    // 6. Clamping lower bound: -5.0 / 100.0 -> 0
    engine.record_sample(-5.0, 100.0);
    assert_eq!(engine.samples(), &[100, 100, 0]);

    // 7. Clear
    engine.clear();
    assert!(engine.samples().is_empty());
}

#[test]
fn test_telemetry_engine_edge_cases() {
    // Zero max_samples
    let mut zero_engine = TelemetryEngine::new(0);
    zero_engine.record_sample(50.0, 100.0);
    assert!(zero_engine.samples().is_empty());
    assert_eq!(zero_engine.max_samples(), 0);

    // Zero max_expected_mbps or NaN
    let mut engine = TelemetryEngine::new(5);
    engine.record_sample(50.0, 0.0);
    assert_eq!(engine.samples(), &[0]);

    engine.record_sample(50.0, -10.0);
    assert_eq!(engine.samples(), &[0, 0]);

    engine.record_sample(f64::NAN, 100.0);
    assert_eq!(engine.samples(), &[0, 0, 0]);

    engine.record_sample(50.0, f64::NAN);
    assert_eq!(engine.samples(), &[0, 0, 0, 0]);

    // Clone and Debug
    let engine_clone = engine.clone();
    assert_eq!(engine_clone.samples(), engine.samples());
    assert!(format!("{engine:?}").contains("TelemetryEngine"));
}

#[test]
fn test_telemetry_snapshot_and_serde() {
    let mut engine = TelemetryEngine::new(10);
    assert_eq!(engine.active_kem(), "unknown");
    assert_eq!(engine.pqc_handshakes(), 0, "nothing counted yet");
    assert_eq!(engine.snapshot(None, None, None).hybrid_security_bits, 0);

    engine.set_active_kem("ML-KEM-512", 256);
    assert_eq!(engine.active_kem(), "ML-KEM-512");
    engine.increment_pqc_handshakes();
    engine.increment_pqc_handshakes();
    assert_eq!(engine.pqc_handshakes(), 2);

    engine.record_sample(40.0, 100.0);
    engine.record_sample(80.0, 100.0);

    let snap = engine.snapshot(Some(42.5), Some(12.3), Some(5.8));
    assert_eq!(snap.down_mbps, Some(42.5));
    assert_eq!(snap.up_mbps, Some(12.3));
    assert_eq!(
        snap.fec_recovery_rate, 0.0,
        "no FEC measurement reads as no data"
    );
    assert_eq!(snap.avg_rtt_ms, Some(5.8));
    assert_eq!(snap.sparkline_samples, vec![40, 80]);
    assert_eq!(snap.active_kem, "ML-KEM-512");
    assert_eq!(snap.pqc_handshakes, 2);
    assert_eq!(snap.hybrid_security_bits, 256);

    let custom_fec_snap = engine.snapshot_with_fec(Some(10.0), Some(5.0), 98.7, Some(4.2));
    assert_eq!(custom_fec_snap.fec_recovery_rate, 98.7);

    // Default
    let default_snap = TelemetrySnapshot::default();
    // No rate measured: None (JSON null, NO DATA), not 0.0.
    assert_eq!(default_snap.down_mbps, None);
    assert_eq!(default_snap.up_mbps, None);
    let unmeasured = engine.snapshot(None, None, None);
    let unmeasured_json = serde_json::to_value(&unmeasured).unwrap();
    assert!(unmeasured_json["down_mbps"].is_null());
    assert!(unmeasured_json["up_mbps"].is_null());
    let parsed: TelemetrySnapshot = serde_json::from_value(unmeasured_json).unwrap();
    assert_eq!(parsed.down_mbps, None, "null parses back as no data");
    assert_eq!(default_snap.fec_recovery_rate, 0.0);
    assert!(default_snap.sparkline_samples.is_empty());

    // Serde roundtrip
    let json = serde_json::to_string(&snap).unwrap();
    let deserialized: TelemetrySnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(snap, deserialized);
    assert_eq!(format!("{snap:?}"), format!("{deserialized:?}"));
}

#[test]
fn test_jitter_histogram_and_diagnostics() {
    use yip_core::telemetry::{FecCounters, JitterHistogram, RouteEntry};

    // 1. Empty sample computation
    let empty_hist = JitterHistogram::compute(&[]);
    assert_eq!(empty_hist.p50_ms, 0.0);
    assert_eq!(empty_hist.p90_ms, 0.0);
    assert_eq!(empty_hist.p99_ms, 0.0);
    assert_eq!(empty_hist.jitter_ms, 0.0);
    assert_eq!(empty_hist.buckets.len(), 6);
    assert_eq!(empty_hist.buckets[0].1, 0);
    assert_eq!(empty_hist.sample_count, 0, "shown as no data");

    // 2. Multi-sample computation with varied RTTs
    let samples = vec![3.2, 4.5, 6.1, 8.4, 12.5, 18.0, 32.0, 65.0, 120.0];
    let hist = JitterHistogram::compute(&samples);

    // Check percentiles
    assert!(hist.p50_ms > 5.0 && hist.p50_ms < 15.0);
    assert!(hist.p90_ms >= 65.0);
    assert_eq!(hist.p99_ms, 120.0);
    assert!(hist.jitter_ms > 0.0);
    assert_eq!(hist.sample_count, 9);

    // Buckets:
    // < 5ms: 3.2, 4.5 -> 2
    // 5-10ms: 6.1, 8.4 -> 2
    // 10-25ms: 12.5, 18.0 -> 2
    // 25-50ms: 32.0 -> 1
    // 50-100ms: 65.0 -> 1
    // > 100ms: 120.0 -> 1
    assert_eq!(hist.buckets[0].1, 2);
    assert_eq!(hist.buckets[1].1, 2);
    assert_eq!(hist.buckets[2].1, 2);
    assert_eq!(hist.buckets[3].1, 1);
    assert_eq!(hist.buckets[4].1, 1);
    assert_eq!(hist.buckets[5].1, 1);

    // 3. TelemetryEngine RTT recording and eviction
    let mut engine = TelemetryEngine::new(10);
    for i in 0..70 {
        engine.record_rtt_sample(i as f64);
    }
    assert_eq!(engine.rtt_samples().len(), 60);
    assert_eq!(engine.rtt_samples()[0], 10.0);
    assert_eq!(engine.rtt_samples()[59], 69.0);

    // Ignore NaN and negative
    engine.record_rtt_sample(f64::NAN);
    engine.record_rtt_sample(-10.0);
    assert_eq!(engine.rtt_samples().len(), 60);

    // 4. Set FEC counters and routes
    let fec = FecCounters {
        transmitted_symbols: 1000,
        recovered_packets: 25,
        unrecoverable_burst_drops: 0,
        data_symbols: 880,
        parity_symbols: 120,
        current_redundancy_pct: 12,
    };
    engine.set_fec_counters(fec.clone());

    let routes = vec![RouteEntry {
        prefix: "fd00:yip:4f9a::/64".to_string(),
        next_hop: "fd00:yip:4f9a::1".to_string(),
        peer_name: "core-relay".to_string(),
        direct: true,
        mtu: 1420,
        margin: 140,
        metric: 10,
    }];
    engine.set_routes(routes.clone());

    let snap = engine.snapshot(Some(50.0), Some(10.0), Some(20.0));
    assert_eq!(snap.fec_counters, Some(fec));
    assert_eq!(snap.routes, routes);
    assert_eq!(snap.histogram.buckets.len(), 6);

    // Clear clears both
    engine.clear();
    assert!(engine.samples().is_empty());
    assert!(engine.rtt_samples().is_empty());

    // 5. Split-tunnel bypass telemetry counters
    use yip_core::telemetry::BypassStats;
    let mut bypass_engine = TelemetryEngine::new(10);
    assert_eq!(*bypass_engine.bypass_stats(), BypassStats::default());

    bypass_engine.record_bypass(1420);
    bypass_engine.record_bypass(800);
    assert_eq!(bypass_engine.bypass_stats().bypassed_packets, 2);
    assert_eq!(bypass_engine.bypass_stats().bypassed_bytes, 2220);

    bypass_engine.record_overlay_traffic(1500);
    assert_eq!(bypass_engine.bypass_stats().overlay_routed_packets, 1);
    assert_eq!(bypass_engine.bypass_stats().overlay_routed_bytes, 1500);

    let custom_stats = BypassStats {
        bypassed_packets: 42,
        bypassed_bytes: 65536,
        overlay_routed_packets: 100,
        overlay_routed_bytes: 131072,
        active_excluded_apps: 3,
        active_excluded_cidrs: 5,
        active_excluded_domains: 2,
    };
    bypass_engine.set_bypass_stats(custom_stats.clone());
    assert_eq!(*bypass_engine.bypass_stats(), custom_stats);

    let snap2 = bypass_engine.snapshot(Some(100.0), Some(50.0), Some(5.0));
    assert_eq!(snap2.bypass_stats, custom_stats);

    // 6. DAITA cover and padding overhead telemetry
    use yip_core::profile::DaitaMode;
    use yip_core::telemetry::DaitaStats;
    let mut daita_engine = TelemetryEngine::new(10);
    assert_eq!(*daita_engine.daita_stats(), DaitaStats::default());

    // 800 authentic bytes + 224 padding bytes = 1024 wire bytes
    daita_engine.record_authentic_traffic(800, 224);
    assert_eq!(daita_engine.daita_stats().authentic_packets, 1);
    assert_eq!(daita_engine.daita_stats().authentic_bytes, 800);
    assert_eq!(daita_engine.daita_stats().padding_bytes, 224);

    // 512 cover bytes
    daita_engine.record_cover_traffic(512);
    assert_eq!(daita_engine.daita_stats().cover_packets, 1);
    assert_eq!(daita_engine.daita_stats().cover_bytes, 512);

    // Total overhead: 224 + 512 = 736 bytes
    // Total traffic: 800 + 736 = 1536 bytes
    // Overhead percent: 736 / 1536 * 100 ~ 47.916%
    assert!((daita_engine.daita_stats().overhead_percent - 47.916).abs() < 0.1);

    let custom_daita = DaitaStats {
        active_mode: DaitaMode::Balanced,
        authentic_packets: 120,
        authentic_bytes: 100_000,
        padding_bytes: 15_000,
        cover_packets: 10,
        cover_bytes: 5_000,
        overhead_percent: 16.67,
        current_burst_jitter_ms: 2,
    };
    daita_engine.set_daita_stats(custom_daita.clone());
    assert_eq!(*daita_engine.daita_stats(), custom_daita);

    let snap3 = daita_engine.snapshot(Some(50.0), Some(10.0), Some(8.0));
    assert_eq!(snap3.daita_stats, custom_daita);

    // 7. Mesh Topology Graph projection & RTT category calculations
    use yip_core::telemetry::{build_mesh_topology, LatencyCategory};
    assert_eq!(
        LatencyCategory::from_rtt(Some(4.2)),
        LatencyCategory::Optimal
    );
    assert_eq!(
        LatencyCategory::from_rtt(Some(14.9)),
        LatencyCategory::Optimal
    );
    assert_eq!(
        LatencyCategory::from_rtt(Some(15.0)),
        LatencyCategory::Normal
    );
    assert_eq!(
        LatencyCategory::from_rtt(Some(50.0)),
        LatencyCategory::Normal
    );
    assert_eq!(
        LatencyCategory::from_rtt(Some(50.1)),
        LatencyCategory::Elevated
    );
    assert_eq!(
        LatencyCategory::from_rtt(Some(120.0)),
        LatencyCategory::Elevated
    );

    let sample_peers = vec![
        PeerInfo {
            name: "peer-direct-fast".to_string(),
            ip: "fd00:yip:4f9a::2".to_string(),
            rtt_ms: Some(6.5),
            rx_bytes: Some(1024),
            tx_bytes: Some(2048),
            direct: true,
            state: Some("established".to_string()),
            kem_algo: "ML-KEM-768".to_string(),
            pqc_hybrid: true,
            ..Default::default()
        },
        PeerInfo {
            name: "peer-relay-slow".to_string(),
            ip: "fd00:yip:4f9a::99".to_string(),
            rtt_ms: Some(82.4),
            rx_bytes: Some(4096),
            tx_bytes: Some(8192),
            direct: false,
            state: Some("Established".to_string()),
            kem_algo: "ML-KEM-512".to_string(),
            pqc_hybrid: true,
            ..Default::default()
        },
    ];

    let topology = build_mesh_topology(
        Some("fd00:yip:4f9a::1"),
        Some("femboy-mesh-core"),
        &sample_peers,
        &routes,
    );

    // 1 self node + 2 peer nodes = 3 nodes
    assert_eq!(topology.nodes.len(), 3);
    assert_eq!(topology.nodes[0].id, "node-self");
    assert!(topology.nodes[0].is_self);
    assert_eq!(topology.nodes[1].label, "peer-direct-fast");
    assert!(!topology.nodes[1].is_relay);
    assert_eq!(topology.nodes[2].label, "peer-relay-slow");
    assert!(topology.nodes[2].is_relay);

    // 2 links from self to peers
    assert_eq!(topology.links.len(), 2);
    assert_eq!(topology.links[0].source, "node-self");
    assert_eq!(topology.links[0].target, "node-fd00-yip-4f9a--2");
    assert_eq!(topology.links[0].latency_category, LatencyCategory::Optimal);
    assert!(topology.links[0].direct);

    assert_eq!(topology.links[1].source, "node-self");
    assert_eq!(topology.links[1].target, "node-fd00-yip-4f9a--99");
    assert_eq!(
        topology.links[1].latency_category,
        LatencyCategory::Elevated
    );
    assert!(!topology.links[1].direct);

    assert_eq!(topology.total_peers, 2);
    assert_eq!(topology.direct_peers, 1);
    assert_eq!(topology.relay_peers, 1);
    assert_eq!(topology.unconnected_peers, 0);
    assert!((topology.avg_rtt_ms.unwrap() - 44.45).abs() < 0.01);

    // The local node's bytes are counted by nothing: None (NO DATA), not
    // 0 B. A peer's counted bytes are carried as they are.
    assert_eq!(topology.nodes[0].rx_bytes, None);
    assert_eq!(topology.nodes[0].tx_bytes, None);
    let self_json = serde_json::to_value(&topology.nodes[0]).unwrap();
    assert!(self_json["rx_bytes"].is_null());
    assert!(self_json["tx_bytes"].is_null());
    assert_eq!(topology.nodes[1].rx_bytes, Some(1024));
    assert!(topology.nodes[0].connected);
    assert!(topology.nodes[1].connected && topology.links[1].connected);

    // A peer never reached (idle, with or without an endpoint) and one
    // whose state nobody reported are not connected: neither direct nor a
    // relay hop.
    let idle_no_endpoint = PeerInfo {
        id: "dd04".to_string(),
        ip: "fd00:yip:4f9a::4".to_string(),
        direct: false,
        state: Some("Idle".to_string()),
        ..Default::default()
    };
    let idle_with_endpoint = PeerInfo {
        id: "ee05".to_string(),
        ip: "fd00:yip:4f9a::5".to_string(),
        endpoint: Some("198.51.100.5:443".to_string()),
        direct: true,
        state: Some("idle".to_string()),
        ..Default::default()
    };
    let no_state = PeerInfo {
        id: "ff06".to_string(),
        ip: "fd00:yip:4f9a::6".to_string(),
        ..Default::default()
    };
    let unreached = build_mesh_topology(
        None,
        None,
        &[idle_no_endpoint, idle_with_endpoint, no_state],
        &[],
    );
    assert_eq!(unreached.total_peers, 3);
    assert_eq!(unreached.direct_peers, 0);
    assert_eq!(unreached.relay_peers, 0);
    assert_eq!(unreached.unconnected_peers, 3);
    for (node, link) in unreached.nodes[1..].iter().zip(&unreached.links) {
        assert!(!node.connected && !node.is_relay, "{}", node.id);
        assert!(!link.connected && !link.direct, "{}", node.id);
    }

    // The topology carries the peer list's name markers.
    assert!(!topology.nodes[1].name_unverified);
    let mut claimed = sample_peers[0].clone();
    claimed.resolved_name = Some("db".to_string());
    claimed.name_source = Some("gossip_hint".to_string());
    claimed.relabel();
    let marked = build_mesh_topology(None, None, &[claimed], &[]);
    assert_eq!(marked.nodes[1].label, "db");
    assert!(
        marked.nodes[1].name_unverified,
        "a name the peer chose itself"
    );
    assert_eq!(marked.nodes[1].name_source.as_deref(), Some("gossip_hint"));
    assert!(!marked.nodes[0].name_unverified, "the local node");

    // Two relayed peers with the same address ("relayed", as on mobile)
    // stay two nodes, keyed by their ids. An unmeasured RTT (None) is its
    // own category and stays out of the average; a reading of 0 (below
    // 1 ms) is a real one and counts. No route, no metric.
    let relayed = |id: &str, rtt: Option<f64>| PeerInfo {
        id: id.to_string(),
        name: format!("peer-{id}"),
        ip: "relayed".to_string(),
        rtt_ms: rtt,
        direct: false,
        state: Some("established".to_string()),
        ..Default::default()
    };
    let graph = build_mesh_topology(
        None,
        None,
        &[
            relayed("aa01", None),
            relayed("bb02", Some(40.0)),
            relayed("cc03", Some(0.0)),
        ],
        &[],
    );
    assert_eq!(graph.nodes[1].id, "node-aa01");
    assert_eq!(graph.nodes[2].id, "node-bb02");
    assert_eq!(graph.links[0].latency_category, LatencyCategory::Unmeasured);
    assert_eq!(graph.links[1].latency_category, LatencyCategory::Normal);
    assert_eq!(graph.links[2].latency_category, LatencyCategory::Optimal);
    assert_eq!(graph.nodes[3].rtt_ms, Some(0.0), "below 1 ms is measured");
    assert!(
        (graph.avg_rtt_ms.unwrap() - 20.0).abs() < 0.01,
        "the unmeasured peer is left out, the sub-millisecond one counts"
    );
    assert_eq!(graph.links[0].metric, None, "no route reported, no metric");
    assert_eq!(LatencyCategory::from_rtt(None), LatencyCategory::Unmeasured);
    assert_eq!(
        LatencyCategory::from_rtt(Some(0.0)),
        LatencyCategory::Optimal
    );
    assert_eq!(yip_core::ipc::format_rtt(0.0), "<1 ms");
    assert_eq!(yip_core::ipc::format_rtt(0.4), "<1 ms");
    assert_eq!(yip_core::ipc::format_rtt(12.34), "12.3 ms");
    let routed = PeerInfo {
        ip: "fd00:yip:4f9a::1".to_string(),
        rtt_ms: Some(5.0),
        ..Default::default()
    };
    let with_route = build_mesh_topology(None, None, &[routed], &routes);
    assert_eq!(
        with_route.links[0].metric,
        Some(10),
        "the reported route's metric"
    );
    let no_ids = build_mesh_topology(
        None,
        None,
        &[relayed("", Some(5.0)), relayed("", Some(6.0))],
        &[],
    );
    assert_ne!(
        no_ids.nodes[1].id, no_ids.nodes[2].id,
        "no id, same address: still two nodes"
    );
    let unmeasured_only = build_mesh_topology(None, None, &[relayed("aa01", None)], &[]);
    assert_eq!(unmeasured_only.avg_rtt_ms, None);
    let lan_only = build_mesh_topology(None, None, &[relayed("cc03", Some(0.0))], &[]);
    assert_eq!(lan_only.avg_rtt_ms, Some(0.0), "below 1 ms, not no data");

    // Empty peers edge case
    let empty_topology = build_mesh_topology(None, None, &[], &[]);
    assert_eq!(empty_topology.nodes.len(), 1);
    assert_eq!(empty_topology.links.len(), 0);
    assert_eq!(empty_topology.total_peers, 0);
    assert_eq!(empty_topology.avg_rtt_ms, None);

    // 8. Reed-Solomon Forward Error Correction (FEC) Erasure Simulation
    use yip_core::telemetry::{simulate_fec_recovery, PacketSlotStatus};

    // Scenario A: Zero loss, all data & parity intact
    let sim_a = simulate_fec_recovery(10, 2, &[]);
    assert_eq!(sim_a.total_shards, 12);
    assert_eq!(sim_a.dropped_count, 0);
    assert_eq!(sim_a.recovered_count, 0);
    assert_eq!(sim_a.unrecoverable_count, 0);
    assert!(sim_a.recovery_successful);
    assert_eq!(sim_a.loss_ratio_pct, 0.0);
    assert!((sim_a.effective_goodput_pct - 83.33).abs() < 0.01);
    assert_eq!(sim_a.packet_slots[0], PacketSlotStatus::DataIntact);
    assert_eq!(sim_a.packet_slots[10], PacketSlotStatus::ParityIntact);

    // Scenario B: 2 data packets dropped (slot 1 and slot 4). Since 2 <= M (M=2), 100% recovered
    let sim_b = simulate_fec_recovery(10, 2, &[1, 4]);
    assert_eq!(sim_b.dropped_count, 2);
    assert_eq!(sim_b.recovered_count, 2);
    assert_eq!(sim_b.unrecoverable_count, 0);
    assert!(sim_b.recovery_successful);
    assert_eq!(sim_b.packet_slots[1], PacketSlotStatus::DataRecovered);
    assert_eq!(sim_b.packet_slots[4], PacketSlotStatus::DataRecovered);
    assert_eq!(sim_b.packet_slots[0], PacketSlotStatus::DataIntact);
    assert_eq!(sim_b.packet_slots[10], PacketSlotStatus::ParityIntact);
    assert!((sim_b.effective_goodput_pct - 83.33).abs() < 0.01);

    // Scenario C: 3 drops (slots 0, 1, 2) exceeding M=2 -> Unrecoverable burst drop
    let sim_c = simulate_fec_recovery(10, 2, &[0, 1, 2]);
    assert_eq!(sim_c.dropped_count, 3);
    assert_eq!(sim_c.recovered_count, 0);
    assert_eq!(sim_c.unrecoverable_count, 3);
    assert!(!sim_c.recovery_successful);
    assert_eq!(sim_c.packet_slots[0], PacketSlotStatus::DataUnrecoverable);
    assert_eq!(sim_c.packet_slots[1], PacketSlotStatus::DataUnrecoverable);
    assert_eq!(sim_c.packet_slots[2], PacketSlotStatus::DataUnrecoverable);
    // 7 surviving data packets out of 12 total = 58.33% goodput
    assert!((sim_c.effective_goodput_pct - 58.33).abs() < 0.01);

    // Scenario D: 1 data drop (slot 2) and 1 parity drop (slot 10). Total 2 drops <= M=2 -> Data recovered, parity lost
    let sim_d = simulate_fec_recovery(10, 2, &[2, 10, 999]); // 999 out of bounds ignored
    assert_eq!(sim_d.dropped_count, 2);
    assert_eq!(sim_d.recovered_count, 1);
    assert!(sim_d.recovery_successful);
    assert_eq!(sim_d.packet_slots[2], PacketSlotStatus::DataRecovered);
    assert_eq!(sim_d.packet_slots[10], PacketSlotStatus::ParityLost);
    assert_eq!(sim_d.packet_slots[11], PacketSlotStatus::ParityIntact);
}

#[tokio::test]
async fn test_ipc_get_crypto_status_and_trigger_rekey() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("yipd_crypto.sock");
    let _mock = MockYipd::bind(&socket_path).await.unwrap();

    let client = trusted(socket_path);

    // Query all crypto sessions
    let sessions = client
        .get_crypto_status(None)
        .await
        .expect("get_crypto_status failed");
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0].peer, "7a8b9c0d1e2f3a4b");
    assert_eq!(sessions[0].session_state, "Established");
    assert_eq!(sessions[0].current_epoch, Some(4));
    assert_eq!(sessions[0].current_epoch_age_secs, Some(185));
    assert_eq!(sessions[0].next_epoch, Some(5));
    assert_eq!(sessions[0].previous_epoch, Some(3));
    assert!(!sessions[0].rekey_in_flight);
    assert_eq!(sessions[0].send_counter, Some(14209));

    // Query specific peer
    let single = client
        .get_crypto_status(Some("4b3c2d1e0f9a8b7c"))
        .await
        .expect("get_crypto_status single peer failed");
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].peer, "4b3c2d1e0f9a8b7c");
    assert_eq!(single[0].current_epoch, Some(2));

    // Trigger rekey with valid peer
    let ack = client
        .trigger_rekey("7a8b9c0d1e2f3a4b")
        .await
        .expect("trigger_rekey failed");
    assert!(ack.contains("Forward-secrecy rekey initiated"));

    // Trigger rekey with empty peer fails
    let err = client
        .trigger_rekey("")
        .await
        .expect_err("empty peer should fail");
    match err {
        YipError::Ipc(msg) => assert!(msg.contains("missing peer")),
        other => panic!("expected YipError::Ipc, got {other:?}"),
    }
}

#[test]
fn test_ipc_types_serde_defaults() {
    let minimal_status_json = r#"{"connected": true}"#;
    let status: yip_core::ipc::DaemonStatus =
        serde_json::from_str(minimal_status_json).expect("deserialize status");
    // A KEM yipd did not report is not claimed.
    assert_eq!(status.active_kem, None);

    let minimal_peer_json = r#"{
        "name": "peer-node",
        "ip": "fd00:7969::1",
        "rtt_ms": null,
        "rx_bytes": 1024,
        "tx_bytes": 2048,
        "direct": true
    }"#;
    let peer: yip_core::ipc::PeerInfo =
        serde_json::from_str(minimal_peer_json).expect("deserialize peer with null rtt_ms");
    assert_eq!(peer.rtt_ms, None, "null is not measured");
    // yipd reports whole milliseconds: 0 is a real reading below 1 ms.
    let lan: yip_core::ipc::PeerInfo =
        serde_json::from_str(&minimal_peer_json.replace("null", "0")).unwrap();
    assert_eq!(lan.rtt_ms, Some(0.0));
    assert_eq!(peer.kem_algo, "unknown");
    assert!(!peer.pqc_hybrid);

    let crypto_status_json = r#"{
        "peer": "peer-1",
        "session_state": "Established",
        "cipher_suite": "X25519-MLKEM768-ChaCha20Poly1305",
        "last_accepted_init_tai64n": "40000000673e449212345678"
    }"#;
    let crypto_status: yip_core::ipc::PeerCryptoStatus =
        serde_json::from_str(crypto_status_json).expect("deserialize crypto status");
    assert_eq!(
        crypto_status.last_accepted_init_tai64n.as_deref(),
        Some("40000000673e449212345678")
    );
}

#[tokio::test]
async fn test_ipc_client_ok_false_responses() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixListener;

    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("mock_error.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind listener");

    // Spawn server returning ok: false with error field
    let server_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut line = String::new();
            let mut reader = tokio::io::BufReader::new(&mut stream);
            let _ = tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line).await;
            let response = "{\"ok\": false, \"error\": \"custom daemon failure\"}\n";
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });

    let client = trusted(sock_path.to_str().unwrap());
    let err = client.status().await.expect_err("expected error");
    assert_eq!(err.to_string(), "IPC error: custom daemon failure");
    let _ = server_task.await;

    // Test ok: false with message field
    let sock_path2 = dir.path().join("mock_error2.sock");
    let listener2 = UnixListener::bind(&sock_path2).expect("bind listener 2");
    let server_task2 = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener2.accept().await {
            let mut line = String::new();
            let mut reader = tokio::io::BufReader::new(&mut stream);
            let _ = tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line).await;
            let response = "{\"ok\": false, \"message\": \"msg daemon failure\"}\n";
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });

    let client2 = trusted(sock_path2.to_str().unwrap());
    let err2 = client2.status().await.expect_err("expected error");
    assert_eq!(err2.to_string(), "IPC error: msg daemon failure");
    let _ = server_task2.await;

    // Test ok: false without error or message
    let sock_path3 = dir.path().join("mock_error3.sock");
    serve_once(&sock_path3, b"{\"ok\": false}\n");

    let client3 = trusted(sock_path3.to_str().unwrap());
    let err3 = client3.status().await.expect_err("expected error");
    assert_eq!(err3.to_string(), "IPC error: daemon error");
}

#[tokio::test]
async fn test_ipc_client_default_socket_path_resolution() {
    // The same rule as the typed client: yipd's socket, or the override.
    assert_eq!(
        IpcClient::default_socket_path(),
        yip_core::control::ControlClient::default_path()
    );
    assert_eq!(
        yip_core::control::ControlClient::default_path_from(Some("/srv/custom_yip_test.sock")),
        std::path::PathBuf::from("/srv/custom_yip_test.sock")
    );
}

#[tokio::test]
async fn test_ipc_client_yipd_status_schema() {
    let dir = tempdir().unwrap();
    let sock_path = dir.path().join("yipd_status.sock");
    serve_once(
        &sock_path,
        br#"{"ok":true,"node_addr":"fd00:yip:4f9a::1","device":"yip0","uptime_secs":120,"peers":3,"active_kem":"ML-KEM-768 (FIPS 203)"}"#,
    );

    let client = trusted(&sock_path);
    let status = client.status().await.unwrap();
    assert!(status.connected);
    assert_eq!(status.overlay_ip.as_deref(), Some("fd00:yip:4f9a::1"));
    assert_eq!(status.active_kem.as_deref(), Some("ML-KEM-768 (FIPS 203)"));
}

#[tokio::test]
async fn test_ipc_client_yipd_list_peers_schema() {
    let dir = tempdir().unwrap();
    let sock_path = dir.path().join("yipd_peers.sock");
    serve_once(
        &sock_path,
        br#"{"ok":true,"peers":[{"public_key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","node_addr":"fd00:yip:4f9a::2","endpoint":"198.51.100.1:443","state":"Established","rx_bytes":4096,"tx_bytes":8192,"rtt_ms":14.5}]}"#,
    );

    let client = trusted(&sock_path);
    let peers = client.list_peers().await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].name, "peer-01234567");
    assert_eq!(peers[0].ip, "fd00:yip:4f9a::2");
    assert_eq!(peers[0].endpoint.as_deref(), Some("198.51.100.1:443"));
    assert_eq!(peers[0].state.as_deref(), Some("Established"));
    assert!(peers[0].direct);
}

#[tokio::test]
async fn test_list_peers_reads_alias_name_and_controller_name_separately() {
    // yipd after #508/#596 sends a peer's alias, its resolved name and the
    // controller's name together, plus fields this version does not know.
    // v0.2.1 sends `alias` when one is set and no other name.
    let dir = tempdir().unwrap();
    let sock_path = dir.path().join("yipd_named_peers.sock");
    serve_once(
        &sock_path,
        br#"{"ok":true,"peers":[{"public_key":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"alias":"Laptop","name":"laptop","name_source":"local_alias","controller_name":"node-17","node_addr":"fd00:yip:4f9a::7","endpoint":"198.51.100.7:443","state":"Established","transport":"udp","rtt_ms":9,"future_field":{"x":1}},{"public_key":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],"alias":"nas","node_addr":"fd00:yip:4f9a::8","endpoint":null,"state":"Idle","transport":"relay","rtt_ms":null},{"public_key":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],"node_addr":"fd00:yip:4f9a::9","endpoint":"203.0.113.9:443","state":"Established","last_activity_ms":5,"tx_bytes":1,"rx_bytes":2,"tx_packets":1,"rx_packets":1,"fec_recovered":0,"transport":"udp","rtt_ms":12,"fec_ratio_pct":0},{"public_key":[4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4],"alias":"Mum's laptop","name":"mum-s-laptop","name_source":"local_alias","name_collision":true,"node_addr":"fd00:yip:4f9a::a","state":"Established","transport":"udp"},{"public_key":[5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5],"name":"db","name_source":"gossip_hint","controller_name":"db-primary","node_addr":"fd00:yip:4f9a::b","state":"Established","transport":"udp"}]}"#,
    );

    let peers = trusted(&sock_path).list_peers().await.unwrap();
    assert_eq!(peers.len(), 5, "one peer must not take the list down");

    // Alias, yipd's resolved name (the alias as a DNS label) and the
    // controller's name: the alias is shown, the label form is not shown
    // beside it, the controller's name is kept.
    assert_eq!(peers[0].name, "Laptop");
    assert_eq!(peers[0].alias.as_deref(), Some("Laptop"));
    assert_eq!(peers[0].resolved_name.as_deref(), Some("laptop"));
    assert_eq!(peers[0].name_source.as_deref(), Some("local_alias"));
    assert_eq!(peers[0].controller_name.as_deref(), Some("node-17"));
    assert_eq!(peers[0].resolved_name_shown, None);
    assert!(!peers[0].name_unverified);
    assert_eq!(peers[0].ip, "fd00:yip:4f9a::7");

    // Only an alias.
    assert_eq!(peers[1].name, "nas");
    assert_eq!(peers[1].resolved_name, None);
    assert!(!peers[1].direct);
    // yipd's state is carried: the Established peer is connected, the
    // Idle one (no endpoint) is not, so it is neither online nor a relay hop.
    assert_eq!(peers[0].state.as_deref(), Some("Established"));
    assert!(peers[0].is_connected());
    assert_eq!(peers[1].state.as_deref(), Some("Idle"));
    assert!(!peers[1].is_connected());
    // No counters reported: no byte figures, not 0 B.
    assert_eq!(peers[0].rx_bytes, None);
    assert_eq!(peers[2].rx_bytes, Some(2));

    // v0.2.1 without an alias: the key is used.
    assert_eq!(peers[2].name, "peer-03030303");
    assert_eq!(peers[2].alias, None);
    assert_eq!(peers[2].resolved_name, None);
    assert_eq!(peers[2].ip, "fd00:yip:4f9a::9");

    // An alias with characters a DNS label can't hold: yipd reports its
    // label form (mum-s-laptop, source local_alias). It differs from the
    // alias, so it is shown beside it. The collision flag marks nothing.
    assert_eq!(peers[3].name, "Mum's laptop");
    assert_eq!(peers[3].resolved_name.as_deref(), Some("mum-s-laptop"));
    assert_eq!(peers[3].name_source.as_deref(), Some("local_alias"));
    assert_eq!(
        peers[3].resolved_name_shown.as_deref(),
        Some("mum-s-laptop")
    );
    assert!(!peers[3].name_unverified);

    // A name the peer claimed itself (gossip hint): shown, but unverified,
    // and the controller's different name is kept for the details.
    assert_eq!(peers[4].name, "db");
    assert!(peers[4].name_unverified);
    assert_eq!(peers[4].controller_name.as_deref(), Some("db-primary"));
}

#[test]
fn test_peer_names_fall_back_in_order_and_survive_a_round_trip() {
    let parse = |v: serde_json::Value| serde_json::from_value::<PeerInfo>(v).unwrap();
    // Without an alias, yipd's resolved name; without that, the controller's.
    let resolved = parse(serde_json::json!({
        "name": "laptop", "name_source": "controller_cert", "controller_name": "node-1"
    }));
    assert_eq!(resolved.name, "laptop");
    assert!(!resolved.name_unverified);
    let only_controller = parse(serde_json::json!({"controller_name": "node-1"}));
    assert_eq!(only_controller.name, "node-1");
    assert!(only_controller.name_unverified, "a controller's suggestion");
    assert_eq!(only_controller.resolved_name, None);
    // A resolved name from a controller's suggestion, or with no source,
    // is unverified too.
    assert!(
        parse(serde_json::json!({"name": "db", "name_source": "controller_name"})).name_unverified
    );
    assert!(parse(serde_json::json!({"name": "db"})).name_unverified);
    // Both `ip` and `node_addr`: the first wins, no duplicate-field error.
    assert_eq!(
        parse(serde_json::json!({"ip": "fd00::1", "node_addr": "fd00::2"})).ip,
        "fd00::1"
    );
    // The app's own serialisation reads back the same.
    for peer in [
        parse(serde_json::json!({
            "alias": "Mum's laptop", "name": "mum-s-laptop", "name_source": "local_alias",
            "controller_name": "node-17"
        })),
        only_controller,
        resolved,
        PeerInfo {
            name: "peer-01020304".into(),
            ..PeerInfo::default()
        },
    ] {
        let back = parse(serde_json::to_value(&peer).unwrap());
        assert_eq!(back, peer);
    }
}

#[tokio::test]
async fn test_ipc_client_extended_coverage() {
    let dir = tempdir().unwrap();
    let sock_path = dir.path().join("yipd_extended.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let mut lines = tokio::io::AsyncBufReadExt::lines(tokio::io::BufReader::new(reader));
            while let Ok(Some(line)) = lines.next_line().await {
                let req: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
                let cmd = req.get("cmd").and_then(|c| c.as_str()).unwrap_or("");
                let resp = match cmd {
                    "hello" => serde_json::json!({
                        "ok": true,
                        "protocol_version": 1,
                        "supported": { "min_version": 1, "max_version": 1 }
                    }),
                    "get_crypto_status" => serde_json::json!({
                        "ok": true,
                        "sessions": [
                            {
                                "peer": "fd00:yip:4f9a::3",
                                "node_addr": "fd00:yip:4f9a::3",
                                "session_state": "Established",
                                "cipher_suite": "PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3"
                            }
                        ]
                    }),
                    "trigger_rekey" => {
                        serde_json::json!({ "ok": true, "message": "Epoch rekey initiated" })
                    }
                    "list_peers" => serde_json::json!({
                        "ok": true,
                        "peers": [
                            {
                                "public_key": [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31],
                                "node_addr": "fd00:yip:4f9a::5",
                                "relay": true,
                                "rtt_ms": null
                            }
                        ]
                    }),
                    _ => serde_json::json!({ "ok": true }),
                };
                let mut payload = serde_json::to_vec(&resp).unwrap();
                payload.push(b'\n');
                if writer.write_all(&payload).await.is_err() {
                    break;
                }
            }
        }
    });

    let client = trusted(&sock_path);

    // Test get_crypto_status with peer filter
    let status_res = client
        .get_crypto_status(Some("fd00:yip:4f9a::3"))
        .await
        .unwrap();
    assert_eq!(status_res.len(), 1);
    assert_eq!(status_res[0].peer, "fd00:yip:4f9a::3");
    assert_eq!(status_res[0].session_state, "Established");
    assert_eq!(
        status_res[0].cipher_suite,
        "PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3"
    );

    // Test trigger_rekey
    let rekey_msg = client.trigger_rekey("fd00:yip:4f9a::3").await.unwrap();
    assert_eq!(rekey_msg, "Epoch rekey initiated");

    // Test list_peers with array public_key and relay true
    let peers = client.list_peers().await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].ip, "fd00:yip:4f9a::5");
    assert!(!peers[0].direct);
    assert_eq!(peers[0].rtt_ms, None);

    // Test Default structs
    let default_daemon = DaemonStatus::default();
    assert!(!default_daemon.connected);
    assert_eq!(default_daemon.crypto_workers, 0);

    let default_peer = PeerInfo::default();
    assert_eq!(default_peer.name, "peer");
    assert_eq!(default_peer.kem_algo, "unknown");
    assert!(!default_peer.pqc_hybrid);
    assert_eq!(default_daemon.active_kem, None);
}

#[tokio::test]
async fn test_ipc_client_cert_status_and_renew() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("yipd.sock");
    let _mock = MockYipd::bind(&socket_path).await.unwrap();
    let client = trusted(socket_path);

    let status = client.cert_status().await.expect("cert_status");
    assert_eq!(status.not_before, 1_700_000_000);
    assert_eq!(status.not_after, 1_700_086_400);
    assert_eq!(status.ttl_remaining_secs, 43_200);
    assert!(!status.renewal_in_progress);
    assert_eq!(status.last_renewal_error, None);

    let renew = client.cert_renew().await.expect("cert_renew");
    assert!(!renew.renewed);
    assert_eq!(renew.message, "certificate renewal started");
}

/// Serve a v1 `hello` handshake followed by one canned reply line on a fresh socket.
fn serve_once(socket_path: &std::path::Path, reply: &'static [u8]) {
    let listener = UnixListener::bind(socket_path).unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let mut lines = tokio::io::AsyncBufReadExt::lines(tokio::io::BufReader::new(reader));
            if let Ok(Some(first)) = lines.next_line().await {
                if first.contains("\"hello\"") {
                    let _ = writer
                        .write_all(
                            b"{\"ok\":true,\"protocol_version\":1,\"supported\":{\"min_version\":1,\"max_version\":1}}\n",
                        )
                        .await;
                    let _ = lines.next_line().await;
                }
            }
            let _ = writer.write_all(reply).await;
            if !reply.ends_with(b"\n") {
                let _ = writer.write_all(b"\n").await;
            }
        }
    });
}

#[tokio::test]
async fn test_ipc_client_cert_commands_surface_refusals_and_bad_replies() {
    let dir = tempdir().unwrap();

    // yipd refuses a renewal for a caller without the admin grant.
    let refused = dir.path().join("refused.sock");
    serve_once(
        &refused,
        b"{\"ok\":false,\"error\":\"cert_renew needs the admin grant\",\"code\":\"forbidden\"}\n",
    );
    match trusted(&refused).cert_renew().await.unwrap_err() {
        // The typed refusal: which role, how to get it, and yipd's words.
        YipError::Ipc(msg) => {
            assert!(msg.contains("needs yipd's admin role"), "{msg}");
            assert!(msg.contains("cert_renew needs the admin grant"), "{msg}");
        }
        other => panic!("expected YipError::Ipc, got {other:?}"),
    }

    // An older yipd without the command answers with an error.
    let unknown = dir.path().join("unknown.sock");
    serve_once(&unknown, b"{\"ok\":false,\"error\":\"unknown command\"}\n");
    assert!(trusted(&unknown).cert_status().await.is_err());

    // A reply without the certificate fields is rejected, not defaulted.
    let malformed = dir.path().join("malformed.sock");
    serve_once(&malformed, b"{\"ok\":true}\n");
    match trusted(&malformed).cert_status().await.unwrap_err() {
        YipError::Ipc(msg) => assert!(msg.contains("Invalid cert_status response")),
        other => panic!("expected YipError::Ipc, got {other:?}"),
    }

    let malformed_renew = dir.path().join("malformed-renew.sock");
    serve_once(&malformed_renew, b"{\"ok\":true,\"renewed\":\"yes\"}\n");
    match trusted(&malformed_renew).cert_renew().await.unwrap_err() {
        YipError::Ipc(msg) => assert!(msg.contains("Invalid cert_renew response")),
        other => panic!("expected YipError::Ipc, got {other:?}"),
    }
}

#[tokio::test]
async fn test_ipc_client_v1_hello_fallback_and_subscribe_guard() {
    let dir = tempdir().unwrap();

    // Pre-v1 daemon (prior to femboyisp/yip#409): serde rejects `hello` with
    // `unknown variant \`hello\`` and no `code` field, then serves `status` on v0.
    let legacy = dir.path().join("legacy.sock");
    let listener = UnixListener::bind(&legacy).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let mut lines = tokio::io::AsyncBufReadExt::lines(tokio::io::BufReader::new(reader));
            while let Ok(Some(line)) = lines.next_line().await {
                let req: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
                let resp = match req["cmd"].as_str().unwrap_or("") {
                    "status" => serde_json::json!({
                        "ok": true,
                        "node_addr": "fd00:yip:4f9a::9",
                        "device": "yip0"
                    }),
                    _ => serde_json::json!({
                        "ok": false,
                        "error": "invalid JSON command: unknown variant `hello`, expected one of `status`, `list_peers`"
                    }),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                if writer.write_all(&out).await.is_err() {
                    break;
                }
            }
        }
    });

    let client = trusted(&legacy);
    // `status` still works via v0 fallback.
    let st = client.status().await.expect("legacy status fallback");
    assert!(st.connected);
    assert_eq!(st.overlay_ip.as_deref(), Some("fd00:yip:4f9a::9"));
    // `hello()` and `subscribe()` require v1 and must fail clearly.
    assert!(client.hello().await.is_err());
    let sub_err = client.subscribe(500, true).await.unwrap_err();
    assert!(sub_err.to_string().contains("protocol version 1"));

    // Incompatible future daemon replying `unsupported_version` must NOT fall back to v0.
    let future = dir.path().join("future.sock");
    let future_listener = UnixListener::bind(&future).unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = future_listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let mut lines = tokio::io::AsyncBufReadExt::lines(tokio::io::BufReader::new(reader));
            let _ = lines.next_line().await;
            let _ = writer
                .write_all(
                    b"{\"ok\":false,\"code\":\"unsupported_version\",\"error\":\"no control protocol version in common\"}\n",
                )
                .await;
        }
    });
    let future_err = trusted(&future).status().await.unwrap_err();
    assert!(future_err
        .to_string()
        .contains("no control protocol version in common"));

    // Cover Exclude mode on set_split_tunnel, invalid get_split_tunnel reply,
    // and TelemetrySubscription Debug + EOF + daemon error frame.
    let mock_path = dir.path().join("split_excl.sock");
    let _mock = MockYipd::bind(&mock_path).await.unwrap();
    let mc = trusted(&mock_path);
    mc.set_split_tunnel(&yip_core::profile::SplitTunnelConfig {
        enabled: false,
        mode: yip_core::profile::SplitMode::Exclude,
        cidrs: Vec::new(),
        domains: Vec::new(),
        apps: Vec::new(),
    })
    .await
    .unwrap();
    let sub = mc.subscribe(250, false).await.unwrap();
    assert!(format!("{sub:?}").contains("TelemetrySubscription"));
    sub.unsubscribe().await.unwrap();

    let bad_split = dir.path().join("bad_split.sock");
    serve_once(&bad_split, b"{\"ok\":true,\"enabled\":\"nope\"}\n");
    assert!(trusted(&bad_split).get_split_tunnel().await.is_err());

    let sub_err_sock = dir.path().join("sub_err.sock");
    let sub_listener = UnixListener::bind(&sub_err_sock).unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = sub_listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let mut lines = tokio::io::AsyncBufReadExt::lines(tokio::io::BufReader::new(reader));
            let _ = lines.next_line().await; // hello
            let _ = writer
                .write_all(b"{\"ok\":true,\"protocol_version\":1,\"supported\":{\"min_version\":1,\"max_version\":1}}\n")
                .await;
            let _ = lines.next_line().await; // subscribe
            let _ = writer
                .write_all(b"{\"ok\":true,\"message\":\"subscribed\"}\n")
                .await;
            let _ = writer
                .write_all(b"{\"ok\":false,\"error\":\"stream aborted\"}\n")
                .await;
        }
    });
    let mut err_sub = trusted(&sub_err_sock).subscribe(500, true).await.unwrap();
    let frame_err = err_sub.next_frame().await.unwrap_err();
    assert!(frame_err.to_string().contains("stream aborted"));
    // EOF on next_frame returns Ok(None).
    assert!(err_sub.next_frame().await.unwrap().is_none());
}

#[tokio::test]
async fn test_a_hung_yipd_times_out_instead_of_blocking() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("hung.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    // Accepts connections and never answers.
    let _hold = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let client = trusted(socket_path).with_timeout(std::time::Duration::from_millis(200));
    let started = std::time::Instant::now();
    let err = client.status().await.unwrap_err().to_string();
    assert!(err.contains("did not answer"), "{err}");
    assert!(client.subscribe(1000, false).await.is_err());
    assert!(client.get_split_tunnel().await.is_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
}
