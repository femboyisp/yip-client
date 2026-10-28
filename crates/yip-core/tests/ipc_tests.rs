use std::path::PathBuf;
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixListener;
use yip_core::errors::YipError;
use yip_core::ipc::{DaemonStatus, IpcClient, PeerInfo};
use yip_core::mock::MockYipd;
use yip_core::telemetry::{TelemetryEngine, TelemetrySnapshot};

#[tokio::test]
async fn test_ipc_client_connection_lifecycle() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("yipd.sock");
    let _mock = MockYipd::bind(&socket_path).await.unwrap();

    let client = IpcClient::new(socket_path.clone());
    assert_eq!(client.socket_path(), socket_path.as_path());

    // 1. Initial status - disconnected
    let status = client.status().await.expect("failed to query status");
    assert!(!status.connected);
    assert_eq!(status.overlay_ip, None);
    assert_eq!(status.network_id.as_deref(), Some("e4f892a0b1c2d3e4"));

    // 2. Connect network
    client
        .connect_network("profile-1")
        .await
        .expect("failed to connect");
    let status = client.status().await.expect("failed to query status");
    assert!(status.connected);
    assert_eq!(status.overlay_ip.as_deref(), Some("fd00:yip:4f9a::2a"));

    // 3. List peers
    let peers = client.list_peers().await.expect("failed to list peers");
    assert_eq!(peers.len(), 2);
    assert_eq!(peers[0].name, "core-relay-us-east");
    assert_eq!(peers[0].ip, "fd00:yip:4f9a::1");
    assert_eq!(peers[0].rtt_ms, 6.2);
    assert_eq!(peers[0].rx_bytes, 18400000);
    assert_eq!(peers[0].tx_bytes, 4200000);
    assert!(peers[0].direct);

    assert_eq!(peers[1].name, "home-nas");
    assert_eq!(peers[1].ip, "fd00:yip:4f9a::12");
    assert_eq!(peers[1].rtt_ms, 3.1);
    assert_eq!(peers[1].rx_bytes, 5800000);
    assert_eq!(peers[1].tx_bytes, 1200000);
    assert!(peers[1].direct);

    // 4. Disconnect network
    client.disconnect().await.expect("failed to disconnect");
    let status = client.status().await.expect("failed to query status");
    assert!(!status.connected);
    assert_eq!(status.overlay_ip, None);
}

#[tokio::test]
async fn test_ipc_client_nonexistent_socket_fails() {
    let client = IpcClient::new(PathBuf::from("/nonexistent/yipd.sock"));
    let err = client.status().await.unwrap_err();
    match err {
        YipError::Ipc(msg) => assert!(msg.contains("Failed to connect to yipd")),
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

    let client = IpcClient::new(&socket_path);
    let err = client.connect_network("bad-id").await.unwrap_err();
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

    let client = IpcClient::new(&socket_path);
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

    let client = IpcClient::new(&socket_path);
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

    let client = IpcClient::new(&socket_path);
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
    let listener = UnixListener::bind(&socket_path).unwrap();

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let resp = b"{\"status\":\"ok\",\"peers\":{\"not\":\"a list\"}}\n";
            let _ = stream.write_all(resp).await;
        }
    });

    let client = IpcClient::new(&socket_path);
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
    };
    let json = serde_json::to_string(&status).unwrap();
    let deserialized: DaemonStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(status, deserialized);
    assert_eq!(format!("{status:?}"), format!("{deserialized:?}"));

    let peer = PeerInfo {
        name: "test-peer".to_string(),
        ip: "10.0.0.1".to_string(),
        rtt_ms: 12.5,
        rx_bytes: 1000,
        tx_bytes: 2000,
        direct: true,
    };
    let json_peer = serde_json::to_string(&peer).unwrap();
    let deserialized_peer: PeerInfo = serde_json::from_str(&json_peer).unwrap();
    assert_eq!(peer, deserialized_peer);
    assert_eq!(format!("{peer:?}"), format!("{deserialized_peer:?}"));

    let client = IpcClient::new("/tmp/test.sock");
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
    engine.record_sample(40.0, 100.0);
    engine.record_sample(80.0, 100.0);

    let snap = engine.snapshot(42.5, 12.3, 5.8);
    assert_eq!(snap.down_mbps, 42.5);
    assert_eq!(snap.up_mbps, 12.3);
    assert_eq!(snap.fec_recovery_rate, 100.0);
    assert_eq!(snap.avg_rtt_ms, 5.8);
    assert_eq!(snap.sparkline_samples, vec![40, 80]);

    let custom_fec_snap = engine.snapshot_with_fec(10.0, 5.0, 98.7, 4.2);
    assert_eq!(custom_fec_snap.fec_recovery_rate, 98.7);

    // Default
    let default_snap = TelemetrySnapshot::default();
    assert_eq!(default_snap.down_mbps, 0.0);
    assert_eq!(default_snap.fec_recovery_rate, 0.0);
    assert!(default_snap.sparkline_samples.is_empty());

    // Serde roundtrip
    let json = serde_json::to_string(&snap).unwrap();
    let deserialized: TelemetrySnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(snap, deserialized);
    assert_eq!(format!("{snap:?}"), format!("{deserialized:?}"));
}
