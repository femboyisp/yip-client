#![cfg(unix)]

use std::path::Path;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use yip_core::mock::{start_mock_yipd, MockYipd};

#[tokio::test]
async fn test_mock_yipd_responds_to_status_command() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("yipd.sock");
    let mock = MockYipd::bind(&socket_path)
        .await
        .expect("failed to bind mock yipd");

    assert_eq!(mock.socket_path(), socket_path.as_path());
    assert!(mock.is_connected());

    let mut stream = UnixStream::connect(&socket_path)
        .await
        .expect("failed to connect to mock");
    stream.write_all(b"{\"cmd\":\"status\"}\n").await.unwrap();

    let mut buf = vec![0u8; 1024];
    let n = stream.read(&mut buf).await.unwrap();
    let resp: serde_json::Value = serde_json::from_slice(&buf[..n]).unwrap();

    assert_eq!(resp["status"], "ok");
    assert_eq!(resp["connected"], true);
    assert_eq!(resp["overlay_ip"], "fd00:yip:4f9a::2a");
    assert_eq!(resp["network_id"], "e4f892a0b1c2d3e4");
}

#[tokio::test]
async fn test_mock_yipd_full_command_lifecycle() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("yipd.sock");
    let mock = start_mock_yipd(socket_path.clone())
        .await
        .expect("failed to start mock yipd");

    let mut stream = UnixStream::connect(&socket_path)
        .await
        .expect("failed to connect to mock");

    // Helper closure to write a JSON line and read a JSON response
    async fn send_cmd(stream: &mut UnixStream, cmd: &str) -> serde_json::Value {
        stream.write_all(cmd.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let n = stream.read(&mut buf).await.unwrap();
        serde_json::from_slice(&buf[..n]).unwrap()
    }

    // 1. Negotiate hello v1
    let resp = send_cmd(
        &mut stream,
        "{\"cmd\":\"hello\",\"min_version\":1,\"max_version\":1}\n",
    )
    .await;
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["protocol_version"], 1);

    // 2. Status
    let resp = send_cmd(&mut stream, "{\"cmd\":\"status\"}\n").await;
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["connected"], true);
    assert_eq!(resp["overlay_ip"], "fd00:yip:4f9a::2a");

    // 3. list_peers (real yipd command)
    let resp = send_cmd(&mut stream, "{\"cmd\":\"list_peers\"}\n").await;
    assert_eq!(resp["ok"], true);
    let peers = resp["peers"].as_array().expect("peers array");
    assert_eq!(peers.len(), 2);
    assert_eq!(peers[0]["name"], "core-relay-us-east");
    assert_eq!(peers[1]["name"], "home-nas");

    // 4. get_split_tunnel / set_split_tunnel
    let resp = send_cmd(&mut stream, "{\"cmd\":\"get_split_tunnel\"}\n").await;
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["enabled"], false);

    // 5. reload without path succeeds at v1; reload with path is refused
    let resp = send_cmd(&mut stream, "{\"cmd\":\"reload\"}\n").await;
    assert_eq!(resp["ok"], true);
    let resp = send_cmd(
        &mut stream,
        "{\"cmd\":\"reload\",\"path\":\"/tmp/x.conf\"}\n",
    )
    .await;
    assert_eq!(resp["ok"], false);
    assert_eq!(resp["code"], "field_not_allowed");

    // 6. Non-yipd commands return unknown_command
    let resp = send_cmd(&mut stream, "{\"cmd\":\"connect\"}\n").await;
    assert_eq!(resp["ok"], false);
    assert_eq!(resp["code"], "unknown_command");

    // 7. Invalid JSON line followed by valid command (ensure parser doesn't crash)
    stream.write_all(b"not valid json\n").await.unwrap();
    let resp = send_cmd(&mut stream, "{\"cmd\":\"status\"}\n").await;
    assert_eq!(resp["ok"], true);

    // Test programmatic set_connected
    mock.set_connected(false);
    assert!(!mock.is_connected());
    let resp = send_cmd(&mut stream, "{\"cmd\":\"status\"}\n").await;
    assert_eq!(resp["connected"], false);

    // Test drop cleanup
    drop(stream);
    drop(mock);
    assert!(!socket_path.exists());
}

#[tokio::test]
async fn test_mock_yipd_relative_path_and_rebind() {
    let filename = format!("test_mock_{}.sock", std::process::id());
    let path = Path::new(&filename);
    let mock = MockYipd::bind(path).await.expect("bind relative socket");
    assert!(path.exists());
    drop(mock);
    assert!(!path.exists());
}

#[tokio::test]
async fn test_mock_yipd_bind_invalid_path_fails() {
    let invalid_path = Path::new("/proc/nonexistent_dir/mock.sock");
    let res = MockYipd::bind(invalid_path).await;
    assert!(res.is_err());
}

#[tokio::test]
async fn test_mock_yipd_client_abrupt_disconnect() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("yipd.sock");
    let _mock = MockYipd::bind(&socket_path).await.unwrap();

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();
    // Write request and immediately shut down write/read without waiting
    stream.write_all(b"{\"cmd\":\"status\"}\n").await.unwrap();
    let _ = stream.shutdown().await;
    drop(stream);
    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
}
