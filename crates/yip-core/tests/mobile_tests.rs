#![forbid(unsafe_code)]

//! Unit tests for mobile packet channels, socket protectors, and mobile configurations.

use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
#[cfg(unix)]
use yip_core::mobile::channel::FdPacketChannel;
use yip_core::mobile::channel::{
    EgressProtector, MockPacketChannel, PacketChannel, SocketProtectCallback,
};
use yip_core::mobile::MobileConfig;

#[tokio::test]
async fn test_mock_packet_channel_roundtrip() {
    let mut channel = MockPacketChannel::new(16);

    let sample_packet = b"ipv6-test-packet-header-and-payload";
    channel
        .inject_packet(sample_packet)
        .await
        .expect("injection must succeed");

    let mut read_buf = [0u8; 128];
    let n = channel
        .read_packet(&mut read_buf)
        .await
        .expect("read_packet must succeed");

    assert_eq!(n, sample_packet.len());
    assert_eq!(&read_buf[..n], sample_packet);

    let outbound_payload = b"outbound-encrypted-wire-frame";
    channel
        .write_packet(outbound_payload)
        .await
        .expect("write_packet must succeed");

    let captured = channel
        .capture_packet()
        .await
        .expect("capture_packet must succeed");
    assert_eq!(captured, outbound_payload);
}

#[tokio::test]
async fn test_mock_packet_channel_pair_and_controller() {
    let (mut channel, mut controller) = MockPacketChannel::pair(16);

    tokio::spawn(async move {
        let mut buf = [0u8; 256];
        let n = channel
            .read_packet(&mut buf)
            .await
            .expect("read packet in worker");
        let mut reply = b"echo: ".to_vec();
        reply.extend_from_slice(&buf[..n]);
        channel
            .write_packet(&reply)
            .await
            .expect("write echo reply");
    });

    let client_request = b"dns-query-packet";
    controller
        .send_inbound(client_request)
        .await
        .expect("send_inbound must succeed");

    let response = controller
        .recv_outbound()
        .await
        .expect("recv_outbound must succeed");
    assert_eq!(response, b"echo: dns-query-packet");
}

#[tokio::test]
async fn test_mock_packet_channel_buffer_overflow() {
    let mut channel = MockPacketChannel::new(16);
    let large_packet = vec![0xaa; 128];
    channel
        .inject_packet(&large_packet)
        .await
        .expect("injection must succeed");

    let mut small_buf = [0u8; 32];
    let err = channel
        .read_packet(&mut small_buf)
        .await
        .expect_err("buffer smaller than packet must return error");

    let err_msg = err.to_string();
    assert!(
        err_msg.contains("exceeds buffer size"),
        "unexpected error message: {err_msg}"
    );
}

#[test]
fn test_egress_protector_without_callback() {
    let protector = EgressProtector::default();
    assert!(protector.protect(42));
    assert!(protector.protect(0));
    assert!(protector.protect(-1));
}

#[test]
fn test_egress_protector_with_callback_invocation() {
    let last_protected_fd = Arc::new(AtomicI32::new(-1));
    let last_fd_clone = Arc::clone(&last_protected_fd);

    let callback: SocketProtectCallback = Arc::new(move |fd: i32| {
        last_fd_clone.store(fd, Ordering::SeqCst);
        fd >= 0
    });

    let protector = EgressProtector::new(Some(callback));

    assert!(protector.protect(101));
    assert_eq!(last_protected_fd.load(Ordering::SeqCst), 101);

    assert!(!protector.protect(-5));
    assert_eq!(last_protected_fd.load(Ordering::SeqCst), -5);
}

#[test]
fn test_mobile_config_serde() {
    let config = MobileConfig {
        overlay_ipv6: "fd00:7969:70::ca57:1e00".to_string(),
        route_mode: "vpn".to_string(),
        mtu: 1420,
        keepalive_interval_secs: 25,
        excluded_apps: vec![
            "org.torproject.android".to_string(),
            "com.android.chrome".to_string(),
        ],
    };

    let serialized = serde_json::to_string(&config).expect("serialization must succeed");
    let deserialized: MobileConfig =
        serde_json::from_str(&serialized).expect("deserialization must succeed");

    assert_eq!(config, deserialized);
}

#[test]
fn test_mobile_config_default() {
    let default_config = MobileConfig::default();
    assert_eq!(default_config.overlay_ipv6, "fd00:7969:70::1");
    assert_eq!(default_config.route_mode, "vpn");
    assert_eq!(default_config.mtu, 1420);
    assert_eq!(default_config.keepalive_interval_secs, 25);
    assert!(default_config.excluded_apps.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn test_fd_packet_channel_unix_socketpair() {
    let (s1, s2) =
        std::os::unix::net::UnixStream::pair().expect("unix socketpair creation must succeed");

    let mut ch1 =
        FdPacketChannel::from_owned_fd(s1.into()).expect("wrapping s1 in FdPacketChannel");
    let mut ch2 =
        FdPacketChannel::from_owned_fd(s2.into()).expect("wrapping s2 in FdPacketChannel");

    assert!(ch1.as_raw_fd() >= 0);
    assert!(ch2.as_raw_fd() >= 0);

    let test_packet = b"fd-channel-ipv6-packet";
    ch1.write_packet(test_packet)
        .await
        .expect("write_packet must succeed");

    let mut buf = [0u8; 128];
    let n = ch2
        .read_packet(&mut buf)
        .await
        .expect("read_packet must succeed");
    assert_eq!(n, test_packet.len());
    assert_eq!(&buf[..n], test_packet);

    let reply_packet = b"fd-channel-reply-packet";
    ch2.write_packet(reply_packet)
        .await
        .expect("write_packet reply must succeed");

    let n2 = ch1
        .read_packet(&mut buf)
        .await
        .expect("read_packet reply must succeed");
    assert_eq!(n2, reply_packet.len());
    assert_eq!(&buf[..n2], reply_packet);
}
