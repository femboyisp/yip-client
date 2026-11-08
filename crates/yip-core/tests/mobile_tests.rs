#![deny(unsafe_code)]

//! Unit tests for mobile packet channels, socket protectors, and mobile configurations.

use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
#[cfg(unix)]
use yip_core::mobile::channel::FdPacketChannel;
use yip_core::mobile::channel::{
    EgressProtector, MockPacketChannel, PacketChannel, SocketProtectCallback,
};
#[cfg(unix)]
use yip_core::mobile::ffi_jni::launch_tunnel_from_fd;
use yip_core::mobile::ffi_jni::{
    get_or_init_tokio_handle, handle_to_stats_json, parse_config_json, serialize_stats_json,
    stop_tunnel_handle, validate_tunnel_fd,
};
use yip_core::mobile::{
    decode_packet, encode_packet, MobileConfig, MobilePeer, MobileStats, MobileTunnelEngine,
    MobileTunnelHandle, PacketHeader, PACKET_TYPE_DATA, PACKET_TYPE_DECOY,
};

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

#[tokio::test]
async fn test_mobile_tunnel_engine_outbound_and_inbound_flow() {
    let (channel, mut controller) = MockPacketChannel::pair(32);

    let server_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind server UDP socket");
    let server_addr = server_socket
        .local_addr()
        .expect("local addr for server UDP socket");

    let peer_id = [1, 2, 3, 4, 5, 6, 7, 8];
    let traffic_secret = [0x5au8; 32];
    let peer = MobilePeer::new(peer_id, server_addr, traffic_secret);

    let config = MobileConfig {
        keepalive_interval_secs: 0,
        ..Default::default()
    };

    let protector = EgressProtector::default();
    let engine = MobileTunnelEngine::with_bind_addr_str(
        Box::new(channel),
        protector,
        config,
        vec![peer],
        "127.0.0.1:0",
    )
    .expect("create MobileTunnelEngine");

    let engine_addr = engine
        .local_addr()
        .expect("local addr for tunnel transport");
    let handle = engine.start();

    // 1. Outbound flow: virtual TUN -> UDP transport
    let outbound_ip = b"4500003c1a2b00004001a1b2c0a80101c0a801020800";
    controller
        .send_inbound(outbound_ip)
        .await
        .expect("send outbound IP to mock channel");

    let mut udp_recv_buf = [0u8; 1024];
    let (wire_len, from_addr) = server_socket
        .recv_from(&mut udp_recv_buf)
        .await
        .expect("receive outbound UDP packet");

    assert_eq!(from_addr, engine_addr);
    let (header, decrypted) =
        decode_packet(&traffic_secret, &udp_recv_buf[..wire_len]).expect("decode wire frame");
    assert_eq!(header.packet_type, PACKET_TYPE_DATA);
    assert_eq!(header.nonce, 1);
    assert_eq!(decrypted, outbound_ip);

    let stats_out = handle.stats();
    assert_eq!(stats_out.tx_packets, 1);
    assert_eq!(stats_out.tx_bytes, wire_len as u64);

    // 2. Inbound flow: UDP transport -> virtual TUN
    let inbound_ip = b"4500003c2b3c00004001b2c3c0a80102c0a801010000";
    let in_header = PacketHeader {
        packet_type: PACKET_TYPE_DATA,
        flags: 0,
        epoch: 1,
        nonce: 1,
        sender_id: peer_id,
        payload_len: inbound_ip.len() as u16,
    };
    let wire_in = encode_packet(&traffic_secret, &in_header, inbound_ip);
    server_socket
        .send_to(&wire_in, engine_addr)
        .await
        .expect("send inbound packet to tunnel engine");

    let received_tun = controller
        .recv_outbound()
        .await
        .expect("receive decrypted packet from mock controller");
    assert_eq!(received_tun, inbound_ip);

    let stats_in = handle.stats();
    assert_eq!(stats_in.rx_packets, 1);
    assert_eq!(stats_in.rx_bytes, wire_in.len() as u64);
    assert_eq!(stats_in.replay_drops, 0);
    assert_eq!(stats_in.active_peers, 1);

    handle.stop();
    assert!(!handle.is_running());
}

#[tokio::test]
async fn test_mobile_tunnel_engine_anti_replay_filter() {
    let (channel, mut controller) = MockPacketChannel::pair(32);

    let server_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind server UDP socket");
    let server_addr = server_socket
        .local_addr()
        .expect("local addr for server UDP socket");

    let peer_id = [9, 8, 7, 6, 5, 4, 3, 2];
    let traffic_secret = [0x7eu8; 32];
    let peer = MobilePeer::new(peer_id, server_addr, traffic_secret);

    let config = MobileConfig {
        keepalive_interval_secs: 0,
        ..Default::default()
    };

    let engine = MobileTunnelEngine::with_bind_addr_str(
        Box::new(channel),
        EgressProtector::default(),
        config,
        vec![peer],
        "127.0.0.1:0",
    )
    .expect("create MobileTunnelEngine");

    let engine_addr = engine.local_addr().expect("local addr");
    let handle = engine.start();

    let make_wire_packet = |nonce: u64, payload: &[u8]| -> Vec<u8> {
        let header = PacketHeader {
            packet_type: PACKET_TYPE_DATA,
            flags: 0,
            epoch: 1,
            nonce,
            sender_id: peer_id,
            payload_len: payload.len() as u16,
        };
        encode_packet(&traffic_secret, &header, payload)
    };

    // 1. Initial valid packet with nonce = 10
    let p10 = make_wire_packet(10, b"packet-10");
    server_socket
        .send_to(&p10, engine_addr)
        .await
        .expect("send packet 10");
    let r10 = controller.recv_outbound().await.expect("receive packet 10");
    assert_eq!(r10, b"packet-10");
    assert_eq!(handle.stats().replay_drops, 0);

    // 2. Replay duplicate packet with nonce = 10 (must be dropped)
    server_socket
        .send_to(&p10, engine_addr)
        .await
        .expect("send duplicate packet 10");
    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    assert_eq!(handle.stats().replay_drops, 1);

    // 3. Out-of-order valid packet within window (nonce = 8)
    let p8 = make_wire_packet(8, b"packet-8");
    server_socket
        .send_to(&p8, engine_addr)
        .await
        .expect("send packet 8");
    let r8 = controller.recv_outbound().await.expect("receive packet 8");
    assert_eq!(r8, b"packet-8");
    assert_eq!(handle.stats().replay_drops, 1);

    // 4. Replay duplicate packet with nonce = 8 (must be dropped)
    server_socket
        .send_to(&p8, engine_addr)
        .await
        .expect("send duplicate packet 8");
    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    assert_eq!(handle.stats().replay_drops, 2);

    // 5. Large forward jump to nonce = 300 (advances replay_floor to 44)
    let p300 = make_wire_packet(300, b"packet-300");
    server_socket
        .send_to(&p300, engine_addr)
        .await
        .expect("send packet 300");
    let r300 = controller
        .recv_outbound()
        .await
        .expect("receive packet 300");
    assert_eq!(r300, b"packet-300");
    assert_eq!(handle.stats().replay_drops, 2);

    // 6. Stale packet with nonce = 20 (older than replay_floor 44, must be dropped)
    let p20 = make_wire_packet(20, b"packet-20");
    server_socket
        .send_to(&p20, engine_addr)
        .await
        .expect("send stale packet 20");
    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    assert_eq!(handle.stats().replay_drops, 3);

    // 7. Nonce 0 is invalid (must be dropped)
    let p0 = make_wire_packet(0, b"packet-0");
    server_socket
        .send_to(&p0, engine_addr)
        .await
        .expect("send packet 0");
    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    assert_eq!(handle.stats().replay_drops, 4);

    handle.stop();
}

#[tokio::test]
async fn test_mobile_tunnel_engine_peer_roaming() {
    let (channel, mut controller) = MockPacketChannel::pair(32);

    let server_socket_1 = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind server socket 1");
    let server_addr_1 = server_socket_1
        .local_addr()
        .expect("local addr for server 1");

    let server_socket_2 = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind server socket 2");
    let server_addr_2 = server_socket_2
        .local_addr()
        .expect("local addr for server 2");
    assert_ne!(server_addr_1, server_addr_2);

    let peer_id = [11, 22, 33, 44, 55, 66, 77, 88];
    let traffic_secret = [0x33u8; 32];
    let peer = MobilePeer::new(peer_id, server_addr_1, traffic_secret);

    let config = MobileConfig {
        keepalive_interval_secs: 0,
        ..Default::default()
    };

    let engine = MobileTunnelEngine::with_bind_addr_str(
        Box::new(channel),
        EgressProtector::default(),
        config,
        vec![peer],
        "127.0.0.1:0",
    )
    .expect("create MobileTunnelEngine");

    let engine_addr = engine.local_addr().expect("local addr");
    let handle = engine.start();

    // Verify initial endpoint is server_addr_1
    assert_eq!(handle.peer_endpoint(&peer_id), Some(server_addr_1));

    // Send valid authenticated packet from server_socket_2 (simulating endpoint roaming)
    let roamed_payload = b"roamed-ping-message";
    let header = PacketHeader {
        packet_type: PACKET_TYPE_DATA,
        flags: 0,
        epoch: 1,
        nonce: 1,
        sender_id: peer_id,
        payload_len: roamed_payload.len() as u16,
    };
    let wire_roamed = encode_packet(&traffic_secret, &header, roamed_payload);
    server_socket_2
        .send_to(&wire_roamed, engine_addr)
        .await
        .expect("send roamed packet from server 2");

    let tun_received = controller
        .recv_outbound()
        .await
        .expect("receive roamed payload from tun controller");
    assert_eq!(tun_received, roamed_payload);

    // Verify endpoint roaming dynamically updated peer endpoint to server_addr_2
    assert_eq!(handle.peer_endpoint(&peer_id), Some(server_addr_2));
    assert_eq!(handle.peers()[0].endpoint, server_addr_2);

    // Verify subsequent outbound traffic is directed to the new roamed endpoint (server_addr_2)
    let outbound_reply = b"outbound-reply-to-roamed-peer";
    controller
        .send_inbound(outbound_reply)
        .await
        .expect("send outbound reply");

    let mut buf = [0u8; 512];
    let (n, from) = server_socket_2
        .recv_from(&mut buf)
        .await
        .expect("receive reply on server socket 2");
    assert_eq!(from, engine_addr);

    let (reply_header, decrypted_reply) =
        decode_packet(&traffic_secret, &buf[..n]).expect("decode outbound reply");
    assert_eq!(reply_header.packet_type, PACKET_TYPE_DATA);
    assert_eq!(decrypted_reply, outbound_reply);

    handle.stop();
}

#[test]
fn test_mobile_stats_and_peer_serde() {
    let stats = MobileStats {
        rx_bytes: 1024,
        tx_bytes: 2048,
        rx_packets: 10,
        tx_packets: 20,
        replay_drops: 2,
        active_peers: 1,
    };
    let json = serde_json::to_string(&stats).expect("serialize stats");
    let deserialized: MobileStats = serde_json::from_str(&json).expect("deserialize stats");
    assert_eq!(stats, deserialized);

    let peer = MobilePeer::from_u64_id(
        0x0102030405060708,
        "127.0.0.1:51820".parse().unwrap(),
        [0x99; 32],
    );
    assert_eq!(peer.peer_id_u64(), 0x0102030405060708);
    assert_eq!(peer.remote(), "127.0.0.1:51820".parse().unwrap());
    assert_eq!(peer.cipher_key(), &[0x99; 32]);

    let peer_json = serde_json::to_string(&peer).expect("serialize peer");
    let deserialized_peer: MobilePeer = serde_json::from_str(&peer_json).expect("deserialize peer");
    assert_eq!(peer, deserialized_peer);
}

#[test]
fn test_mobile_peer_anti_replay_window_direct() {
    let mut peer = MobilePeer::default();
    assert!(!peer.check_nonce(0));

    // First nonce = 10
    assert!(peer.check_nonce(10));
    peer.commit_nonce(10);
    assert_eq!(peer.latest_counter, 10);
    assert_eq!(peer.replay_floor, 0);

    // Duplicate 10
    assert!(!peer.check_nonce(10));

    // In-window out of order: 9, 8, 1
    assert!(peer.check_nonce(9));
    assert!(peer.check_nonce(8));
    assert!(peer.check_nonce(1));
    peer.commit_nonce(9);
    assert!(!peer.check_nonce(9));
    assert!(peer.check_nonce(8));

    // Advance window by 300
    assert!(peer.check_nonce(310));
    peer.commit_nonce(310);
    assert_eq!(peer.latest_counter, 310);
    assert_eq!(peer.replay_floor, 310 - 256); // 54

    // Nonce 50 is below replay_floor (54)
    assert!(!peer.check_nonce(50));
    assert!(!peer.check_nonce(54));

    // Nonce 55 is above floor
    assert!(peer.check_nonce(55));
}

fn assert_tunnel_handle_send_sync<T: Send + Sync>() {}

#[test]
fn test_mobile_tunnel_handle_traits() {
    assert_tunnel_handle_send_sync::<MobileTunnelHandle>();
}

#[test]
fn test_jni_validate_tunnel_fd() {
    assert!(validate_tunnel_fd(-1).is_err());
    assert!(validate_tunnel_fd(-999).is_err());
    assert_eq!(validate_tunnel_fd(0).unwrap(), 0);
    assert_eq!(validate_tunnel_fd(3).unwrap(), 3);
    assert_eq!(validate_tunnel_fd(1024).unwrap(), 1024);
}

#[test]
fn test_jni_parse_config_json() {
    let valid_full_json = r#"{
        "overlay_ipv6": "fd00:7969:70::2",
        "route_mode": "vpn",
        "mtu": 1380,
        "keepalive_interval_secs": 20,
        "excluded_apps": ["com.android.chrome", "org.mozilla.firefox"]
    }"#;
    let config = parse_config_json(valid_full_json).expect("parse valid full config");
    assert_eq!(config.overlay_ipv6, "fd00:7969:70::2");
    assert_eq!(config.route_mode, "vpn");
    assert_eq!(config.mtu, 1380);
    assert_eq!(config.keepalive_interval_secs, 20);
    assert_eq!(
        config.excluded_apps,
        vec!["com.android.chrome", "org.mozilla.firefox"]
    );

    let partial_json = r#"{
        "overlay_ipv6": "fd00:7969:70::3"
    }"#;
    let partial_config = parse_config_json(partial_json).expect("parse partial config");
    assert_eq!(partial_config.overlay_ipv6, "fd00:7969:70::3");
    assert_eq!(partial_config.route_mode, "vpn");
    assert_eq!(partial_config.mtu, 1420);
    assert_eq!(partial_config.keepalive_interval_secs, 25);
    assert!(partial_config.excluded_apps.is_empty());

    let invalid_json = "{not_json";
    assert!(parse_config_json(invalid_json).is_err());

    let wrong_type_json = r#"{"mtu": "not_a_number"}"#;
    assert!(parse_config_json(wrong_type_json).is_err());
}

#[test]
fn test_jni_serialize_stats_json() {
    let stats = MobileStats {
        rx_bytes: 1234567,
        tx_bytes: 7654321,
        rx_packets: 4096,
        tx_packets: 8192,
        replay_drops: 12,
        active_peers: 3,
    };
    let json = serialize_stats_json(&stats).expect("serialize stats json");
    assert!(json.contains("\"rx_bytes\":1234567"));
    assert!(json.contains("\"tx_bytes\":7654321"));
    assert!(json.contains("\"rx_packets\":4096"));
    assert!(json.contains("\"tx_packets\":8192"));
    assert!(json.contains("\"replay_drops\":12"));
    assert!(json.contains("\"active_peers\":3"));

    let deserialized: MobileStats = serde_json::from_str(&json).expect("deserialize stats");
    assert_eq!(stats, deserialized);
}

#[tokio::test]
#[allow(unsafe_code)]
async fn test_jni_null_safety_and_handle_stats() {
    // Null handle check
    let null_stats = unsafe { handle_to_stats_json(0) }.expect("null handle query");
    assert_eq!(null_stats, None);

    let null_stop = unsafe { stop_tunnel_handle(0) };
    assert!(!null_stop);

    // Active handle check
    let (channel, _controller) = MockPacketChannel::pair(16);
    let protector = EgressProtector::new(None);
    let config = MobileConfig::default();
    let engine = MobileTunnelEngine::new(Box::new(channel), protector, config, Vec::new())
        .expect("engine new");
    let handle = engine.start();
    let raw = Box::into_raw(Box::new(handle)) as jni::sys::jlong;
    assert_ne!(raw, 0);

    let stats_res = unsafe { handle_to_stats_json(raw) }.expect("query stats");
    assert!(stats_res.is_some());
    let stats_json = stats_res.unwrap();
    assert!(stats_json.contains("rx_bytes"));

    let stopped = unsafe { stop_tunnel_handle(raw) };
    assert!(stopped);
}

#[test]
fn test_get_or_init_tokio_handle() {
    let handle = get_or_init_tokio_handle().expect("tokio runtime handle must initialize");
    let _guard = handle.enter();
    assert!(tokio::runtime::Handle::try_current().is_ok());
}

#[test]
fn test_egress_protector_debug_formatting() {
    let p_none = EgressProtector::new(None);
    let debug_none = format!("{p_none:?}");
    assert!(debug_none.contains("EgressProtector"));
    assert!(debug_none.contains("has_callback: false"));

    let p_some = EgressProtector::new(Some(Arc::new(|_| true)));
    let debug_some = format!("{p_some:?}");
    assert!(debug_some.contains("has_callback: true"));
}

#[tokio::test]
#[cfg(unix)]
#[allow(unsafe_code)]
async fn test_fd_packet_channel_raw_fd_methods() {
    // Negative FD must return error
    let err = unsafe { FdPacketChannel::from_raw_fd(-1) };
    assert!(err.is_err());

    let err_new = unsafe { FdPacketChannel::new(-99) };
    assert!(err_new.is_err());

    let mut fds = [0; 2];
    let res = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
    assert_eq!(res, 0);

    let ch = unsafe { FdPacketChannel::new(fds[0]) }.expect("new from raw fd");
    assert_eq!(ch.as_raw_fd(), fds[0]);

    let owned = ch.into_inner();
    drop(owned);
    unsafe { libc::close(fds[1]) };
}

#[tokio::test]
#[cfg(unix)]
#[allow(unsafe_code)]
async fn test_launch_tunnel_from_fd_lifecycle() {
    let mut fds = [0; 2];
    let res = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
    assert_eq!(res, 0);

    let config = MobileConfig::default();
    let protector = EgressProtector::new(None);

    let handle = launch_tunnel_from_fd(fds[0], config, protector).expect("launch tunnel from fd");
    let initial_stats = handle.stats();
    assert_eq!(initial_stats.rx_packets, 0);

    handle.stop();

    unsafe { libc::close(fds[1]) };
}

#[test]
fn test_decode_packet_error_conditions() {
    let key = [0x55u8; 32];

    // 1. Packet too short (< 24 bytes)
    let too_short = b"short-packet";
    let err_short = decode_packet(&key, too_short).expect_err("packet too short must fail");
    assert!(err_short.to_string().contains("Packet too short"));

    // 2. Encoded packet with tampered header payload length
    let header = PacketHeader {
        packet_type: PACKET_TYPE_DATA,
        flags: 0,
        epoch: 1,
        nonce: 10,
        sender_id: [0x01; 8],
        payload_len: 8,
    };
    let payload = b"12345678";
    let mut wire = encode_packet(&key, &header, payload);

    // Tamper payload length in header (bytes 26..28)
    wire[26] = 0xff;
    wire[27] = 0x00;
    let err_mismatch = decode_packet(&key, &wire).expect_err("length mismatch must fail");
    assert!(err_mismatch.to_string().contains("length mismatch"));

    // 3. Encoded packet with corrupted authentication tag (last 16 bytes)
    let mut wire2 = encode_packet(&key, &header, payload);
    let tag_idx = wire2.len() - 1;
    wire2[tag_idx] ^= 0xff;
    let err_auth = decode_packet(&key, &wire2).expect_err("auth tag mismatch must fail");
    assert!(err_auth.to_string().contains("Authentication tag mismatch"));
}

#[tokio::test]
async fn test_mobile_tunnel_engine_keepalive_tick() {
    let (channel, _controller) = MockPacketChannel::pair(16);
    let protector = EgressProtector::new(None);

    let config = MobileConfig {
        keepalive_interval_secs: 1,
        ..Default::default()
    };

    let remote_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind remote UDP");
    let remote_addr = remote_socket.local_addr().expect("remote local addr");

    let peer = MobilePeer::new([0x01; 8], remote_addr, [0x77u8; 32]);
    let engine = MobileTunnelEngine::new(Box::new(channel), protector, config, vec![peer])
        .expect("engine new");

    let handle = engine.start();

    // Wait for keepalive packet on remote socket
    let mut buf = [0u8; 512];
    let recv_res = tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        remote_socket.recv_from(&mut buf),
    )
    .await;

    let (len, _from) = recv_res.expect("timeout").expect("recv_from");
    let (decoded_header, decoded_payload) =
        decode_packet(&[0x77u8; 32], &buf[..len]).expect("decode keepalive");
    assert_eq!(decoded_header.packet_type, PACKET_TYPE_DECOY);
    assert_eq!(decoded_payload.len(), 0);

    handle.stop();
}
