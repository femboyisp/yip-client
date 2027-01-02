#![deny(unsafe_code)]

//! Unit tests for mobile packet channels, socket protectors, and mobile configurations.

use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
#[cfg(unix)]
use yip_core::mobile::channel::FdPacketChannel;
use yip_core::mobile::channel::{
    BufferPacketChannel, BufferPacketController, EgressProtector, MockPacketChannel, PacketChannel,
    SocketProtectCallback,
};
use yip_core::mobile::ffi_c::{
    yip_mobile_tunnel_create, yip_mobile_tunnel_destroy, yip_mobile_tunnel_feed_packet,
    yip_mobile_tunnel_free_string, yip_mobile_tunnel_get_stats, yip_mobile_tunnel_poll_inbound,
    yip_mobile_tunnel_start, yip_mobile_tunnel_stop, YipMobileTunnelWrapper, DEFAULT_IOS_MTU,
};
use yip_core::mobile::ffi_jni::{
    get_or_init_tokio_handle, handle_to_stats_json, parse_config_json, register_tunnel,
    serialize_stats_json, stop_tunnel_handle, validate_tunnel_fd,
};
#[cfg(unix)]
use yip_core::mobile::ffi_jni::{launch_tunnel_from_fd, replace_tunnel_fd, take_tun_fd};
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
        crypto_workers: 2,
        ..MobileConfig::default()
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
    assert_eq!(default_config.route_mode, "MeshOnly");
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
        ..MobileStats::default()
    };
    let json = serde_json::to_string(&stats).expect("serialize stats");
    let deserialized: MobileStats = serde_json::from_str(&json).expect("deserialize stats");
    assert_eq!(stats, deserialized);

    let peer = MobilePeer::from_u64_id(
        0x0102030405060708,
        "127.0.0.1:443".parse().unwrap(),
        [0x99; 32],
    );
    assert_eq!(peer.peer_id_u64(), 0x0102030405060708);
    assert_eq!(peer.remote(), "127.0.0.1:443".parse().unwrap());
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

#[tokio::test]
async fn test_mobile_tunnel_handle_traits() {
    assert_tunnel_handle_send_sync::<MobileTunnelHandle>();

    let (channel, _controller) = MockPacketChannel::pair(8);
    let protector = EgressProtector::new(None);
    let config = MobileConfig::default();
    let peer = MobilePeer::default();
    let engine = MobileTunnelEngine::new(Box::new(channel), protector, config, vec![peer])
        .expect("engine new");
    let handle = engine.start();

    assert!(handle.is_running());
    let _ = handle.local_addr();
    let peers = handle.peers();
    assert_eq!(peers.len(), 1);
    let endpoint = handle.peer_endpoint(&[0u8; 8]);
    assert!(endpoint.is_some());
    assert!(handle.peer_endpoint(&[99u8; 8]).is_none());

    handle.stop();
    assert!(!handle.is_running());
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
    // Exit aliases are coerced to mesh-only: no exit gateway exists yet.
    assert_eq!(config.route_mode, "MeshOnly");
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
    assert_eq!(partial_config.route_mode, "MeshOnly");

    // An empty config must not select exit (full tunnel) routing.
    let empty_config = parse_config_json("{}").expect("parse empty config");
    assert_eq!(empty_config.route_mode, "MeshOnly");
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
        ..MobileStats::default()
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
    let null_stats = handle_to_stats_json(0).expect("null handle query");
    assert_eq!(null_stats, None);

    let null_stop = stop_tunnel_handle(0);
    assert!(!null_stop);

    // Active handle check
    let (channel, _controller) = MockPacketChannel::pair(16);
    let protector = EgressProtector::new(None);
    let config = MobileConfig::default();
    let engine = MobileTunnelEngine::new(Box::new(channel), protector, config, Vec::new())
        .expect("engine new");
    let handle = engine.start();
    let raw = register_tunnel(handle);
    assert_ne!(raw, 0);

    let stats_res = handle_to_stats_json(raw).expect("query stats");
    assert!(stats_res.is_some());
    let stats_json = stats_res.unwrap();
    assert!(stats_json.contains("rx_bytes"));

    assert!(stop_tunnel_handle(raw));
    assert!(!stop_tunnel_handle(raw), "stopped only once");
    assert_eq!(handle_to_stats_json(raw).expect("stopped"), None);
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

    let handle = launch_tunnel_from_fd(
        unsafe { take_tun_fd(fds[0]) }.expect("take fd"),
        config,
        protector,
    )
    .expect("launch tunnel from fd");
    let initial_stats = handle.stats();
    assert_eq!(initial_stats.rx_packets, 0);

    // Another interface for the running tunnel. The old one is closed.
    let raw = register_tunnel(handle.clone());
    let mut next = [0; 2];
    let res = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, next.as_mut_ptr()) };
    assert_eq!(res, 0);
    let next_fd = unsafe { take_tun_fd(next[0]) }.expect("take fd");
    assert!(replace_tunnel_fd(raw, next_fd));
    let mut byte = [0u8; 1];
    let closed = tokio::task::spawn_blocking(move || unsafe {
        libc::read(fds[1], byte.as_mut_ptr().cast(), 1)
    });
    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), closed);
    assert_eq!(closed.await.expect("closed in time").unwrap(), 0);

    assert!(stop_tunnel_handle(raw));
    let spare = unsafe { take_tun_fd(libc::dup(next[1])) }.expect("take fd");
    assert!(!replace_tunnel_fd(raw, spare), "the tunnel is stopped");
    unsafe { libc::close(next[1]) };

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

#[tokio::test]
async fn test_buffer_packet_channel_pair_and_roundtrip() {
    let (mut channel, mut controller): (BufferPacketChannel, BufferPacketController) =
        BufferPacketChannel::pair(16);

    let sample_packet = b"ipv6-test-datagram-payload-buffer";
    controller
        .feed_inbound(sample_packet.to_vec())
        .expect("feed_inbound must succeed");

    let mut read_buf = [0u8; 128];
    let n = channel
        .read_packet(&mut read_buf)
        .await
        .expect("read_packet must succeed");
    assert_eq!(n, sample_packet.len());
    assert_eq!(&read_buf[..n], sample_packet);

    let outbound_payload = b"outbound-encrypted-wire-frame-buffer";
    channel
        .write_packet(outbound_payload)
        .await
        .expect("write_packet must succeed");

    let mut poll_buf = [0u8; 128];
    let polled = controller
        .poll_outbound(&mut poll_buf)
        .expect("poll_outbound must succeed");
    assert_eq!(polled, Some(outbound_payload.len()));
    assert_eq!(&poll_buf[..outbound_payload.len()], outbound_payload);

    let empty_poll = controller
        .poll_outbound(&mut poll_buf)
        .expect("empty poll must succeed");
    assert_eq!(empty_poll, None);
}

#[tokio::test]
async fn test_buffer_packet_channel_capacity_and_errors() {
    let (mut channel, mut controller) = BufferPacketChannel::pair(2);

    controller
        .feed_inbound(vec![1, 2, 3])
        .expect("first feed succeeds");
    controller
        .feed_inbound(vec![4, 5, 6])
        .expect("second feed succeeds");

    let err_full = controller
        .feed_inbound(vec![7, 8, 9])
        .expect_err("third feed must fail when full");
    assert!(err_full.to_string().contains("buffer is full"));

    let mut small_buf = [0u8; 2];
    let err_buf_small = channel
        .read_packet(&mut small_buf)
        .await
        .expect_err("read into too small buffer must fail");
    assert!(err_buf_small.to_string().contains("exceeds buffer size"));

    channel
        .write_packet(&[0xcc; 64])
        .await
        .expect("write succeeds");
    let err_poll_small = controller
        .poll_outbound(&mut small_buf)
        .expect_err("poll into small buffer must fail");
    assert!(err_poll_small.to_string().contains("exceeds buffer size"));
}

#[tokio::test]
async fn test_buffer_packet_channel_disconnect() {
    let (channel, mut controller) = BufferPacketChannel::pair(4);
    drop(channel);

    let err_feed = controller
        .feed_inbound(vec![1, 2, 3])
        .expect_err("feed after drop must fail");
    assert!(err_feed.to_string().contains("channel is closed"));

    let mut buf = [0u8; 64];
    let err_poll = controller
        .poll_outbound(&mut buf)
        .expect_err("poll after drop must fail");
    assert!(err_poll.to_string().contains("disconnected"));

    let (mut channel2, controller2) = BufferPacketChannel::pair(4);
    drop(controller2);

    let eof = channel2
        .read_packet(&mut buf)
        .await
        .expect("read on closed tx returns 0");
    assert_eq!(eof, 0);

    let err_write = channel2
        .write_packet(&[1, 2])
        .await
        .expect_err("write on closed rx must fail");
    assert!(err_write.to_string().contains("closed"));
}

#[test]
fn test_buffer_packet_debug_and_mtu_constant() {
    let (channel, controller) = BufferPacketChannel::pair(8);
    let ch_dbg = format!("{channel:?}");
    let ctrl_dbg = format!("{controller:?}");
    assert!(ch_dbg.contains("BufferPacketChannel"));
    assert!(ctrl_dbg.contains("BufferPacketController"));
    assert_eq!(DEFAULT_IOS_MTU, 1380);
}

#[test]
#[allow(unsafe_code)]
fn test_c_abi_lifecycle_full() {
    let config_json = std::ffi::CString::new(
        r#"{"overlay_ipv6":"fd00:7969:70::1","route_mode":"vpn","mtu":1380,"keepalive_interval_secs":25}"#,
    )
    .expect("CString new");

    let handle = unsafe { yip_mobile_tunnel_create(config_json.as_ptr()) };
    assert!(!handle.is_null(), "tunnel handle must not be null");

    let start_res = unsafe { yip_mobile_tunnel_start(handle) };
    assert_eq!(start_res, 0, "tunnel start must succeed");

    let sample_packet = [0x45, 0x00, 0x00, 0x28, 0x01, 0x02, 0x03, 0x04];
    let feed_res = unsafe {
        yip_mobile_tunnel_feed_packet(handle, sample_packet.as_ptr(), sample_packet.len())
    };
    assert_eq!(feed_res, 0, "feed_packet must succeed");

    let mut out_buf = [0u8; 1500];
    let poll_res =
        unsafe { yip_mobile_tunnel_poll_inbound(handle, out_buf.as_mut_ptr(), out_buf.len()) };
    assert_eq!(poll_res, 0, "poll on empty inbound queue must return 0");

    let stats_ptr = unsafe { yip_mobile_tunnel_get_stats(handle) };
    assert!(!stats_ptr.is_null(), "stats string must not be null");

    let stats_str = unsafe {
        std::ffi::CStr::from_ptr(stats_ptr)
            .to_str()
            .expect("valid UTF-8")
    };
    let stats: MobileStats = serde_json::from_str(stats_str).expect("parse MobileStats JSON");
    assert_eq!(stats.replay_drops, 0);

    unsafe {
        yip_mobile_tunnel_free_string(stats_ptr);
        yip_mobile_tunnel_stop(handle);
        let start_after_stop = yip_mobile_tunnel_start(handle);
        assert_eq!(start_after_stop, -1, "start after stop must fail");
        yip_mobile_tunnel_destroy(handle);
    }
}

#[test]
#[allow(unsafe_code)]
fn test_c_abi_null_safety_and_invalid_inputs() {
    unsafe {
        // Null pointer handling
        assert!(yip_mobile_tunnel_create(std::ptr::null()).is_null());

        let invalid_json = std::ffi::CString::new("{bad_json").expect("valid CString");
        assert!(yip_mobile_tunnel_create(invalid_json.as_ptr()).is_null());

        // Empty string and empty JSON payload handling
        let empty_str = std::ffi::CString::new("").expect("valid CString");
        let empty_handle = yip_mobile_tunnel_create(empty_str.as_ptr());
        assert!(!empty_handle.is_null());
        assert_eq!(yip_mobile_tunnel_start(empty_handle), 0);
        yip_mobile_tunnel_stop(empty_handle);
        yip_mobile_tunnel_destroy(empty_handle);

        let empty_obj = std::ffi::CString::new("{}").expect("valid CString");
        let obj_handle = yip_mobile_tunnel_create(empty_obj.as_ptr());
        assert!(!obj_handle.is_null());
        assert_eq!(yip_mobile_tunnel_start(obj_handle), 0);
        yip_mobile_tunnel_stop(obj_handle);
        yip_mobile_tunnel_destroy(obj_handle);

        assert_eq!(yip_mobile_tunnel_start(std::ptr::null_mut()), -1);

        let data = [0x01, 0x02, 0x03];
        assert_eq!(
            yip_mobile_tunnel_feed_packet(std::ptr::null_mut(), data.as_ptr(), data.len()),
            -1
        );

        let mut buf = [0u8; 64];
        assert_eq!(
            yip_mobile_tunnel_poll_inbound(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len()),
            -1
        );

        assert!(yip_mobile_tunnel_get_stats(std::ptr::null_mut()).is_null());

        // Safe no-ops on null pointers
        yip_mobile_tunnel_free_string(std::ptr::null());
        yip_mobile_tunnel_stop(std::ptr::null_mut());
        yip_mobile_tunnel_destroy(std::ptr::null_mut());

        // Test with a valid handle for parameter boundary errors
        let valid_json = std::ffi::CString::new(
            r#"{"overlay_ipv6":"fd00:7969:70::2","route_mode":"vpn","mtu":0}"#,
        )
        .expect("valid CString");
        let handle = yip_mobile_tunnel_create(valid_json.as_ptr());
        assert!(!handle.is_null());

        // Null data or zero len on valid handle
        assert_eq!(
            yip_mobile_tunnel_feed_packet(handle, std::ptr::null(), 10),
            -1
        );
        assert_eq!(yip_mobile_tunnel_feed_packet(handle, data.as_ptr(), 0), -1);
        assert_eq!(
            yip_mobile_tunnel_feed_packet(handle, data.as_ptr(), 70000),
            -1
        );

        // Null buf or zero max_len on valid handle
        assert_eq!(
            yip_mobile_tunnel_poll_inbound(handle, std::ptr::null_mut(), 64),
            -1
        );
        assert_eq!(
            yip_mobile_tunnel_poll_inbound(handle, buf.as_mut_ptr(), 0),
            -1
        );

        yip_mobile_tunnel_destroy(handle);
    }
}

#[tokio::test]
#[allow(unsafe_code)]
async fn test_c_abi_inbound_packet_delivery_and_polling() {
    let remote_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind remote UDP");
    let remote_addr = remote_socket.local_addr().expect("remote addr");

    let peer_key = [0x55u8; 32];
    let peer_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let peer = MobilePeer::new(peer_id, remote_addr, peer_key);

    let config = MobileConfig {
        overlay_ipv6: "fd00:7969:70::99".to_string(),
        mtu: 1380,
        ..Default::default()
    };

    let handle = YipMobileTunnelWrapper::new_with_peers(config, vec![peer], Some("127.0.0.1:0"))
        .expect("wrapper creation succeeds");

    let wrapper_ref = YipMobileTunnelWrapper::from_handle(handle).expect("live");
    let local_addr = wrapper_ref.local_addr().expect("bound local address");

    // Construct an encrypted data packet sent from remote to the tunnel engine
    let test_payload = b"encrypted-inbound-tun-packet-content";
    let header = PacketHeader {
        packet_type: PACKET_TYPE_DATA,
        flags: 0,
        epoch: 1,
        nonce: 10,
        sender_id: peer_id,
        payload_len: test_payload.len() as u16,
    };
    let wire = encode_packet(&peer_key, &header, test_payload);

    remote_socket
        .send_to(&wire, local_addr)
        .await
        .expect("send wire frame");

    // Poll inbound packet from C-ABI
    let mut out_buf = [0u8; 1500];
    let mut bytes_polled = 0;
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        let res =
            unsafe { yip_mobile_tunnel_poll_inbound(handle, out_buf.as_mut_ptr(), out_buf.len()) };
        if res > 0 {
            bytes_polled = res;
            break;
        }
    }

    assert_eq!(bytes_polled as usize, test_payload.len());
    assert_eq!(&out_buf[..bytes_polled as usize], test_payload);

    // Verify stats through C-ABI
    let stats_ptr = unsafe { yip_mobile_tunnel_get_stats(handle) };
    assert!(!stats_ptr.is_null());
    let stats_str = unsafe {
        std::ffi::CStr::from_ptr(stats_ptr)
            .to_str()
            .expect("valid UTF-8")
    };
    let stats: MobileStats = serde_json::from_str(stats_str).expect("valid stats JSON");
    assert!(stats.rx_packets >= 1);
    assert!(stats.rx_bytes >= wire.len() as u64);

    unsafe {
        yip_mobile_tunnel_free_string(stats_ptr);
        yip_mobile_tunnel_destroy(handle);
    }
}

#[test]
#[allow(unsafe_code)]
fn test_c_abi_feed_packet_queue_overflow() {
    let config_json = std::ffi::CString::new(
        r#"{"overlay_ipv6":"fd00:7969:70::1","route_mode":"vpn","mtu":1380,"keepalive_interval_secs":0}"#,
    )
    .expect("CString");

    let handle = unsafe { yip_mobile_tunnel_create(config_json.as_ptr()) };
    assert!(!handle.is_null());

    let packet = [0x55u8; 128];
    let mut filled = false;
    for _ in 0..50_000 {
        let res = unsafe { yip_mobile_tunnel_feed_packet(handle, packet.as_ptr(), packet.len()) };
        if res == -1 {
            filled = true;
            break;
        }
    }
    assert!(
        filled,
        "feeding beyond bounded capacity must eventually return -1"
    );

    unsafe {
        yip_mobile_tunnel_destroy(handle);
    }
}

#[test]
#[allow(unsafe_code)]
fn test_c_abi_wrapper_methods_and_invalid_utf8() {
    let invalid_utf8 = [0xff, 0xfe, 0x00];
    let res =
        unsafe { yip_mobile_tunnel_create(invalid_utf8.as_ptr() as *const std::os::raw::c_char) };
    assert!(res.is_null());

    let bad_bind_json = std::ffi::CString::new(
        r#"{"overlay_ipv6":"fd00:7969:70::1","bind_addr":"999.999.999.999:9999"}"#,
    )
    .expect("CString");
    let res_bad_bind = unsafe { yip_mobile_tunnel_create(bad_bind_json.as_ptr()) };
    assert!(res_bad_bind.is_null());

    let config = MobileConfig::default();
    let handle =
        YipMobileTunnelWrapper::new_with_peers(config, Vec::new(), None).expect("new_with_peers");
    let wrapper = YipMobileTunnelWrapper::from_handle(handle).expect("live");
    assert!(wrapper.is_running());
    let _stats = wrapper.stats();
    let _addr = wrapper.local_addr();
    wrapper.stop();
    assert!(!wrapper.is_running());

    unsafe {
        yip_mobile_tunnel_destroy(handle);
    }
}

#[test]
fn test_parse_mobile_ticket_permutations() {
    use yip_core::mobile::parse_mobile_ticket;

    // 1. Empty string fails
    assert!(parse_mobile_ticket("").is_err());
    assert!(parse_mobile_ticket("   ").is_err());

    // 2. Direct JSON ticket
    let ticket_json = r#"{"name":"Femboy Mesh","network_id":"net-42","route_mode":"ExitNode","endpoint":"198.51.100.1:443"}"#;
    let res = parse_mobile_ticket(ticket_json).expect("parse JSON ticket");
    let val: serde_json::Value = serde_json::from_str(&res).expect("valid JSON output");
    assert_eq!(val["name"], "Femboy Mesh");
    assert_eq!(val["network_id"], "net-42");
    assert_eq!(val["endpoint"], "198.51.100.1:443");

    // 3. Base64 encoded ticket
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let b64 = URL_SAFE_NO_PAD.encode(ticket_json.as_bytes());
    let res_b64 = parse_mobile_ticket(&b64).expect("parse b64 ticket");
    let val_b64: serde_json::Value = serde_json::from_str(&res_b64).expect("valid JSON output");
    assert_eq!(val_b64["name"], "Femboy Mesh");
    assert_eq!(val_b64["network_id"], "net-42");

    // 4. yip://join?ticket=<base64>
    let uri = format!("yip://join?ticket={b64}");
    let res_uri = parse_mobile_ticket(&uri).expect("parse yip URI ticket");
    let val_uri: serde_json::Value = serde_json::from_str(&res_uri).expect("valid JSON output");
    assert_eq!(val_uri["name"], "Femboy Mesh");

    // 5. yip://join query params fallback
    let uri_fallback =
        "yip://join?name=FallbackNet&net=net-99&mode=SplitTunnel&endpoint=10.0.0.1:1234";
    let res_fallback = parse_mobile_ticket(uri_fallback).expect("parse yip URI query params");
    let val_fallback: serde_json::Value =
        serde_json::from_str(&res_fallback).expect("valid JSON output");
    assert_eq!(val_fallback["name"], "FallbackNet");
    assert_eq!(val_fallback["network_id"], "net-99");
    assert_eq!(val_fallback["endpoint"], "10.0.0.1:1234");

    // 5b. yip://enroll with opaque ticket and net query params (Cloud Console)
    let uri_cloud = "yip://enroll?ticket=8385ef5ffef4556fea2909ef7e133b67&net=sandbox-mesh&endpoint=rendezvous.yipmesh.tech:443&ip=fd00:7969:70::5e4c";
    let res_cloud = parse_mobile_ticket(uri_cloud).expect("parse yip cloud enroll URI");
    let val_cloud: serde_json::Value = serde_json::from_str(&res_cloud).expect("valid JSON output");
    assert_eq!(val_cloud["name"], "sandbox-mesh");
    assert_eq!(val_cloud["network_id"], "sandbox-mesh");
    assert_eq!(val_cloud["endpoint"], "rendezvous.yipmesh.tech:443");

    // 5c. Harmonized query parameter aliases (networkid, routemode, overlayip)
    let uri_harm = "yip://connect?name=Harmonized&networkid=net-harm&routemode=ExitNode&endpoint=10.0.0.2:443&overlayip=fd00:7969:70::42";
    let res_harm = parse_mobile_ticket(uri_harm).expect("parse harmonized query params");
    let val_harm: serde_json::Value = serde_json::from_str(&res_harm).expect("valid JSON output");
    assert_eq!(val_harm["name"], "Harmonized");
    assert_eq!(val_harm["network_id"], "net-harm");
    assert_eq!(val_harm["endpoint"], "10.0.0.2:443");

    // 6. Direct Profile JSON
    let profile = yip_core::profile::Profile::new(
        "DirectProfile".to_string(),
        "net-direct".to_string(),
        yip_core::profile::RouteMode::MeshOnly,
    );
    let prof_json = serde_json::to_string(&profile).expect("serialize profile");
    let res_prof = parse_mobile_ticket(&prof_json).expect("parse profile JSON");
    let val_prof: serde_json::Value = serde_json::from_str(&res_prof).expect("valid JSON output");
    assert_eq!(val_prof["name"], "DirectProfile");
    assert_eq!(val_prof["network_id"], "net-direct");

    // 7. Error cases
    assert!(parse_mobile_ticket("").is_err());
    assert!(parse_mobile_ticket("   ").is_err());
    assert!(parse_mobile_ticket("invalid:not-base64-or-json!").is_err());
    assert!(parse_mobile_ticket("yip://join").is_err());
    assert!(parse_mobile_ticket("yip://%").is_err());
    assert!(parse_mobile_ticket(r#"{"name":""}"#).is_err());
    assert!(parse_mobile_ticket(r#"{"name":"test","network_id":""}"#).is_err());
    assert!(parse_mobile_ticket(r#"{"name":"   ","network_id":"net-1"}"#).is_err());
    assert!(parse_mobile_ticket(r#"{"name":"test","network_id":"   "}"#).is_err());

    // Profile validation error cases
    assert!(parse_mobile_ticket(
        r#"{"id":"prof-1","name":"","network_id":"net-1","route_mode":"MeshOnly"}"#
    )
    .is_err());
    assert!(parse_mobile_ticket(
        r#"{"id":"prof-1","name":"Prof","network_id":"","route_mode":"MeshOnly"}"#
    )
    .is_err());

    // Route mode variations and alternative base64 encoders
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};
    let exit_b64 = URL_SAFE
        .encode(r#"{"name":"ExitNet","network_id":"net-exit","route_mode":"ExitNode"}"#.as_bytes());
    let res_exit = parse_mobile_ticket(&exit_b64).expect("parse URL_SAFE base64 exit node");
    let val_exit: serde_json::Value = serde_json::from_str(&res_exit).unwrap();
    assert_eq!(val_exit["route_mode"], "ExitNode");

    let full_b64 = STANDARD.encode(
        r#"{"name":"FullNet","network_id":"net-full","route_mode":"FullExitNode"}"#.as_bytes(),
    );
    let res_full = parse_mobile_ticket(&full_b64).expect("parse STANDARD base64 full exit");
    let val_full: serde_json::Value = serde_json::from_str(&res_full).unwrap();
    assert_eq!(val_full["route_mode"], "ExitNode");

    // v2 signed cloud ticket preserves all cryptographic enrollment fields
    let v2_ticket = serde_json::json!({
        "v": 2,
        "name": "CloudMesh",
        "network_id": "0123456789abcdef0123456789abcdef",
        "route_mode": "MeshOnly",
        "endpoint": "rendezvous.yipmesh.tech:4444",
        "overlay_ipv6": "fd00:7969:70::42/64",
        "ca_public": "aa".repeat(32),
        "cert": "bb".repeat(64),
        "roots": "cc".repeat(32),
        "local_private": "dd".repeat(32),
        "member_sign_private": "ee".repeat(32),
        "obf_psk": "ff".repeat(32),
    });
    let v2_b64 = URL_SAFE_NO_PAD.encode(v2_ticket.to_string().as_bytes());
    let v2_uri = format!("yip://join?ticket={v2_b64}");
    let res_v2 = parse_mobile_ticket(&v2_uri).expect("parse v2 ticket URI");
    let val_v2: serde_json::Value = serde_json::from_str(&res_v2).unwrap();
    assert_eq!(val_v2["name"], "CloudMesh");
    assert_eq!(val_v2["network_id"], "0123456789abcdef0123456789abcdef");
    assert_eq!(val_v2["assigned_ip"], "fd00:7969:70::42/64");
    assert_eq!(val_v2["ca_root_pubkey"], "aa".repeat(32));
    assert_eq!(val_v2["member_cert_hex"], "bb".repeat(64));
    assert_eq!(val_v2["roots_hex"], "cc".repeat(32));
    assert_eq!(val_v2["local_private_hex"], "dd".repeat(32));
    assert_eq!(val_v2["member_sign_private_hex"], "ee".repeat(32));
    assert_eq!(val_v2["obf_psk_hex"], "ff".repeat(32));
}

#[tokio::test]
async fn test_buffer_packet_channel_deep_coverage() {
    let (mut channel, mut controller) = BufferPacketChannel::pair(2);

    let debug_ch = format!("{channel:?}");
    assert!(debug_ch.contains("BufferPacketChannel"));
    let debug_ctrl = format!("{controller:?}");
    assert!(debug_ctrl.contains("BufferPacketController"));

    // Buffer too small on read_packet
    controller.feed_inbound(vec![0xAA; 32]).unwrap();
    let mut tiny_buf = [0u8; 8];
    let err_tiny = channel.read_packet(&mut tiny_buf).await;
    assert!(err_tiny.is_err());

    // Buffer too small on poll_outbound
    channel.write_packet(&[0xBB; 64]).await.unwrap();
    let mut small_out = [0u8; 16];
    let err_poll = controller.poll_outbound(&mut small_out);
    assert!(err_poll.is_err());

    // Disconnected on poll_outbound
    drop(channel);
    let mut normal_out = [0u8; 128];
    let err_disc = controller.poll_outbound(&mut normal_out);
    assert!(err_disc.is_err());

    // Disconnected on feed_inbound
    let err_feed = controller.feed_inbound(vec![1, 2, 3]);
    assert!(err_feed.is_err());
}

#[tokio::test]
async fn test_mock_packet_channel_standalone_and_overflow() {
    let mut mock = MockPacketChannel::new(2);

    // Inject and read
    mock.inject_packet(&[10, 20, 30]).await.unwrap();
    let mut buf = [0u8; 16];
    let n = mock.read_packet(&mut buf).await.unwrap();
    assert_eq!(n, 3);
    assert_eq!(&buf[..3], &[10, 20, 30]);

    // Buffer too small on read
    mock.inject_packet(&[1, 2, 3, 4, 5, 6, 7, 8]).await.unwrap();
    let mut tiny = [0u8; 4];
    assert!(mock.read_packet(&mut tiny).await.is_err());

    // Write and capture
    mock.write_packet(&[99, 88, 77]).await.unwrap();
    let captured = mock.capture_packet().await.unwrap();
    assert_eq!(captured, vec![99, 88, 77]);

    // Controller send_inbound and recv_outbound error branches
    let (mut ch, mut ctrl) = MockPacketChannel::pair(2);
    ch.write_packet(&[1, 2, 3]).await.unwrap();
    let out = ctrl.recv_outbound().await.unwrap();
    assert_eq!(out, vec![1, 2, 3]);

    drop(ch);
    assert!(ctrl.recv_outbound().await.is_err());
    assert!(ctrl.send_inbound(&[1]).await.is_err());
}

#[test]
fn test_egress_protector_false_callback() {
    let p_false = EgressProtector::new(Some(Arc::new(|_| false)));
    assert!(!p_false.protect(99));
}

#[test]
fn test_jni_error_branches_and_validations() {
    assert!(validate_tunnel_fd(-1).is_err());
    assert!(validate_tunnel_fd(-100).is_err());
    assert_eq!(validate_tunnel_fd(0).unwrap(), 0);
    assert_eq!(validate_tunnel_fd(42).unwrap(), 42);

    assert!(parse_config_json("{corrupt json").is_err());
}

#[test]
#[allow(unsafe_code)]
fn test_c_abi_proxy_lifecycle() {
    use yip_core::mobile::ffi_c::{
        yip_mobile_is_proxy_running, yip_mobile_start_proxy, yip_mobile_stop_proxy,
    };

    // Null safety
    assert_eq!(
        unsafe { yip_mobile_start_proxy(std::ptr::null_mut(), 1080) },
        -1
    );
    assert_eq!(
        unsafe { yip_mobile_is_proxy_running(std::ptr::null_mut()) },
        0
    );
    unsafe { yip_mobile_stop_proxy(std::ptr::null_mut()) };

    // Valid handle
    let config = r#"{"overlay_ipv6":"fd00:7969:70::1","route_mode":"mesh","mtu":1380}"#;
    let c_config = std::ffi::CString::new(config).unwrap();
    let handle = unsafe { yip_mobile_tunnel_create(c_config.as_ptr()) };
    assert!(!handle.is_null());

    assert_eq!(unsafe { yip_mobile_is_proxy_running(handle) }, 0);

    // Start proxy on ephemeral port
    let start_res = unsafe { yip_mobile_start_proxy(handle, 0) };
    assert_eq!(start_res, 0);
    assert_eq!(unsafe { yip_mobile_is_proxy_running(handle) }, 1);

    // Stop proxy
    unsafe { yip_mobile_stop_proxy(handle) };
    assert_eq!(unsafe { yip_mobile_is_proxy_running(handle) }, 0);

    unsafe { yip_mobile_tunnel_destroy(handle) };
}

#[tokio::test]
async fn test_mobile_tunnel_engine_rendezvous_register_and_peer_info() {
    use yip_core::mobile::rendezvous::{decode, encode, RendezvousMessage};

    let rdv_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rdv_addr = rdv_sock.local_addr().unwrap();

    let (channel, _controller) = MockPacketChannel::pair(16);
    let config = MobileConfig {
        overlay_ipv6: "fd00:7969:70::55".to_string(),
        network_id: "rdv-test-mesh".to_string(),
        endpoint: rdv_addr.to_string(),
        keepalive_interval_secs: 1,
        ..MobileConfig::default()
    };

    let engine = MobileTunnelEngine::with_bind_addr_str(
        Box::new(channel),
        EgressProtector::default(),
        config,
        Vec::new(),
        "127.0.0.1:0",
    )
    .expect("engine with rendezvous should bind");

    let handle = engine.start();

    let mut recv_buf = [0u8; 256];
    let (n, client_addr) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        rdv_sock.recv_from(&mut recv_buf),
    )
    .await
    .expect("timeout waiting for Register")
    .expect("recv_from failed");

    let msg = decode(&recv_buf[..n]).expect("valid Register message");
    assert!(matches!(
        msg,
        RendezvousMessage::Register { counter: 1, .. }
    ));

    // An answer about a node nobody asked for, a hint and a relayed packet from
    // it add no peer.
    for msg in [
        RendezvousMessage::PeerInfo {
            node: [0x77; 16],
            reflexive: "127.0.0.1:55554".parse().unwrap(),
            record: None,
        },
        RendezvousMessage::PunchHint {
            node: [0x77; 16],
            reflexive: "127.0.0.1:55554".parse().unwrap(),
        },
        RendezvousMessage::RelayDeliver {
            src: [0x77; 16],
            payload: vec![0; 64],
        },
    ] {
        let mut buf = Vec::new();
        encode(&msg, &mut buf);
        rdv_sock.send_to(&buf, client_addr).await.unwrap();
    }

    // Send a PeerInfo discovery response back to the mobile engine
    let discovered_node = [0x99u8; 16];
    handle.lookup_peers(vec![discovered_node]);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let peer_addr: std::net::SocketAddr = "127.0.0.1:55555".parse().unwrap();
    let mut resp_buf = Vec::new();
    encode(
        &RendezvousMessage::PeerInfo {
            node: discovered_node,
            reflexive: peer_addr,
            record: None,
        },
        &mut resp_buf,
    );
    rdv_sock.send_to(&resp_buf, client_addr).await.unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let stats = handle.stats();
    assert!(stats.tx_packets >= 1);
    assert!(stats.rx_packets >= 1);
    assert_eq!(stats.active_peers, 1, "only the peer, not the relay");
    assert!(stats.peers.iter().any(|p| p.endpoint == "127.0.0.1:55555"));
    // A peer known only from the rendezvous uses the shared network key, not ML-KEM.
    let discovered = stats
        .peers
        .iter()
        .find(|p| p.endpoint == "127.0.0.1:55555")
        .unwrap();
    assert_eq!(
        discovered.pq_kyber_state,
        yip_core::mobile::engine::PQ_STATE_NONE
    );
    assert!(stats
        .peers
        .iter()
        .all(|p| !p.pq_kyber_state.contains("ML-KEM") || p.pq_kyber_state.starts_with("PQNoise")));

    handle.stop();
}

async fn recv_rdv(
    sock: &tokio::net::UdpSocket,
) -> Option<(
    yip_core::mobile::rendezvous::RendezvousMessage,
    std::net::SocketAddr,
)> {
    let mut buf = [0u8; 512];
    let (n, from) =
        tokio::time::timeout(std::time::Duration::from_secs(3), sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
    yip_core::mobile::rendezvous::decode(&buf[..n]).map(|m| (m, from))
}

#[tokio::test]
async fn test_mobile_tunnel_engine_rendezvous_lookup_punch_hint_and_reregister() {
    use yip_core::mobile::rendezvous::{encode, RendezvousMessage};

    let rdv_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rdv_addr = rdv_sock.local_addr().unwrap();
    let (channel, _controller) = MockPacketChannel::pair(16);
    let config = MobileConfig {
        overlay_ipv6: "fd00:7969:70::56".to_string(),
        network_id: "rdv-lookup-mesh".to_string(),
        endpoint: rdv_addr.to_string(),
        route_mode: "mesh".to_string(),
        keepalive_interval_secs: 1,
        ..MobileConfig::default()
    };
    let handle = MobileTunnelEngine::with_bind_addr_str(
        Box::new(channel),
        EgressProtector::default(),
        config,
        Vec::new(),
        "127.0.0.1:0",
    )
    .expect("engine binds")
    .start();

    let (first, client_addr) = recv_rdv(&rdv_sock).await.expect("initial Register");
    let own_node = match first {
        RendezvousMessage::Register { node, counter } => {
            assert_eq!(counter, 1);
            node
        }
        other => panic!("expected Register, got {other:?}"),
    };
    let stats = handle.stats();
    assert_eq!(stats.local_node_id.len(), 32);
    assert_eq!(
        stats.local_node_id,
        own_node
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );

    // Our own node and malformed IDs are not looked up; an empty list sends nothing.
    handle.lookup_peers(Vec::new());
    handle.lookup_peers(vec![own_node]);
    let peer_node = [0x22u8; 16];
    let queued = handle.lookup_peers_hex(&["22".repeat(16), "not-hex".to_string()]);
    assert_eq!(queued, 1);
    let (msg, _) = recv_rdv(&rdv_sock).await.expect("Lookup for peer");
    assert_eq!(msg, RendezvousMessage::Lookup { node: peer_node });

    // PeerInfo adds the peer, PunchHint moves it, other relay messages are ignored.
    let first_addr: std::net::SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let moved_addr: std::net::SocketAddr = "127.0.0.1:40002".parse().unwrap();
    for msg in [
        RendezvousMessage::PeerInfo {
            node: peer_node,
            reflexive: first_addr,
            record: None,
        },
        RendezvousMessage::NotFound { node: [0x33; 16] },
        RendezvousMessage::PunchHint {
            node: peer_node,
            reflexive: moved_addr,
        },
    ] {
        let mut buf = Vec::new();
        encode(&msg, &mut buf);
        rdv_sock.send_to(&buf, client_addr).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let peer_id: [u8; 8] = peer_node[..8].try_into().unwrap();
    assert_eq!(handle.peer_endpoint(&peer_id), Some(moved_addr));

    // The keepalive tick re-registers with a higher counter and repeats known lookups.
    let mut saw_reregister = false;
    let mut saw_relookup = false;
    for _ in 0..8 {
        match recv_rdv(&rdv_sock).await {
            Some((RendezvousMessage::Register { node, counter }, _)) => {
                assert_eq!(node, own_node);
                assert!(counter >= 2);
                saw_reregister = true;
            }
            Some((RendezvousMessage::Lookup { node }, _)) => {
                assert_eq!(node, peer_node);
                saw_relookup = true;
            }
            Some(_) => {}
            None => break,
        }
        if saw_reregister && saw_relookup {
            break;
        }
    }
    assert!(saw_reregister, "keepalive should re-register");
    assert!(
        saw_relookup,
        "keepalive should repeat lookups for known peers"
    );

    handle.stop();
}

#[tokio::test]
async fn test_mobile_tunnel_engine_exit_gateway_path() {
    // No exit gateway exists yet (femboyisp/yip#298): an exit route mode is
    // coerced to mesh-only, so nothing is ever sent to rendezvous:4445.
    let Ok(gateway) = tokio::net::UdpSocket::bind("127.0.0.1:4445").await else {
        eprintln!("skipping: 127.0.0.1:4445 is in use");
        return;
    };
    let rdv_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    for alias in ["exit", "vpn", "ExitNode", "fullexitnode"] {
        assert_eq!(
            MobileConfig {
                route_mode: alias.to_string(),
                ..MobileConfig::default()
            }
            .without_exit_mode()
            .route_mode,
            "MeshOnly",
            "{alias} must be coerced to mesh-only"
        );
    }

    let (channel, controller) = MockPacketChannel::pair(16);
    let config = MobileConfig {
        overlay_ipv6: "fd00:7969:70::57".to_string(),
        network_id: "exit-test-mesh".to_string(),
        endpoint: rdv_sock.local_addr().unwrap().to_string(),
        route_mode: "exit".to_string(),
        keepalive_interval_secs: 0,
        ..MobileConfig::default()
    };
    let handle = MobileTunnelEngine::with_bind_addr_str(
        Box::new(channel),
        EgressProtector::default(),
        config,
        Vec::new(),
        "127.0.0.1:0",
    )
    .expect("engine binds")
    .start();

    // Non-mesh (IPv4) traffic is not forwarded to a gateway.
    let mut ipv4 = vec![0u8; 28];
    ipv4[0] = 0x45;
    ipv4[16..20].copy_from_slice(&[1, 1, 1, 1]);
    controller.send_inbound(&ipv4).await.unwrap();

    let mut buf = [0u8; 2048];
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(500),
            gateway.recv_from(&mut buf)
        )
        .await
        .is_err(),
        "nothing may reach the exit gateway port"
    );

    handle.stop();
}

#[test]
#[allow(unsafe_code)]
fn test_c_abi_lookup_peers() {
    use yip_core::mobile::ffi_c::yip_mobile_tunnel_lookup_peers;

    let ids = std::ffi::CString::new(format!(r#"["{}"]"#, "ab".repeat(16))).unwrap();
    assert_eq!(
        unsafe { yip_mobile_tunnel_lookup_peers(std::ptr::null_mut(), ids.as_ptr()) },
        -1
    );

    let rdv = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let config = format!(
        r#"{{"overlay_ipv6":"fd00:7969:70::58","route_mode":"mesh","mtu":1380,"network_id":"ffi-mesh","endpoint":"{}"}}"#,
        rdv.local_addr().unwrap()
    );
    let c_config = std::ffi::CString::new(config).unwrap();
    let handle = unsafe { yip_mobile_tunnel_create(c_config.as_ptr()) };
    assert!(!handle.is_null());

    assert_eq!(
        unsafe { yip_mobile_tunnel_lookup_peers(handle, std::ptr::null()) },
        -1
    );
    let bad_json = std::ffi::CString::new("{not json").unwrap();
    assert_eq!(
        unsafe { yip_mobile_tunnel_lookup_peers(handle, bad_json.as_ptr()) },
        -1
    );
    let ret = unsafe { yip_mobile_tunnel_lookup_peers(handle, ids.as_ptr()) };
    assert!(
        ret == 1 || ret == 0,
        "lookup returns the queued count: {ret}"
    );

    unsafe { yip_mobile_tunnel_destroy(handle) };
}

#[tokio::test]
async fn test_mobile_tunnel_engine_register_signed_and_peer_record_verification() {
    use ed25519_dalek::{Signer, SigningKey};
    use yip_core::mobile::rendezvous::{
        build_register_signed, decode, derive_node_id, encode, parse_signed_identity,
        RendezvousMessage,
    };
    use yip_membership::cert::cert_signing_body;
    use yip_membership::Cert;

    let encode_hex =
        |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect::<String>() };
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let ca_priv = [0x12u8; 32];
    let ca_pub = SigningKey::from_bytes(&ca_priv).verifying_key().to_bytes();
    let network_id = [0xAAu8; 16];

    let make_cert = |member_pub: [u8; 32], sign_priv: [u8; 32]| -> String {
        let sign_pub = SigningKey::from_bytes(&sign_priv)
            .verifying_key()
            .to_bytes();
        let mut cert = Cert {
            version: 1,
            member_pubkey: member_pub,
            member_sign_pubkey: sign_pub,
            network_id,
            not_before: now_secs - 60,
            not_after: now_secs + 3600,
            tags: Vec::new(),
            ca_sig: [0u8; 64],
        };
        let body = cert_signing_body(&cert);
        cert.ca_sig = SigningKey::from_bytes(&ca_priv).sign(&body).to_bytes();
        let mut out = Vec::new();
        cert.encode(&mut out);
        encode_hex(&out)
    };

    let local_pub = [0x21u8; 32];
    let local_sign_priv = [0x31u8; 32];
    let local_cert_hex = make_cert(local_pub, local_sign_priv);

    let peer_pub = [0x41u8; 32];
    let peer_sign_priv = [0x51u8; 32];
    let peer_cert_hex = make_cert(peer_pub, peer_sign_priv);
    let peer_identity = parse_signed_identity(
        &peer_cert_hex,
        &encode_hex(&peer_sign_priv),
        &encode_hex(&ca_pub),
    )
    .unwrap();

    let fake_rdv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rdv_addr = fake_rdv.local_addr().unwrap();

    let (channel, _controller) = MockPacketChannel::pair(32);
    let config = MobileConfig {
        overlay_ipv6: "fd00:7969:70::42".to_string(),
        route_mode: "mesh".to_string(),
        network_id: encode_hex(&network_id),
        endpoint: rdv_addr.to_string(),
        ca_public: encode_hex(&ca_pub),
        cert: local_cert_hex,
        member_sign_private: encode_hex(&local_sign_priv),
        ..Default::default()
    };

    let engine = MobileTunnelEngine::with_bind_addr_str(
        Box::new(channel),
        EgressProtector::default(),
        config,
        Vec::new(),
        "127.0.0.1:0",
    )
    .unwrap();
    let handle = engine.start();

    let mut buf = [0u8; 2048];
    let (n, client_addr) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        fake_rdv.recv_from(&mut buf),
    )
    .await
    .expect("timed out waiting for RegChallengeReq")
    .unwrap();
    assert!(matches!(
        decode(&buf[..n]),
        Some(RendezvousMessage::RegChallengeReq)
    ));
    let (relay_id, nonce) = ([0x61u8; 32], [0x62u8; 16]);
    let mut challenge = Vec::new();
    encode(
        &RendezvousMessage::RegChallenge {
            relay_id,
            transport: yip_rendezvous::REG_TRANSPORT_UDP,
            nonce,
        },
        &mut challenge,
    );
    // The second one was not asked for.
    fake_rdv.send_to(&challenge, client_addr).await.unwrap();
    fake_rdv.send_to(&challenge, client_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        fake_rdv.recv_from(&mut buf),
    )
    .await
    .expect("timed out waiting for RegisterSignedV2")
    .unwrap();
    match decode(&buf[..n]).expect("decode registration") {
        RendezvousMessage::RegisterSignedV2 {
            record,
            relay_id: r,
            transport,
            nonce: c,
            reg_sig,
        } => {
            assert_eq!(record.node_id, derive_node_id(&local_pub));
            assert!(record.seq > 0);
            assert_eq!((r, c), (relay_id, nonce));
            assert!(yip_rendezvous::verify_reg_v2(
                &record.cert.member_sign_pubkey,
                &relay_id,
                transport,
                &nonce,
                &record.node_id,
                record.seq,
                &reg_sig,
            ));
        }
        other => panic!("expected RegisterSignedV2, got {other:?}"),
    }
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(200),
            fake_rdv.recv_from(&mut buf)
        )
        .await
        .is_err(),
        "one answer per challenge asked for"
    );

    // Unsigned PeerInfo (record: None) must be rejected when ca_public is configured
    let rogue_addr: std::net::SocketAddr = "203.0.113.99:5555".parse().unwrap();
    let mut unsigned_info = Vec::new();
    encode(
        &RendezvousMessage::PeerInfo {
            node: peer_identity.node_id,
            reflexive: rogue_addr,
            record: None,
        },
        &mut unsigned_info,
    );
    fake_rdv.send_to(&unsigned_info, client_addr).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let mut peer_prefix = [0u8; 8];
    peer_prefix.copy_from_slice(&peer_identity.node_id[..8]);
    assert!(handle.peer_endpoint(&peer_prefix).is_none());

    // A handshake from a member not known yet: the relay is asked about it, once.
    let mut relayed = Vec::new();
    encode(
        &RendezvousMessage::RelayDeliver {
            src: peer_identity.node_id,
            payload: vec![0u8; 64],
        },
        &mut relayed,
    );
    fake_rdv.send_to(&relayed, client_addr).await.unwrap();
    fake_rdv.send_to(&relayed, client_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        fake_rdv.recv_from(&mut buf),
    )
    .await
    .expect("timed out waiting for Lookup")
    .unwrap();
    assert!(matches!(
        decode(&buf[..n]),
        Some(RendezvousMessage::Lookup { node }) if node == peer_identity.node_id
    ));
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(200),
            fake_rdv.recv_from(&mut buf)
        )
        .await
        .is_err(),
        "asked once"
    );
    assert!(handle.peer_endpoint(&peer_prefix).is_none());

    // Valid signed PeerInfo must be accepted
    let valid_addr: std::net::SocketAddr = "198.51.100.77:4444".parse().unwrap();
    let peer_reg = build_register_signed(
        &peer_identity,
        vec![valid_addr],
        now_secs * 1000,
        &relay_id,
        &nonce,
    );
    let peer_record = match peer_reg {
        RendezvousMessage::RegisterSignedV2 { record, .. } => *record,
        _ => unreachable!(),
    };
    // The same record under another node id comes first and is not taken.
    let other_node = [0x99u8; 16];
    let mut other_info = Vec::new();
    encode(
        &RendezvousMessage::PeerInfo {
            node: other_node,
            reflexive: valid_addr,
            record: Some(peer_record.clone()),
        },
        &mut other_info,
    );
    fake_rdv.send_to(&other_info, client_addr).await.unwrap();
    let mut signed_info = Vec::new();
    encode(
        &RendezvousMessage::PeerInfo {
            node: peer_identity.node_id,
            reflexive: valid_addr,
            record: Some(peer_record),
        },
        &mut signed_info,
    );
    fake_rdv.send_to(&signed_info, client_addr).await.unwrap();

    let mut discovered = None;
    for _ in 0..20 {
        if let Some(ep) = handle.peer_endpoint(&peer_prefix) {
            discovered = Some(ep);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(discovered, Some(valid_addr));
    assert!(handle.peer_endpoint(&[0x99; 8]).is_none());
    assert_eq!(
        handle.stats().peer_routes,
        [format!("{}/128", yip_membership::node_addr(&peer_pub))]
    );

    // The controller removes the member: neither its record nor its handshake
    // brings it back.
    let delta = |upsert_peers, remove_peers| yip_proto::ctrl::NetmapDelta {
        dns: None,
        rev: 1,
        full_snapshot: false,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers,
        remove_peers,
        keepalive: false,
        relays: None,
    };
    let known = |want: bool| {
        let handle = handle.clone();
        async move {
            for _ in 0..100 {
                if handle.peer_endpoint(&peer_prefix).is_some() == want {
                    return true;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            false
        }
    };
    handle.apply_netmap_delta(delta(Vec::new(), vec![encode_hex(&peer_pub)]));
    assert!(known(false).await);
    fake_rdv.send_to(&signed_info, client_addr).await.unwrap();
    fake_rdv.send_to(&relayed, client_addr).await.unwrap();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(300),
            fake_rdv.recv_from(&mut buf)
        )
        .await
        .is_err(),
        "the relay is not asked about a removed member"
    );
    assert!(handle.peer_endpoint(&peer_prefix).is_none());

    // Listed again, it is back.
    let listed = yip_proto::ctrl::CtrlPeer {
        node_id: String::new(),
        public_key: encode_hex(&peer_pub),
        sign_pubkey: "00".repeat(32),
        pq_public_key: None,
        name: None,
        ipv4: None,
        ipv6: String::new(),
        routes_v4: Vec::new(),
        routes_v6: Vec::new(),
        endpoint: Some(valid_addr.to_string()),
        cert_hex: Some(peer_cert_hex.clone()),
        online: true,
    };
    handle.apply_netmap_delta(delta(vec![listed.clone()], Vec::new()));
    assert!(known(true).await);

    // A snapshot that lists it without a certificate keeps it.
    let snapshot = |peers| yip_proto::ctrl::NetmapDelta {
        full_snapshot: true,
        ..delta(peers, Vec::new())
    };
    let uncertified = yip_proto::ctrl::CtrlPeer {
        cert_hex: None,
        ..listed
    };
    handle.apply_netmap_delta(snapshot(vec![uncertified.clone()]));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(handle.peer_endpoint(&peer_prefix).is_some());

    // One without it removes it, and its record does not bring it back.
    handle.apply_netmap_delta(snapshot(Vec::new()));
    assert!(known(false).await);
    fake_rdv.send_to(&signed_info, client_addr).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(handle.peer_endpoint(&peer_prefix).is_none());

    // Listed without a certificate, it comes back with its own record.
    handle.apply_netmap_delta(delta(vec![uncertified], Vec::new()));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(handle.peer_endpoint(&peer_prefix).is_none());
    fake_rdv.send_to(&signed_info, client_addr).await.unwrap();
    assert!(known(true).await);

    handle.stop();
}

#[tokio::test]
async fn test_mobile_tunnel_engine_wire_session_and_blind_relay() {
    use yip_core::mobile::rendezvous::{decode, encode, RendezvousMessage};
    use yip_core::mobile::session::{PqNoiseResponderKeys, YipWireSession};
    use yip_crypto::{generate_keypair, generate_pq_keypair_for_algo, PqKemAlgorithm};

    let init_kp = generate_keypair();
    let resp_kp = generate_keypair();
    let (pq_ek, pq_dk) = generate_pq_keypair_for_algo(PqKemAlgorithm::MlKem768);
    let psk = [0x33u8; 32];

    let (initiator_ws, mut responder_ws) = YipWireSession::establish_pqnoise_pair(
        PqKemAlgorithm::MlKem768,
        &init_kp.private,
        PqNoiseResponderKeys {
            static_priv: &resp_kp.private,
            static_pub: &resp_kp.public,
            pq_ek: pq_ek.as_bytes(),
            pq_dk: &pq_dk.to_bytes(),
        },
        &psk,
        0xCAFE_BABE_1234_5678,
    )
    .expect("establish PQNoise wire session");

    let fake_rdv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rdv_addr = fake_rdv.local_addr().unwrap();

    let (channel, mut controller) = MockPacketChannel::pair(32);
    let config = MobileConfig {
        overlay_ipv6: "fd00:7969:70::77".to_string(),
        route_mode: "mesh".to_string(),
        network_id: "relay-mesh".to_string(),
        endpoint: rdv_addr.to_string(),
        ..Default::default()
    };

    let engine = MobileTunnelEngine::with_bind_addr_str(
        Box::new(channel),
        EgressProtector::default(),
        config,
        Vec::new(),
        "127.0.0.1:0",
    )
    .unwrap();
    let handle = engine.start();

    let mut buf = [0u8; 2048];
    let (n, client_addr) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        fake_rdv.recv_from(&mut buf),
    )
    .await
    .expect("timed out waiting for Register")
    .unwrap();
    assert!(matches!(
        decode(&buf[..n]),
        Some(RendezvousMessage::Register { .. })
    ));

    // Simulate an inbound RelayDeliver from a remote peer whose direct endpoint is unknown (0.0.0.0:0)
    let remote_node: [u8; 16] = [0x88u8; 16];
    let mut remote_prefix = [0u8; 8];
    remote_prefix.copy_from_slice(&remote_node[..8]);
    handle.attach_wire_session(remote_prefix, initiator_ws);
    handle.lookup_peers(vec![remote_node]);
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        fake_rdv.recv_from(&mut buf),
    )
    .await
    .expect("timed out waiting for Lookup")
    .unwrap();
    assert_eq!(
        decode(&buf[..n]),
        Some(RendezvousMessage::Lookup { node: remote_node })
    );

    // A bare frame begins with a random byte: not one of a handshake packet.
    let sealed_inbound = std::iter::repeat_with(|| {
        responder_ws
            .seal_frame(b"\x60\x00\x00\x00relay-hello")
            .unwrap()
    })
    .find(|frame| frame[0] > 11)
    .unwrap();
    let mut deliver_buf = Vec::new();
    encode(
        &RendezvousMessage::RelayDeliver {
            src: remote_node,
            payload: sealed_inbound,
        },
        &mut deliver_buf,
    );
    fake_rdv.send_to(&deliver_buf, client_addr).await.unwrap();

    let mut tun_out = [0u8; 256];
    let tun_n = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        controller.recv_outbound(),
    )
    .await
    .expect("timed out waiting for relayed inbound packet")
    .unwrap();
    assert_eq!(tun_n, b"\x60\x00\x00\x00relay-hello");

    // Verify stats reflect PQNoise_IKpsk2 + ML-KEM-768 state
    let stats = handle.stats();
    let peer_summary = stats
        .peers
        .iter()
        .find(|p| p.id == "8888888888888888")
        .expect("relayed peer in stats");
    assert_eq!(peer_summary.pq_kyber_state, "PQNoise_IKpsk2 + ML-KEM-768");

    // Send an outbound packet through TUN -> should be sealed with YipWireSession and sent via RelaySend
    controller
        .send_inbound(b"\x60\x00\x00\x00relay-reply")
        .await
        .unwrap();
    let (rn, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        fake_rdv.recv_from(&mut buf),
    )
    .await
    .expect("timed out waiting for RelaySend")
    .unwrap();
    match decode(&buf[..rn]).expect("decode RelaySend") {
        RendezvousMessage::RelaySend { dst, payload, .. } => {
            assert_eq!(dst, remote_node);
            let decrypted = responder_ws.open_frame(&payload).unwrap();
            assert_eq!(decrypted, b"\x60\x00\x00\x00relay-reply");
        }
        other => panic!("expected RelaySend, got {other:?}"),
    }
    let _ = &mut tun_out;

    handle.stop();
}

#[tokio::test]
async fn test_signed_mesh_fail_closed_peer_info_punch_hint_and_relay_deliver() {
    use ed25519_dalek::{Signer, SigningKey};
    use yip_core::ipc::IpcClient;
    use yip_core::mnemonic::MnemonicBackupStatus;
    use yip_core::mobile::rendezvous::{decode, encode, RendezvousMessage};
    use yip_core::profile::{Profile, ProfileStore, RouteMode};
    use yip_membership::cert::{cert_signing_body, Cert};

    // Exercise IpcClient::default() + ProfileStore update helpers
    let _ipc_default = IpcClient::default();
    let mut store = ProfileStore::new(std::env::temp_dir().join("yip-test-97-cov.json"));
    let profile = Profile::new(
        "SignedMesh".into(),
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
    assert!(store
        .update_mnemonic_backup_status(&pid, status.clone())
        .is_ok());
    assert!(store
        .update_mnemonic_backup_status("missing", status)
        .is_err());
    assert!(store.update_crypto_workers(&pid, 2).is_ok());
    assert!(store.update_crypto_workers("missing", 2).is_err());

    // Build a signed member cert (with NO ca_public configured -> must fail closed on PeerInfo)
    let ca_priv = [0x11u8; 32];
    let member_sign_priv = [0x22u8; 32];
    let member_sign_pub = SigningKey::from_bytes(&member_sign_priv)
        .verifying_key()
        .to_bytes();
    let network_id = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    let mut cert = Cert {
        version: 1,
        network_id,
        member_pubkey: [0x33u8; 32],
        member_sign_pubkey: member_sign_pub,
        tags: Vec::new(),
        not_before: 0,
        not_after: u64::MAX / 2,
        ca_sig: [0u8; 64],
    };
    let body = cert_signing_body(&cert);
    cert.ca_sig = SigningKey::from_bytes(&ca_priv).sign(&body).to_bytes();
    let mut cert_bytes = Vec::new();
    cert.encode(&mut cert_bytes);
    let to_hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();

    let fake_rdv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rdv_addr = fake_rdv.local_addr().unwrap();

    let (channel, _ctrl) = MockPacketChannel::pair(16);
    let config = MobileConfig {
        network_id: to_hex(&network_id),
        endpoint: rdv_addr.to_string(),
        cert: to_hex(&cert_bytes),
        member_sign_private: to_hex(&member_sign_priv),
        ca_public: String::new(), // empty ca_public -> fail closed (#83)
        keepalive_interval_secs: 0,
        ..MobileConfig::default()
    };

    let engine = MobileTunnelEngine::new(
        Box::new(channel),
        EgressProtector::new(None),
        config,
        Vec::new(),
    )
    .expect("create signed engine");
    let handle = engine.start();

    let mut buf = [0u8; 2048];
    let (n, client_addr) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        fake_rdv.recv_from(&mut buf),
    )
    .await
    .expect("timeout waiting for RegChallengeReq")
    .unwrap();
    assert!(matches!(
        decode(&buf[..n]),
        Some(RendezvousMessage::RegChallengeReq)
    ));

    let unknown_node = [0x99u8; 16];
    let peer_addr: std::net::SocketAddr = "198.51.100.77:5555".parse().unwrap();

    // 1. PeerInfo with empty ca_public -> must fail closed and NOT add peer.
    let mut msg_buf = Vec::new();
    encode(
        &RendezvousMessage::PeerInfo {
            node: unknown_node,
            reflexive: peer_addr,
            record: None,
        },
        &mut msg_buf,
    );
    fake_rdv.send_to(&msg_buf, client_addr).await.unwrap();

    // 2. PunchHint for unknown peer in CA-backed mesh -> must be ignored.
    msg_buf.clear();
    encode(
        &RendezvousMessage::PunchHint {
            node: unknown_node,
            reflexive: peer_addr,
        },
        &mut msg_buf,
    );
    fake_rdv.send_to(&msg_buf, client_addr).await.unwrap();

    // 3. RelayDeliver from unknown peer in CA-backed mesh -> must be ignored.
    msg_buf.clear();
    encode(
        &RendezvousMessage::RelayDeliver {
            src: unknown_node,
            payload: vec![0u8; 16],
        },
        &mut msg_buf,
    );
    fake_rdv.send_to(&msg_buf, client_addr).await.unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    assert!(
        !handle
            .stats()
            .peers
            .iter()
            .any(|p| p.id == "9999999999999999" || p.endpoint == peer_addr.to_string()),
        "unverified PeerInfo, PunchHint, and RelayDeliver must not add peers in CA-backed mesh"
    );

    handle.stop();
}

#[tokio::test]
async fn test_two_mobile_engines_complete_direct_pqnoise_ik_handshake_and_exchange_data() {
    use yip_core::mobile::engine::PQ_STATE_PQNOISE;
    use yip_proto::ctrl::{CtrlPeer, NetmapDelta};

    let to_hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();

    let (ch_a, mut ctrl_a) = MockPacketChannel::pair(16);
    let (ch_b, mut ctrl_b) = MockPacketChannel::pair(16);

    let engine_a = MobileTunnelEngine::with_bind_addr_str(
        Box::new(ch_a),
        EgressProtector::new(None),
        MobileConfig {
            network_id: "0123456789abcdef0123456789abcdef".into(),
            keepalive_interval_secs: 0,
            ..MobileConfig::default()
        },
        Vec::new(),
        "127.0.0.1:0",
    )
    .expect("create engine A");
    let addr_a = engine_a.local_addr().unwrap();

    let engine_b = MobileTunnelEngine::with_bind_addr_str(
        Box::new(ch_b),
        EgressProtector::new(None),
        MobileConfig {
            network_id: "0123456789abcdef0123456789abcdef".into(),
            keepalive_interval_secs: 0,
            ..MobileConfig::default()
        },
        Vec::new(),
        "127.0.0.1:0",
    )
    .expect("create engine B");
    let addr_b = engine_b.local_addr().unwrap();

    let handle_a = engine_a.start();
    let handle_b = engine_b.start();

    // Teach A about B and B about A (pre-session static-key allowlist in non-CA mode).
    handle_a.apply_netmap_delta(NetmapDelta {
        dns: None,
        rev: 1,
        full_snapshot: true,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: vec![CtrlPeer {
            node_id: "node-b".into(),
            public_key: to_hex(&handle_b.local_public_key()),
            sign_pubkey: "00".repeat(32),
            pq_public_key: Some(to_hex(handle_b.local_pq_ek())),
            name: Some("node-b".into()),
            ipv4: None,
            ipv6: "fd00::2/128".into(),
            routes_v4: Vec::new(),
            routes_v6: Vec::new(),
            endpoint: Some(addr_b.to_string()),
            cert_hex: None,
            online: true,
        }],
        remove_peers: Vec::new(),
        keepalive: false,
        relays: None,
    });
    handle_b.apply_netmap_delta(NetmapDelta {
        dns: None,
        rev: 1,
        full_snapshot: true,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: vec![CtrlPeer {
            node_id: "node-a".into(),
            public_key: to_hex(&handle_a.local_public_key()),
            sign_pubkey: "00".repeat(32),
            pq_public_key: Some(to_hex(handle_a.local_pq_ek())),
            name: Some("node-a".into()),
            ipv4: None,
            ipv6: "fd00::1/128".into(),
            routes_v4: Vec::new(),
            routes_v6: Vec::new(),
            endpoint: Some(addr_a.to_string()),
            cert_hex: None,
            online: true,
        }],
        remove_peers: Vec::new(),
        keepalive: false,
        relays: None,
    });
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    // 1. Regression check (#1): legacy PacketHeader MAC'd with all-zero [0u8; 32] key must be rejected!
    let attacker_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let forged_hdr = PacketHeader {
        packet_type: PACKET_TYPE_DATA,
        flags: 0,
        epoch: 1,
        nonce: 1,
        sender_id: [0u8; 8],
        payload_len: 12,
    };
    let forged_zero_pkt = encode_packet(&[0u8; 32], &forged_hdr, b"forged-injct");
    attacker_sock
        .send_to(&forged_zero_pkt, addr_b)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(80), ctrl_b.recv_outbound())
            .await
            .is_err(),
        "legacy packet MAC'd with all-zero key must never be injected into TUN"
    );

    // 2. Regression check (#5): malformed CA config must fail closed at engine creation.
    let (bad_ch, _bad_ctrl) = MockPacketChannel::pair(4);
    assert!(
        MobileTunnelEngine::with_bind_addr_str(
            Box::new(bad_ch),
            EgressProtector::new(None),
            MobileConfig {
                network_id: "0123456789abcdef0123456789abcdef".into(),
                ca_public: "not-valid-hex".into(),
                ..MobileConfig::default()
            },
            Vec::new(),
            "127.0.0.1:0",
        )
        .is_err(),
        "malformed CA config must fail closed instead of silently disabling cert checks"
    );

    // 3. Regression check (#6): off-path bogus HandshakeResp must not abort A's handshake.
    attacker_sock.send_to(&[1u8, 0u8], addr_a).await.unwrap();

    // First outbound packet on A targeting B (fd00::2) triggers real over-the-wire PQNoise IK HandshakeInit -> B responds with HandshakeResp.
    let mut trigger_pkt = vec![0u8; 48];
    trigger_pkt[0] = 0x60;
    trigger_pkt[24] = 0xfd;
    trigger_pkt[39] = 0x02;
    ctrl_a.send_inbound(&trigger_pkt).await.unwrap();

    // Wait for both A and B to reach PQNoise_IK + ML-KEM-768 established state.
    let mut established = false;
    for _ in 0..30 {
        let a_ok = handle_a
            .stats()
            .peers
            .iter()
            .any(|p| p.pq_kyber_state == PQ_STATE_PQNOISE);
        let b_ok = handle_b
            .stats()
            .peers
            .iter()
            .any(|p| p.pq_kyber_state == PQ_STATE_PQNOISE);
        if a_ok && b_ok {
            established = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        established,
        "both engines must complete real over-the-wire PQNoise IK handshake (A={:?}, B={:?}, addr_a={addr_a})",
        handle_a.stats().peers,
        handle_b.stats().peers,
    );

    // Now exchange bidirectional encrypted IPv6 data packets over the established yipd-framed PQNoise session!
    let mut msg_a_to_b = vec![0u8; 40];
    msg_a_to_b[0] = 0x60;
    msg_a_to_b[8] = 0xfd;
    msg_a_to_b[23] = 0x01;
    msg_a_to_b[24] = 0xfd;
    msg_a_to_b[39] = 0x02;
    msg_a_to_b.extend_from_slice(b"hello-from-A-over-pqnoise-ik");
    ctrl_a.send_inbound(&msg_a_to_b).await.unwrap();
    let recv_at_b = tokio::time::timeout(std::time::Duration::from_secs(2), ctrl_b.recv_outbound())
        .await
        .expect("timeout waiting for A->B PQNoise data")
        .expect("A->B payload");
    assert_eq!(recv_at_b, msg_a_to_b);

    let mut msg_b_to_a = vec![0u8; 40];
    msg_b_to_a[0] = 0x60;
    msg_b_to_a[8] = 0xfd;
    msg_b_to_a[23] = 0x02;
    msg_b_to_a[24] = 0xfd;
    msg_b_to_a[39] = 0x01;
    msg_b_to_a.extend_from_slice(b"reply-from-B-over-pqnoise-ik");
    ctrl_b.send_inbound(&msg_b_to_a).await.unwrap();
    let recv_at_a = tokio::time::timeout(std::time::Duration::from_secs(2), ctrl_a.recv_outbound())
        .await
        .expect("timeout waiting for B->A PQNoise data")
        .expect("B->A payload");
    assert_eq!(recv_at_a, msg_b_to_a);

    handle_a.stop();
    handle_b.stop();
}

#[tokio::test]
async fn test_relayed_pqnoise_ik_handshake_over_relay_deliver_and_ca_cert_check() {
    use ed25519_dalek::{Signer, SigningKey};
    use yip_core::mobile::engine::PQ_STATE_PQNOISE;
    use yip_core::mobile::handshake::WireHandshake;
    use yip_core::mobile::rendezvous::{decode, encode, RendezvousMessage};
    use yip_membership::cert::{cert_signing_body, Cert};
    use yip_proto::ctrl::{CtrlPeer, NetmapDelta};

    let to_hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let ca_priv = [0x44u8; 32];
    let ca_pub = SigningKey::from_bytes(&ca_priv).verifying_key().to_bytes();
    let net_bytes = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    let sign_cert = |member_pub: [u8; 32], sign_pub: [u8; 32]| -> Vec<u8> {
        let mut c = Cert {
            version: 1,
            network_id: net_bytes,
            member_pubkey: member_pub,
            member_sign_pubkey: sign_pub,
            tags: Vec::new(),
            not_before: 0,
            not_after: u64::MAX / 2,
            ca_sig: [0u8; 64],
        };
        let body = cert_signing_body(&c);
        c.ca_sig = SigningKey::from_bytes(&ca_priv).sign(&body).to_bytes();
        let mut out = Vec::new();
        c.encode(&mut out);
        out
    };

    let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();

    let local_kp = yip_crypto::generate_keypair();
    let local_sign_priv = [0x55u8; 32];
    let local_sign_pub = SigningKey::from_bytes(&local_sign_priv)
        .verifying_key()
        .to_bytes();
    let local_cert = sign_cert(local_kp.public, local_sign_pub);

    let (ch, mut ctrl) = MockPacketChannel::pair(16);
    let engine = MobileTunnelEngine::with_bind_addr_str(
        Box::new(ch),
        EgressProtector::new(None),
        MobileConfig {
            network_id: to_hex(&net_bytes),
            endpoint: relay_addr.to_string(),
            local_private: to_hex(&local_kp.private),
            local_public: to_hex(&local_kp.public),
            cert: to_hex(&local_cert),
            member_sign_private: to_hex(&local_sign_priv),
            ca_public: to_hex(&ca_pub),
            keepalive_interval_secs: 0,
            ..MobileConfig::default()
        },
        Vec::new(),
        "127.0.0.1:0",
    )
    .expect("create CA-backed engine");
    let handle = engine.start();

    let mut rbuf = [0u8; 4096];
    let (_, client_addr) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        relay.recv_from(&mut rbuf),
    )
    .await
    .expect("register timeout")
    .unwrap();

    // Add remote peer via NetmapDelta with valid CA cert (port 0 -> relay-only).
    let remote_kp = yip_crypto::generate_keypair();
    let remote_sign_pub = [0x66u8; 32];
    let remote_cert = sign_cert(remote_kp.public, remote_sign_pub);
    let remote_node = yip_membership::node_id(&remote_kp.public);
    handle.apply_netmap_delta(NetmapDelta {
        dns: None,
        rev: 1,
        full_snapshot: true,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: vec![CtrlPeer {
            node_id: "remote".into(),
            public_key: to_hex(&remote_kp.public),
            sign_pubkey: to_hex(&remote_sign_pub),
            pq_public_key: None,
            name: Some("remote".into()),
            ipv4: None,
            ipv6: "fd00::99/128".into(),
            routes_v4: Vec::new(),
            routes_v6: Vec::new(),
            endpoint: None,
            cert_hex: Some(to_hex(&remote_cert)),
            online: true,
        }],
        remove_peers: Vec::new(),
        keepalive: false,
        relays: None,
    });
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    // Drain the Lookup packet emitted by apply_netmap_delta before testing RelayDeliver.
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        relay.recv_from(&mut rbuf),
    )
    .await;

    // 1. Forged HandshakeInit (empty cert in CA-backed mesh) via RelayDeliver must be rejected!
    let (_bad_pending, bad_init_dgs) = WireHandshake::start_initiator(
        &remote_kp.private,
        &handle.local_public_key(),
        handle.local_pq_ek(),
        b"", // missing cert -> fail closed!
        1,
    )
    .unwrap();
    let mut deliver_buf = Vec::new();
    encode(
        &RendezvousMessage::RelayDeliver {
            src: remote_node,
            payload: bad_init_dgs[0].clone(),
        },
        &mut deliver_buf,
    );
    relay.send_to(&deliver_buf, client_addr).await.unwrap();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(120),
            relay.recv_from(&mut rbuf)
        )
        .await
        .is_err(),
        "forged/uncertified HandshakeInit must not receive a HandshakeResp"
    );

    // 2. Valid HandshakeInit with CA-signed remote_cert via RelayDeliver -> engine replies with HandshakeResp via RelaySend!
    let (remote_pending, good_init_dgs) = WireHandshake::start_initiator(
        &remote_kp.private,
        &handle.local_public_key(),
        handle.local_pq_ek(),
        &remote_cert,
        2,
    )
    .unwrap();
    deliver_buf.clear();
    encode(
        &RendezvousMessage::RelayDeliver {
            src: remote_node,
            payload: good_init_dgs[0].clone(),
        },
        &mut deliver_buf,
    );
    relay.send_to(&deliver_buf, client_addr).await.unwrap();

    let (rn, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        relay.recv_from(&mut rbuf),
    )
    .await
    .expect("timeout waiting for relayed HandshakeResp")
    .unwrap();
    let resp_payload = match decode(&rbuf[..rn]).expect("decode RelaySend") {
        RendezvousMessage::RelaySend { dst, payload, .. } => {
            assert_eq!(dst, remote_node);
            payload
        }
        other => panic!("expected RelaySend(HandshakeResp), got {other:?}"),
    };
    let (mut remote_sess, engine_cert_reply) = remote_pending
        .complete_initiator(&resp_payload)
        .expect("remote completes relayed handshake");
    assert_eq!(engine_cert_reply, local_cert);

    // Verify engine stats show PQNoise_IK + ML-KEM-768 and relayed data decrypts cleanly!
    assert!(handle
        .stats()
        .peers
        .iter()
        .any(|p| p.pq_kyber_state == PQ_STATE_PQNOISE));
    let sealed = remote_sess
        .seal_yipd_data(b"\x60\x00\x00\x00relayed-ca-pqnoise")
        .unwrap();
    deliver_buf.clear();
    encode(
        &RendezvousMessage::RelayDeliver {
            src: remote_node,
            payload: sealed,
        },
        &mut deliver_buf,
    );
    relay.send_to(&deliver_buf, client_addr).await.unwrap();
    let delivered = tokio::time::timeout(std::time::Duration::from_secs(2), ctrl.recv_outbound())
        .await
        .expect("timeout waiting for relayed PQNoise data")
        .unwrap();
    assert_eq!(delivered, b"\x60\x00\x00\x00relayed-ca-pqnoise");

    // 3. The same Init again (its answer may have been lost) gets the same answer: no
    // second session, and nothing new for whoever replays it.
    let peers_before = handle.stats().peers;
    deliver_buf.clear();
    encode(
        &RendezvousMessage::RelayDeliver {
            src: remote_node,
            payload: good_init_dgs[0].clone(),
        },
        &mut deliver_buf,
    );
    relay.send_to(&deliver_buf, client_addr).await.unwrap();
    let (rn, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        relay.recv_from(&mut rbuf),
    )
    .await
    .expect("timeout waiting for the repeated HandshakeResp")
    .unwrap();
    match decode(&rbuf[..rn]).expect("decode RelaySend") {
        RendezvousMessage::RelaySend { dst, payload, .. } => {
            assert_eq!(dst, remote_node);
            assert_eq!(payload, resp_payload, "a repeated Init got a new answer");
        }
        other => panic!("expected the same HandshakeResp, got {other:?}"),
    }
    assert_eq!(handle.stats().peers.len(), peers_before.len());
    // The session it had goes on.
    let sealed = remote_sess
        .seal_yipd_data(b"\x60\x00\x00\x00after-the-replay")
        .unwrap();
    deliver_buf.clear();
    encode(
        &RendezvousMessage::RelayDeliver {
            src: remote_node,
            payload: sealed,
        },
        &mut deliver_buf,
    );
    relay.send_to(&deliver_buf, client_addr).await.unwrap();
    let delivered = tokio::time::timeout(std::time::Duration::from_secs(2), ctrl.recv_outbound())
        .await
        .expect("timeout waiting for data after the replay")
        .unwrap();
    assert_eq!(delivered, b"\x60\x00\x00\x00after-the-replay");

    // 4. A new Init is answered, but its session takes over only once the peer
    // uses it.
    let (pending, init_dgs) = WireHandshake::start_initiator(
        &remote_kp.private,
        &handle.local_public_key(),
        handle.local_pq_ek(),
        &remote_cert,
        3,
    )
    .unwrap();
    let deliver = |payload: Vec<u8>| {
        let mut buf = Vec::new();
        encode(
            &RendezvousMessage::RelayDeliver {
                src: remote_node,
                payload,
            },
            &mut buf,
        );
        buf
    };
    // The next message of the phone to the peer, past what it asks the relay.
    async fn next_to_peer(relay: &tokio::net::UdpSocket) -> Vec<u8> {
        let mut buf = [0u8; 4096];
        loop {
            let (n, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), relay.recv_from(&mut buf))
                    .await
                    .expect("timeout waiting for the phone")
                    .unwrap();
            if let Some(RendezvousMessage::RelaySend { payload, .. }) = decode(&buf[..n]) {
                return payload;
            }
        }
    }
    for dg in &init_dgs {
        relay
            .send_to(&deliver(dg.clone()), client_addr)
            .await
            .unwrap();
    }
    let mut resp = next_to_peer(&relay).await;
    while resp[0] != 1 {
        resp = next_to_peer(&relay).await; // an empty answer to the data above
    }
    let (mut newer, _) = pending.complete_initiator(&resp).unwrap();
    // An IPv6 packet to the peer's address, for it to have a route.
    let mut to_peer = vec![0u8; 48];
    to_peer[0] = 0x60;
    to_peer[5] = 8;
    to_peer[24..40].copy_from_slice(&"fd00::99".parse::<std::net::Ipv6Addr>().unwrap().octets());
    ctrl.send_inbound(&to_peer).await.unwrap();
    let mut dg = next_to_peer(&relay).await;
    while remote_sess
        .open_yipd(&dg)
        .is_ok_and(|i| i == yip_core::mobile::session::Inbound::Packet(Vec::new()))
    {
        dg = next_to_peer(&relay).await;
    }
    assert!(
        newer.open_yipd(&dg).is_err(),
        "moved before the peer used it"
    );
    let used = newer
        .seal_yipd_data(b"\x60\x00\x00\x00first-on-it")
        .unwrap();
    relay.send_to(&deliver(used), client_addr).await.unwrap();
    let delivered = tokio::time::timeout(std::time::Duration::from_secs(2), ctrl.recv_outbound())
        .await
        .expect("timeout waiting for data on the new session")
        .unwrap();
    assert_eq!(delivered, b"\x60\x00\x00\x00first-on-it");
    ctrl.send_inbound(&to_peer).await.unwrap();
    let dg = next_to_peer(&relay).await;
    assert!(newer.open_yipd(&dg).is_ok(), "stayed on the old session");

    handle.stop();
}

#[tokio::test]
async fn test_ipv6_underlay_netmap_lpm_routing_and_split_tunnel_filtering() {
    use yip_core::mobile::rendezvous::{decode, RendezvousMessage};
    use yip_proto::ctrl::{CtrlPeer, NetmapDelta};

    let to_hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();

    // 1. Dual-stack IPv6+IPv4 underlay: engine binds [::]:0 (IPV6_V6ONLY=0) and
    // communicates with BOTH an IPv6 relay ([::1]) AND an IPv4 peer (127.0.0.1) on one socket!
    if let Ok(v6_relay) = tokio::net::UdpSocket::bind("[::1]:0").await {
        let v6_relay_addr = v6_relay.local_addr().unwrap();
        let v4_peer_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v4_peer_addr = v4_peer_sock.local_addr().unwrap();
        let (ch_v6, ctrl_v6) = MockPacketChannel::pair(8);
        let v6_engine = MobileTunnelEngine::new(
            Box::new(ch_v6),
            EgressProtector::new(None),
            MobileConfig {
                network_id: "0123456789abcdef0123456789abcdef".into(),
                endpoint: v6_relay_addr.to_string(),
                keepalive_interval_secs: 0,
                ..MobileConfig::default()
            },
            Vec::new(),
        )
        .expect("engine binds dual-stack IPv6 underlay");
        assert!(v6_engine.local_addr().unwrap().is_ipv6());
        let v6_handle = v6_engine.start();
        let mut rbuf = [0u8; 4096];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            v6_relay.recv_from(&mut rbuf),
        )
        .await
        .expect("IPv6 relay must receive Register")
        .unwrap();
        assert!(matches!(
            decode(&rbuf[..n]),
            Some(RendezvousMessage::Register { .. })
        ));
        let v4_kp = yip_crypto::generate_keypair();
        let (v4_ek, _) =
            yip_crypto::derive_pq_keypair(&v4_kp.private, yip_crypto::PqKemAlgorithm::MlKem768);
        v6_handle.apply_netmap_delta(NetmapDelta {
            dns: None,
            rev: 1,
            full_snapshot: true,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: vec![CtrlPeer {
                node_id: "v4-peer".into(),
                public_key: to_hex(&v4_kp.public),
                sign_pubkey: "00".repeat(32),
                pq_public_key: Some(to_hex(v4_ek.as_bytes())),
                name: Some("v4-peer".into()),
                ipv4: Some("100.64.0.99/32".into()),
                ipv6: "fd00::99/128".into(),
                routes_v4: vec![],
                routes_v6: vec![],
                endpoint: Some(v4_peer_addr.to_string()),
                cert_hex: None,
                online: true,
            }],
            remove_peers: vec![],
            keepalive: false,
            relays: None,
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // Unmatched destination must be dropped (never leaked to v4-peer)!
        let mut unrouted = vec![0u8; 28];
        unrouted[0] = 0x45;
        unrouted[16..20].copy_from_slice(&[192, 168, 99, 1]);
        ctrl_v6.send_inbound(&unrouted).await.unwrap();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(80),
                v4_peer_sock.recv_from(&mut rbuf),
            )
            .await
            .is_err(),
            "unmatched destination in active netmap must not leak to another peer"
        );
        // Matched destination reaches IPv4 peer over dual-stack [::]:0 socket!
        let mut v4_pkt = vec![0u8; 28];
        v4_pkt[0] = 0x45;
        v4_pkt[16..20].copy_from_slice(&[100, 64, 0, 99]);
        ctrl_v6.send_inbound(&v4_pkt).await.unwrap();
        let (nv4, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            v4_peer_sock.recv_from(&mut rbuf),
        )
        .await
        .expect("dual-stack [::]:0 socket must reach IPv4 peer via IPv4-mapped IPv6")
        .unwrap();
        assert_eq!(rbuf[0], 0);
        assert!(nv4 > 1000);
        v6_handle.stop();
    }

    // 2. Netmap LPM routing + real SplitTunnel CIDR filtering across two peers.
    let sock_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let (ch, ctrl) = MockPacketChannel::pair(16);
    let engine = MobileTunnelEngine::with_bind_addr_str(
        Box::new(ch),
        EgressProtector::new(None),
        MobileConfig {
            network_id: "0123456789abcdef0123456789abcdef".into(),
            route_mode: "SplitTunnel".into(),
            split_include_cidrs: vec!["10.0.0.0/8".into()],
            split_exclude_cidrs: vec!["10.0.0.1/32".into()],
            keepalive_interval_secs: 0,
            ..MobileConfig::default()
        },
        Vec::new(),
        "127.0.0.1:0",
    )
    .expect("create split-tunnel engine");
    let handle = engine.start();

    let kp_a = yip_crypto::generate_keypair();
    let kp_b = yip_crypto::generate_keypair();
    let (ek_a, _) =
        yip_crypto::derive_pq_keypair(&kp_a.private, yip_crypto::PqKemAlgorithm::MlKem768);
    let (ek_b, _) =
        yip_crypto::derive_pq_keypair(&kp_b.private, yip_crypto::PqKemAlgorithm::MlKem768);

    handle.apply_netmap_delta(NetmapDelta {
        dns: None,
        rev: 1,
        full_snapshot: true,
        self_ipv4: Some("100.64.0.1/32".into()),
        self_ipv6: Some("fd00::1/128".into()),
        upsert_peers: vec![
            CtrlPeer {
                node_id: "peer-a".into(),
                public_key: to_hex(&kp_a.public),
                sign_pubkey: "00".repeat(32),
                pq_public_key: Some(to_hex(ek_a.as_bytes())),
                name: Some("peer-a".into()),
                ipv4: Some("100.64.0.10/32".into()),
                ipv6: "fd00::10/128".into(),
                routes_v4: vec!["10.0.0.0/8".into()],
                routes_v6: vec![],
                endpoint: Some(addr_a.to_string()),
                cert_hex: None,
                online: true,
            },
            CtrlPeer {
                node_id: "peer-b".into(),
                public_key: to_hex(&kp_b.public),
                sign_pubkey: "00".repeat(32),
                pq_public_key: Some(to_hex(ek_b.as_bytes())),
                name: Some("peer-b".into()),
                ipv4: Some("100.64.0.20/32".into()),
                ipv6: "fd00::20/128".into(),
                routes_v4: vec!["10.1.2.0/24".into()],
                routes_v6: vec![],
                endpoint: Some(addr_b.to_string()),
                cert_hex: None,
                online: true,
            },
        ],
        remove_peers: vec![],
        keepalive: false,
        relays: None,
    });
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    let st = handle.stats();
    assert_eq!(st.self_ipv4.as_deref(), Some("100.64.0.1/32"));
    assert_eq!(st.self_ipv6.as_deref(), Some("fd00::1/128"));
    assert!(st.routes_v4.contains(&"10.1.2.0/24".to_string()));
    assert!(st.routes_v4.contains(&"10.0.0.0/8".to_string()));

    let make_v4 = |dst: [u8; 4]| {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[16..20].copy_from_slice(&dst);
        p
    };

    // Excluded host 10.0.0.1/32 and outside-include 1.1.1.1 must NOT reach sock_a or sock_b.
    ctrl.send_inbound(&make_v4([10, 0, 0, 1])).await.unwrap();
    ctrl.send_inbound(&make_v4([1, 1, 1, 1])).await.unwrap();
    let mut rbuf = [0u8; 4096];
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(100),
        sock_a.recv_from(&mut rbuf)
    )
    .await
    .is_err());
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(100),
        sock_b.recv_from(&mut rbuf)
    )
    .await
    .is_err());

    // 10.1.2.55 matches /24 on peer-b (more specific than /8 on peer-a) -> HandshakeInit goes to sock_b!
    ctrl.send_inbound(&make_v4([10, 1, 2, 55])).await.unwrap();
    let (nb, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        sock_b.recv_from(&mut rbuf),
    )
    .await
    .expect("LPM /24 packet must route to peer-b")
    .unwrap();
    assert_eq!(rbuf[0], 0); // HandshakeInit
    assert!(nb > 1000);

    // 10.9.9.9 matches /8 on peer-a -> HandshakeInit goes to sock_a!
    ctrl.send_inbound(&make_v4([10, 9, 9, 9])).await.unwrap();
    let (na, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        sock_a.recv_from(&mut rbuf),
    )
    .await
    .expect("LPM /8 packet must route to peer-a")
    .unwrap();
    assert_eq!(rbuf[0], 0); // HandshakeInit
    assert!(na > 1000);

    handle.stop();
}

#[tokio::test]
async fn test_exit_gateway_cert_authenticated_handshake_rejection_and_rekey() {
    use ed25519_dalek::{Signer, SigningKey};
    use yip_core::mobile::engine::PQ_STATE_PQNOISE;
    use yip_core::mobile::parse_mobile_ticket;
    use yip_membership::cert::{cert_signing_body, Cert};
    use yip_proto::ctrl::{CtrlPeer, NetmapDelta};

    let to_hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();

    // Trusted mesh CA vs. untrusted rogue CA
    let ca_priv = [0x61u8; 32];
    let ca_pub = SigningKey::from_bytes(&ca_priv).verifying_key().to_bytes();
    let rogue_ca_priv = [0x62u8; 32];
    let net_bytes = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0,
        0x01,
    ];
    let net_hex = to_hex(&net_bytes);
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let issue_cert =
        |signer_priv: &[u8; 32], member_pub: [u8; 32], sign_pub: [u8; 32]| -> Vec<u8> {
            let mut cert = Cert {
                version: 1,
                network_id: net_bytes,
                member_pubkey: member_pub,
                member_sign_pubkey: sign_pub,
                not_before: now_secs.saturating_sub(60),
                not_after: now_secs + 3600,
                tags: Vec::new(),
                ca_sig: [0u8; 64],
            };
            let body = cert_signing_body(&cert);
            cert.ca_sig = SigningKey::from_bytes(signer_priv).sign(&body).to_bytes();
            let mut out = Vec::new();
            cert.encode(&mut out);
            out
        };

    // 1. Spin up a CA-enforcing fake exit gateway (real PQNoise IK + ML-KEM-768 responder).
    let gw_kp = yip_crypto::generate_keypair();
    let gw_sign_priv = [0x71u8; 32];
    let gw_sign_pub = SigningKey::from_bytes(&gw_sign_priv)
        .verifying_key()
        .to_bytes();
    let gw_cert = issue_cert(&ca_priv, gw_kp.public, gw_sign_pub);

    let (gw_ch, mut gw_ctrl) = MockPacketChannel::pair(32);
    let gw_engine = MobileTunnelEngine::with_bind_addr_str(
        Box::new(gw_ch),
        EgressProtector::new(None),
        MobileConfig {
            overlay_ipv6: "fd00:7969:70::1".into(),
            route_mode: "MeshOnly".into(),
            network_id: net_hex.clone(),
            ca_public: to_hex(&ca_pub),
            cert: to_hex(&gw_cert),
            local_private: to_hex(&gw_kp.private),
            local_public: to_hex(&gw_kp.public),
            member_sign_private: to_hex(&gw_sign_priv),
            keepalive_interval_secs: 0,
            ..MobileConfig::default()
        },
        Vec::new(),
        "127.0.0.1:0",
    )
    .expect("create fake exit gateway");
    let gw_addr = gw_engine.local_addr().unwrap();
    let gw_handle = gw_engine.start();
    let gw_pq_ek_hex = to_hex(gw_handle.local_pq_ek());
    let gw_node = yip_membership::node_id(&gw_kp.public);
    let mut gw_pid = [0u8; 8];
    gw_pid.copy_from_slice(&gw_node[..8]);

    // 2. Verify ticket parsing preserves explicit exit gateway endpoint + keys (#63).
    let exit_uri = format!(
        "yip://connect?name=ExitMesh&network_id={net_hex}&route_mode=ExitNode&exit_gateway={gw_addr}&exit_gateway_public_key={}&exit_gateway_pq_public_key={gw_pq_ek_hex}",
        to_hex(&gw_kp.public)
    );
    let parsed_profile: yip_core::profile::Profile =
        serde_json::from_str(&parse_mobile_ticket(&exit_uri).expect("parse exit URI"))
            .expect("decode profile");
    assert_eq!(
        parsed_profile.exit_gateway_endpoint.as_deref(),
        Some(gw_addr.to_string().as_str())
    );
    assert_eq!(
        parsed_profile.exit_gateway_public_key.as_deref(),
        Some(to_hex(&gw_kp.public).as_str())
    );
    assert_eq!(
        parsed_profile.exit_gateway_pq_public_key.as_deref(),
        Some(gw_pq_ek_hex.as_str())
    );

    // 3. Malformed explicit exit gateway configs (bad hex, wrong-length PQ key, port 0) must fail closed.
    let (bad_ch, _bad_ctrl) = MockPacketChannel::pair(4);
    assert!(
        MobileTunnelEngine::with_bind_addr_str(
            Box::new(bad_ch),
            EgressProtector::new(None),
            MobileConfig {
                route_mode: "ExitNode".into(),
                exit_gateway_endpoint: gw_addr.to_string(),
                exit_gateway_public_key: "not-hex".into(),
                exit_gateway_pq_public_key: gw_pq_ek_hex.clone(),
                ..MobileConfig::default()
            },
            Vec::new(),
            "127.0.0.1:0",
        )
        .is_err(),
        "malformed exit_gateway_public_key must fail closed"
    );
    let (bad_pq_ch, _bad_pq_ctrl) = MockPacketChannel::pair(4);
    assert!(
        MobileTunnelEngine::with_bind_addr_str(
            Box::new(bad_pq_ch),
            EgressProtector::new(None),
            MobileConfig {
                route_mode: "ExitNode".into(),
                exit_gateway_endpoint: gw_addr.to_string(),
                exit_gateway_public_key: to_hex(&gw_kp.public),
                exit_gateway_pq_public_key: "deadbeef".into(),
                ..MobileConfig::default()
            },
            Vec::new(),
            "127.0.0.1:0",
        )
        .is_err(),
        "wrong-length exit_gateway_pq_public_key must fail closed at startup"
    );
    let (bad_port_ch, _bad_port_ctrl) = MockPacketChannel::pair(4);
    assert!(
        MobileTunnelEngine::with_bind_addr_str(
            Box::new(bad_port_ch),
            EgressProtector::new(None),
            MobileConfig {
                route_mode: "ExitNode".into(),
                exit_gateway_endpoint: "127.0.0.1:0".into(),
                exit_gateway_public_key: to_hex(&gw_kp.public),
                exit_gateway_pq_public_key: gw_pq_ek_hex.clone(),
                ..MobileConfig::default()
            },
            Vec::new(),
            "127.0.0.1:0",
        )
        .is_err(),
        "port-0 exit_gateway_endpoint must fail closed"
    );
    // without_exit_mode preserves ExitNode when control_url (netmap) or partial exit fields are set.
    assert_eq!(
        MobileConfig {
            route_mode: "ExitNode".into(),
            control_url: "https://ctrl.example.com".into(),
            ..MobileConfig::default()
        }
        .without_exit_mode()
        .route_mode,
        "ExitNode"
    );

    let make_v4 = |dst: [u8; 4], payload: &[u8]| {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[12..16].copy_from_slice(&[10, 0, 0, 9]);
        p[16..20].copy_from_slice(&dst);
        p.extend_from_slice(payload);
        p
    };
    let make_v6 = |src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, payload: &[u8]| {
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p.extend_from_slice(payload);
        p
    };

    // 4. Rogue client (cert signed by wrong CA) MUST be rejected by the exit gateway!
    let rogue_kp = yip_crypto::generate_keypair();
    let rogue_sign_priv = [0x72u8; 32];
    let rogue_sign_pub = SigningKey::from_bytes(&rogue_sign_priv)
        .verifying_key()
        .to_bytes();
    let rogue_cert = issue_cert(&rogue_ca_priv, rogue_kp.public, rogue_sign_pub);

    let (rogue_ch, rogue_ctrl) = MockPacketChannel::pair(16);
    let rogue_handle = MobileTunnelEngine::with_bind_addr_str(
        Box::new(rogue_ch),
        EgressProtector::new(None),
        MobileConfig {
            overlay_ipv6: "fd00:7969:70::99".into(),
            route_mode: "ExitNode".into(),
            network_id: net_hex.clone(),
            cert: to_hex(&rogue_cert),
            local_private: to_hex(&rogue_kp.private),
            local_public: to_hex(&rogue_kp.public),
            member_sign_private: to_hex(&rogue_sign_priv),
            exit_gateway_endpoint: gw_addr.to_string(),
            exit_gateway_public_key: to_hex(&gw_kp.public),
            exit_gateway_pq_public_key: gw_pq_ek_hex.clone(),
            keepalive_interval_secs: 0,
            ..MobileConfig::default()
        },
        Vec::new(),
        "127.0.0.1:0",
    )
    .expect("create rogue client")
    .start();

    rogue_ctrl
        .send_inbound(&make_v4([1, 1, 1, 1], b"unauth-exit-probe"))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(250),
            gw_ctrl.recv_outbound(),
        )
        .await
        .is_err(),
        "exit gateway must reject client without a valid CA-signed cert"
    );
    assert!(
        rogue_handle.peer_session_info(gw_pid).is_none(),
        "rogue client must never establish a session with the exit gateway"
    );
    rogue_handle.stop();

    // 5. Authorized client with valid CA-signed member cert completes PQNoise IK handshake with
    //    the exit gateway and exchanges encrypted IPv4 + IPv6 internet traffic in both directions.
    let cli_kp = yip_crypto::generate_keypair();
    let cli_sign_priv = [0x73u8; 32];
    let cli_sign_pub = SigningKey::from_bytes(&cli_sign_priv)
        .verifying_key()
        .to_bytes();
    let cli_cert = issue_cert(&ca_priv, cli_kp.public, cli_sign_pub);
    let cli_node = yip_membership::node_id(&cli_kp.public);
    let internet: std::net::Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
    let cli_addr = yip_membership::node_addr(&cli_kp.public);
    let mut cli_pid = [0u8; 8];
    cli_pid.copy_from_slice(&cli_node[..8]);

    let (cli_ch, mut cli_ctrl) = MockPacketChannel::pair(32);
    let cli_handle = MobileTunnelEngine::with_bind_addr_str(
        Box::new(cli_ch),
        EgressProtector::new(None),
        MobileConfig {
            overlay_ipv6: "fd00:7969:70::2".into(),
            route_mode: "ExitNode".into(),
            network_id: net_hex.clone(),
            ca_public: to_hex(&ca_pub),
            cert: to_hex(&cli_cert),
            local_private: to_hex(&cli_kp.private),
            local_public: to_hex(&cli_kp.public),
            member_sign_private: to_hex(&cli_sign_priv),
            exit_gateway_endpoint: gw_addr.to_string(),
            exit_gateway_public_key: to_hex(&gw_kp.public),
            exit_gateway_pq_public_key: gw_pq_ek_hex.clone(),
            keepalive_interval_secs: 0,
            ..MobileConfig::default()
        },
        Vec::new(),
        "127.0.0.1:0",
    )
    .expect("create authorized exit client")
    .start();

    // First outbound internet packet initiates PQNoise IK + ML-KEM-768 handshake with exit gateway.
    cli_ctrl
        .send_inbound(&make_v4([1, 1, 1, 1], b"dns-trigger"))
        .await
        .unwrap();

    let mut established = false;
    for _ in 0..40 {
        if cli_handle.peer_session_info(gw_pid).is_some()
            && gw_handle.peer_session_info(cli_pid).is_some()
        {
            established = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        established,
        "authorized client and exit gateway must establish PQNoise IK session"
    );
    assert!(cli_handle
        .stats()
        .peers
        .iter()
        .any(|p| p.pq_kyber_state == PQ_STATE_PQNOISE));

    let (gen1_cli, tag1_cli) = cli_handle.peer_session_info(gw_pid).unwrap();
    let (gen1_gw, tag1_gw) = gw_handle.peer_session_info(cli_pid).unwrap();
    assert_eq!(gen1_cli, 1);
    assert_eq!(gen1_gw, 1);
    assert_eq!(tag1_cli, tag1_gw);

    // Send IPv4 (1.1.1.1) and IPv6 (2606:4700:4700::1111) traffic client -> exit gateway.
    let v4_req = make_v4([1, 1, 1, 1], b"exit-v4-gen1");
    cli_ctrl.send_inbound(&v4_req).await.unwrap();
    let gw_rx_v4 = tokio::time::timeout(std::time::Duration::from_secs(2), gw_ctrl.recv_outbound())
        .await
        .expect("timeout waiting for exit v4")
        .expect("exit v4 payload");
    assert_eq!(gw_rx_v4, v4_req);

    let v6_req = make_v6(cli_addr, internet, b"exit-v6-gen1");
    cli_ctrl.send_inbound(&v6_req).await.unwrap();
    let gw_rx_v6 = tokio::time::timeout(std::time::Duration::from_secs(2), gw_ctrl.recv_outbound())
        .await
        .expect("timeout waiting for exit v6")
        .expect("exit v6 payload");
    assert_eq!(gw_rx_v6, v6_req);

    // Gateway sends encrypted return traffic back to client over the same per-session keys.
    let v4_resp = make_v6(internet, cli_addr, b"exit-reply-gen1");
    gw_ctrl.send_inbound(&v4_resp).await.unwrap();
    let cli_rx = tokio::time::timeout(std::time::Duration::from_secs(2), cli_ctrl.recv_outbound())
        .await
        .expect("timeout waiting for gateway reply")
        .expect("gateway reply payload");
    assert_eq!(cli_rx, v4_resp);

    // 6. Key rotation on rekey (#63): trigger rekey_peer, verify fresh session keys & conn_tag!
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    cli_handle.rekey_peer(gw_pid);

    let mut rotated = false;
    for _ in 0..40 {
        if let (Some((g_c, _)), Some((g_g, _))) = (
            cli_handle.peer_session_info(gw_pid),
            gw_handle.peer_session_info(cli_pid),
        ) {
            if g_c >= 2 && g_g >= 2 {
                rotated = true;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(rotated, "rekey_peer must rotate PQNoise IK session keys");

    let (gen2_cli, tag2_cli) = cli_handle.peer_session_info(gw_pid).unwrap();
    let (gen2_gw, tag2_gw) = gw_handle.peer_session_info(cli_pid).unwrap();
    assert_eq!(gen2_cli, 2);
    assert_eq!(gen2_gw, 2);
    assert_eq!(tag2_cli, tag2_gw);
    assert_ne!(
        tag2_cli, tag1_cli,
        "rekey must derive fresh per-session keys (distinct conn_tag)"
    );

    // Exchange encrypted traffic in both directions under the rotated generation-2 keys.
    let v4_gen2 = make_v4([8, 8, 8, 8], b"exit-v4-gen2-rotated");
    cli_ctrl.send_inbound(&v4_gen2).await.unwrap();
    let gw_rx_gen2 =
        tokio::time::timeout(std::time::Duration::from_secs(2), gw_ctrl.recv_outbound())
            .await
            .expect("timeout waiting for post-rekey v4")
            .expect("post-rekey v4 payload");
    assert_eq!(gw_rx_gen2, v4_gen2);

    let v4_reply_gen2 = make_v6(internet, cli_addr, b"exit-reply-gen2-rotated");
    gw_ctrl.send_inbound(&v4_reply_gen2).await.unwrap();
    let cli_rx_gen2 =
        tokio::time::timeout(std::time::Duration::from_secs(2), cli_ctrl.recv_outbound())
            .await
            .expect("timeout waiting for post-rekey reply")
            .expect("post-rekey reply payload");
    assert_eq!(cli_rx_gen2, v4_reply_gen2);

    // 7. Full netmap snapshot preserves explicit exit gateway while adding a mesh peer (LPM /128 beats /0).
    let mesh_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mesh_kp = yip_crypto::generate_keypair();
    let mesh_cert = issue_cert(&ca_priv, mesh_kp.public, [0x74u8; 32]);
    cli_handle.apply_netmap_delta(NetmapDelta {
        dns: None,
        rev: 1,
        full_snapshot: true,
        self_ipv4: Some("10.0.0.9/32".into()),
        self_ipv6: Some("fd00::9/128".into()),
        upsert_peers: vec![CtrlPeer {
            node_id: "mesh-peer".into(),
            public_key: to_hex(&mesh_kp.public),
            sign_pubkey: "74".repeat(32),
            pq_public_key: Some(gw_pq_ek_hex.clone()),
            name: Some("mesh-peer".into()),
            ipv4: None,
            ipv6: "fd00::55/128".into(),
            routes_v4: Vec::new(),
            routes_v6: Vec::new(),
            endpoint: Some(mesh_sock.local_addr().unwrap().to_string()),
            cert_hex: Some(to_hex(&mesh_cert)),
            online: true,
        }],
        remove_peers: Vec::new(),
        keepalive: false,
        relays: None,
    });
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    // Mesh destination fd00::55 routes to mesh_sock (LPM /128 beats exit gateway /0).
    let mesh_pkt = make_v6(cli_addr, "fd00::55".parse().unwrap(), b"mesh-direct");
    cli_ctrl.send_inbound(&mesh_pkt).await.unwrap();
    let mut rbuf = [0u8; 4096];
    let (nm, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        mesh_sock.recv_from(&mut rbuf),
    )
    .await
    .expect("mesh /128 must route to mesh peer instead of exit gateway")
    .unwrap();
    assert_eq!(rbuf[0], 0); // HandshakeInit
    assert!(nm > 1000);

    // Trigger rekey_all() and verify active exit session rotates to generation 3 with a fresh conn_tag.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    cli_handle.rekey_all();
    let mut rotated_all = false;
    for _ in 0..40 {
        if let (Some((g_c, tag_c)), Some((g_g, tag_g))) = (
            cli_handle.peer_session_info(gw_pid),
            gw_handle.peer_session_info(cli_pid),
        ) {
            if g_c >= 3 && g_g >= 3 && tag_c == tag_g && tag_c != tag2_cli {
                rotated_all = true;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        rotated_all,
        "rekey_all() must rotate active exit session to generation 3 with a fresh conn_tag"
    );

    cli_handle.stop();
    gw_handle.stop();
}

#[test]
#[allow(unsafe_code)]
fn test_c_abi_build_peer_register_body_is_signed() {
    use ed25519_dalek::{Signature, SigningKey, Verifier};
    use yip_core::mobile::ffi_c::yip_mobile_build_peer_register_body;

    let secret = [0x42u8; 32];
    let verifying_key = SigningKey::from_bytes(&secret).verifying_key();
    let key_hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let c = |s: &str| std::ffi::CString::new(s).unwrap();
    let (net, node, ip, cert, key) = (
        c("0123456789abcdef0123456789abcdef"),
        c("node-1"),
        c("fd00:7969:70::42/64"),
        c("deadbeef"),
        c(&key_hex),
    );

    let ptr = unsafe {
        yip_mobile_build_peer_register_body(
            net.as_ptr(),
            node.as_ptr(),
            ip.as_ptr(),
            cert.as_ptr(),
            1_733_446_493_000,
            key.as_ptr(),
        )
    };
    assert!(!ptr.is_null());
    let body = unsafe { std::ffi::CStr::from_ptr(ptr) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { yip_mobile_tunnel_free_string(ptr) };

    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["cert"], "deadbeef");
    assert_eq!(json["timestamp_ms"], 1_733_446_493_000u64);
    let sig_hex = json["signature"].as_str().unwrap();
    let sig_bytes: Vec<u8> = (0..sig_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&sig_hex[i..i + 2], 16).unwrap())
        .collect();
    let sig = Signature::from_slice(&sig_bytes).unwrap();
    verifying_key
        .verify(
            b"yip-peer-register:0123456789abcdef0123456789abcdef:node-1:fd00:7969:70::42/64:1733446493000",
            &sig,
        )
        .expect("C ABI register body must carry a valid member signature");

    // No unsigned fallback: missing cert, missing key or a bad key yields NULL.
    let empty = c("");
    let bad_key = c("abcd");
    for (cert_ptr, key_ptr) in [
        (empty.as_ptr(), key.as_ptr()),
        (cert.as_ptr(), std::ptr::null()),
        (cert.as_ptr(), bad_key.as_ptr()),
        (std::ptr::null(), key.as_ptr()),
    ] {
        let ptr = unsafe {
            yip_mobile_build_peer_register_body(
                net.as_ptr(),
                node.as_ptr(),
                ip.as_ptr(),
                cert_ptr,
                1,
                key_ptr,
            )
        };
        assert!(ptr.is_null());
    }
}

#[test]
fn display_safe_matches_the_shared_vectors() {
    // The Kotlin and Swift copies of this rule are tested against the same
    // file.
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/display_safe_vectors.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let vectors = v["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 10);
    for t in vectors {
        let input = t["input"].as_str().unwrap();
        assert_eq!(
            yip_core::key_backup::display_safe(input),
            t["expected"].as_str().unwrap(),
            "{input:?}"
        );
    }
}

#[test]
fn ticket_network_ids_are_validated() {
    use yip_core::mobile::{is_valid_network_id, parse_mobile_ticket};
    for ok in [
        "sandbox-mesh",
        "net-1",
        "e4f892a0e4f892a0e4f892a0e4f892a0",
        "a",
        "A.b_c-d",
    ] {
        assert!(is_valid_network_id(ok), "{ok}");
    }
    let too_long = "a".repeat(65);
    for bad in [
        "",
        " net-1",
        "net-1 ",
        "net 1",
        "-net",
        "n\u{0435}t",
        "net\u{202e}1",
        "net/1",
        too_long.as_str(),
    ] {
        assert!(!is_valid_network_id(bad), "{bad:?}");
    }
    assert!(parse_mobile_ticket("yip://enroll?net=sandbox-mesh&ip=fd00::5").is_ok());
    let err = parse_mobile_ticket("yip://enroll?net=sandbox-mesh%20&ip=fd00::5").unwrap_err();
    assert!(err.contains("Invalid network ID"), "{err}");
    let err = parse_mobile_ticket(
        r#"{"v":1,"name":"x","network_id":"net\u0435","route_mode":"MeshOnly"}"#,
    )
    .unwrap_err();
    assert!(err.contains("Invalid network ID"), "{err}");
}

#[test]
fn a_ticket_carries_the_ml_kem_seed_into_the_profile() {
    let seed = "5a".repeat(64);
    let ticket = |extra: &str| {
        format!(r#"{{"v":1,"name":"home","network_id":"net","route_mode":"MeshOnly"{extra}}}"#)
    };
    let import = |json: &str| -> serde_json::Value {
        serde_json::from_str(&yip_core::mobile::parse_mobile_ticket(json).unwrap()).unwrap()
    };
    let with = import(&ticket(&format!(r#","local_pq_seed":"{seed}""#)));
    assert_eq!(with["local_pq_seed_hex"], seed.as_str());
    // None is made up for a ticket without one.
    assert!(import(&ticket("")).get("local_pq_seed_hex").is_none());
}

/// The app reads the stats while the engine updates its peers: neither waits
/// for the other forever.
#[tokio::test(flavor = "multi_thread")]
async fn reading_stats_does_not_block_the_engine() {
    use yip_proto::ctrl::{CtrlPeer, NetmapDelta};

    let (channel, _ctrl) = MockPacketChannel::pair(8);
    let engine = MobileTunnelEngine::new(
        Box::new(channel),
        EgressProtector::new(None),
        MobileConfig {
            network_id: "0123456789abcdef0123456789abcdef".into(),
            keepalive_interval_secs: 0,
            ..MobileConfig::default()
        },
        Vec::new(),
    )
    .unwrap();
    let handle = std::sync::Arc::new(engine.start());
    let public = yip_crypto::generate_keypair().public;
    let delta = |rev| NetmapDelta {
        dns: None,
        rev,
        full_snapshot: false,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: vec![CtrlPeer {
            node_id: "peer".into(),
            public_key: public.iter().map(|b| format!("{b:02x}")).collect(),
            sign_pubkey: "66".repeat(32),
            pq_public_key: None,
            name: None,
            ipv4: None,
            ipv6: "fd00::99/128".into(),
            routes_v4: Vec::new(),
            routes_v6: Vec::new(),
            endpoint: Some("127.0.0.1:9".into()),
            cert_hex: None,
            online: true,
        }],
        remove_peers: Vec::new(),
        keepalive: false,
        relays: None,
    };
    let (done, finished) = std::sync::mpsc::channel();
    for _ in 0..2 {
        let (handle, done) = (handle.clone(), done.clone());
        std::thread::spawn(move || {
            let end = std::time::Instant::now() + std::time::Duration::from_millis(1500);
            while std::time::Instant::now() < end {
                let _ = handle.stats();
            }
            let _ = done.send(());
        });
    }
    for rev in 1..3000 {
        handle.apply_netmap_delta(delta(rev));
        if rev % 100 == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    for _ in 0..2 {
        let limit = std::time::Duration::from_secs(10);
        let read = tokio::task::block_in_place(|| finished.recv_timeout(limit));
        assert!(read.is_ok(), "stats() and the engine wait for each other");
    }
    handle.stop();
}

/// An invalid obfuscation key stops the tunnel, and the app can say why.
#[test]
#[allow(unsafe_code)]
fn a_failed_create_says_why() {
    use yip_core::mobile::ffi_c::{
        yip_mobile_tunnel_create, yip_mobile_tunnel_create_error, yip_mobile_tunnel_free_string,
    };
    let secret = "not-a-key";
    let json = serde_json::json!({ "network_id": "net-1", "obf_psk": secret }).to_string();
    let json = std::ffi::CString::new(json).unwrap();
    assert!(unsafe { yip_mobile_tunnel_create(json.as_ptr()) }.is_null());
    let text = yip_mobile_tunnel_create_error();
    assert!(!text.is_null(), "no reason given");
    let reason = unsafe { std::ffi::CStr::from_ptr(text) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { yip_mobile_tunnel_free_string(text) };
    assert!(!reason.contains(secret), "{reason}");
}
