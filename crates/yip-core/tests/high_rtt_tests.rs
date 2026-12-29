//! The anti-replay window under reordering, and a delayed packet channel with
//! the mock Windows driver. Nothing here measures a lossy link.

use std::time::{Duration, Instant};
use yip_core::mobile::channel::{BufferPacketChannel, PacketChannel};
use yip_core::mobile::engine::{
    decrypt_payload, encode_packet, verify_auth_tag, MobilePeer, HEADER_LEN, PACKET_TYPE_DATA,
};
use yip_core::windows::{
    MockWintunDriver, WindowsRouteMode, WindowsServiceManager, WindowsServiceState,
    WintunAdapterConfig, WintunAdapterState, WintunDriver, YipWindowsServiceConfig,
};

#[test]
fn test_high_bdp_anti_replay_and_cipher_under_reordering() {
    let secret = [0x42u8; 32];
    let sender_id = [0x10u8; 8];
    let mut peer = MobilePeer::new(sender_id, "198.51.100.10:4444".parse().unwrap(), secret);

    // Simulate 100-300 ms high-BDP flight where up to 128 packets arrive out-of-order
    let mut frames = Vec::new();
    for nonce in 1u64..=200 {
        let payload = format!("pkt-{nonce:04}").into_bytes();
        let header = yip_core::mobile::engine::PacketHeader {
            packet_type: PACKET_TYPE_DATA,
            flags: 0,
            epoch: 1,
            nonce,
            sender_id,
            payload_len: payload.len() as u16,
        };
        frames.push((nonce, encode_packet(&secret, &header, &payload)));
    }

    // Deliver newest packet first (simulating jitter/reordering), then older packets within 256-window
    let (_, latest_frame) = &frames[199];
    let hdr_bytes: [u8; HEADER_LEN] = latest_frame[..HEADER_LEN].try_into().unwrap();
    let hdr = yip_core::mobile::engine::PacketHeader::from_bytes(&hdr_bytes);
    assert!(peer.check_nonce(hdr.nonce));
    peer.commit_nonce(hdr.nonce);

    for (nonce, frame) in frames.iter().skip(10).take(189).rev() {
        let hb: [u8; HEADER_LEN] = frame[..HEADER_LEN].try_into().unwrap();
        let h = yip_core::mobile::engine::PacketHeader::from_bytes(&hb);
        let ct = &frame[HEADER_LEN..HEADER_LEN + h.payload_len as usize];
        let tag: [u8; 16] = frame[HEADER_LEN + h.payload_len as usize..]
            .try_into()
            .unwrap();
        assert!(verify_auth_tag(&secret, &hb, ct, &tag));
        assert!(
            peer.check_nonce(*nonce),
            "In-window reordered nonce {nonce} must be accepted"
        );
        peer.commit_nonce(*nonce);
        let plain = decrypt_payload(&secret, h.epoch, h.nonce, &h.sender_id, ct);
        assert_eq!(plain, format!("pkt-{nonce:04}").into_bytes());
    }
}

#[tokio::test]
async fn test_wintun_and_delayed_100ms_channel_roundtrip() {
    let driver = std::sync::Arc::new(MockWintunDriver::new());
    let mgr =
        WindowsServiceManager::with_driver(YipWindowsServiceConfig::default(), driver.clone());
    let cfg = WintunAdapterConfig {
        route_mode: WindowsRouteMode::SplitTunnel,
        ..Default::default()
    };
    #[cfg(not(target_os = "windows"))]
    {
        mgr.start_service(&cfg).unwrap();
        assert_eq!(
            mgr.query_status().service_state,
            WindowsServiceState::Running
        );
    }
    #[cfg(target_os = "windows")]
    {
        assert_eq!(
            mgr.query_status().service_state,
            WindowsServiceState::NotInstalled
        );
        assert!(mgr.start_service(&cfg).is_err());
        driver.open_adapter(&cfg).unwrap();
        driver.start_session().unwrap();
    }
    assert_eq!(driver.state(), WintunAdapterState::SessionActive);

    let (mut channel, controller) = BufferPacketChannel::pair(64);
    let sample_pkt = vec![0x60u8, 0x00, 0x00, 0x00, 0x00, 0x10];
    let start = Instant::now();
    controller.feed_inbound(sample_pkt.clone()).unwrap();

    // Simulate 100 ms RTT (50 ms one-way) propagation delay
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut buf = [0u8; 128];
    let n = channel.read_packet(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], &sample_pkt[..]);
    assert!(start.elapsed() >= Duration::from_millis(45));

    #[cfg(not(target_os = "windows"))]
    {
        mgr.stop_service().unwrap();
        assert_eq!(
            mgr.query_status().service_state,
            WindowsServiceState::Stopped
        );
    }
    #[cfg(target_os = "windows")]
    {
        driver.close_adapter().unwrap();
        assert_eq!(driver.state(), WintunAdapterState::Closed);
    }
}
