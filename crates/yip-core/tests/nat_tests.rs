use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;
use yip_core::nat::{
    build_binding_request, classify_nat_from_heuristics, is_public_ip, parse_binding_response,
    probe_stun, stun_binding_on, IceCandidateType, NatTraversalReport, NatType,
    PortMappingProtocol, PortMappingStatus,
};

#[test]
fn test_is_public_ip() {
    for public in [
        "8.8.8.8",
        "203.0.114.1",
        "2606:4700::1111",
        "::ffff:1.1.1.1",
    ] {
        assert!(is_public_ip(public.parse().unwrap()), "{public}");
    }
    for private in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.1.1",
        "198.51.100.77",
        "0.0.0.0",
        "255.255.255.255",
        "::1",
        "fd00::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:10.0.0.1",
    ] {
        assert!(!is_public_ip(private.parse().unwrap()), "{private}");
    }
}

#[test]
fn test_nat_type_attributes_and_descriptions() {
    assert!(NatType::DirectPublic.is_direct_p2p_friendly());
    assert!(NatType::FullCone.is_direct_p2p_friendly());
    assert!(NatType::RestrictedCone.is_direct_p2p_friendly());
    assert!(NatType::PortRestricted.is_direct_p2p_friendly());
    assert!(!NatType::Symmetric.is_direct_p2p_friendly());

    // Relay necessity
    assert!(NatType::Symmetric.requires_relay_with(NatType::Symmetric));
    assert!(NatType::Symmetric.requires_relay_with(NatType::PortRestricted));
    assert!(NatType::PortRestricted.requires_relay_with(NatType::Symmetric));
    assert!(!NatType::FullCone.requires_relay_with(NatType::Symmetric));
    assert!(!NatType::DirectPublic.requires_relay_with(NatType::FullCone));

    // Descriptions
    assert!(NatType::DirectPublic
        .description()
        .contains("DIRECT PUBLIC"));
    assert!(NatType::FullCone.description().contains("FULL CONE"));
    assert!(NatType::RestrictedCone.description().contains("RESTRICTED"));
    assert!(NatType::PortRestricted
        .description()
        .contains("PORT RESTRICTED"));
    assert!(NatType::Symmetric.description().contains("SYMMETRIC"));
    assert!(NatType::Unknown.description().contains("UNKNOWN"));
    assert!(!NatType::Unknown.is_direct_p2p_friendly());
    assert_eq!(NatType::default(), NatType::Unknown);
}

#[test]
fn test_port_mapping_protocol_and_status() {
    assert_eq!(PortMappingProtocol::None.as_str(), "NONE");
    assert_eq!(PortMappingProtocol::Upnp.as_str(), "UPnP-IGD");
    assert_eq!(PortMappingProtocol::NatPmp.as_str(), "NAT-PMP");
    assert_eq!(PortMappingProtocol::Pcp.as_str(), "PCP");

    let def_status = PortMappingStatus::default();
    assert_eq!(def_status.protocol, PortMappingProtocol::None);
    assert!(!def_status.active);
    assert_eq!(def_status.internal_port, 443);
    assert_eq!(def_status.external_port, None);
}

#[test]
fn test_ice_candidate_types_and_preferences() {
    assert_eq!(IceCandidateType::Host.as_str(), "HOST");
    assert_eq!(IceCandidateType::Srflx.as_str(), "SRFLX (STUN)");
    assert_eq!(IceCandidateType::Prflx.as_str(), "PRFLX (PEER)");
    assert_eq!(IceCandidateType::Relay.as_str(), "RELAY (DERP)");

    assert!(IceCandidateType::Host.base_preference() > IceCandidateType::Prflx.base_preference());
    assert!(IceCandidateType::Prflx.base_preference() > IceCandidateType::Srflx.base_preference());
    assert!(IceCandidateType::Srflx.base_preference() > IceCandidateType::Relay.base_preference());
}

#[test]
fn test_classify_nat_from_heuristics() {
    assert_eq!(
        classify_nat_from_heuristics(true, false, false, false),
        NatType::DirectPublic
    );
    assert_eq!(
        classify_nat_from_heuristics(false, true, false, false),
        NatType::Symmetric
    );
    assert_eq!(
        classify_nat_from_heuristics(false, false, false, true),
        NatType::PortRestricted
    );
    assert_eq!(
        classify_nat_from_heuristics(false, false, true, false),
        NatType::RestrictedCone
    );
    assert_eq!(
        classify_nat_from_heuristics(false, false, false, false),
        NatType::FullCone
    );
}

/// Encode a Binding Success Response carrying `addr` as XOR-MAPPED-ADDRESS
/// (or plain MAPPED-ADDRESS), like a real STUN server.
fn success_response(req: &[u8], addr: SocketAddr, xor: bool) -> Vec<u8> {
    let txid = &req[8..20];
    let cookie = 0x2112_A442u32.to_be_bytes();
    let mut value = vec![0u8];
    let port = if xor {
        addr.port() ^ 0x2112
    } else {
        addr.port()
    };
    match addr {
        SocketAddr::V4(a) => {
            value.push(1);
            value.extend_from_slice(&port.to_be_bytes());
            let mut ip = a.ip().octets();
            if xor {
                for (b, k) in ip.iter_mut().zip(cookie) {
                    *b ^= k;
                }
            }
            value.extend_from_slice(&ip);
        }
        SocketAddr::V6(a) => {
            value.push(2);
            value.extend_from_slice(&port.to_be_bytes());
            let mut ip = a.ip().octets();
            if xor {
                let key: Vec<u8> = cookie.iter().chain(txid.iter()).copied().collect();
                for (b, k) in ip.iter_mut().zip(key) {
                    *b ^= k;
                }
            }
            value.extend_from_slice(&ip);
        }
    }
    // An unknown attribute first, with padding, to exercise the walk.
    let mut attrs = vec![0x80, 0x22, 0x00, 0x03, b'y', b'i', b'p', 0];
    attrs.extend_from_slice(&(if xor { 0x0020u16 } else { 0x0001u16 }).to_be_bytes());
    attrs.extend_from_slice(&(value.len() as u16).to_be_bytes());
    attrs.extend_from_slice(&value);
    let mut msg = vec![0x01, 0x01];
    msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    msg.extend_from_slice(&cookie);
    msg.extend_from_slice(txid);
    msg.extend_from_slice(&attrs);
    msg
}

/// A local STUN responder answering every request with the sender's address.
fn spawn_responder() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            // A stray, invalid datagram first: the client must ignore it.
            let _ = sock.send_to(b"not stun", from);
            let _ = sock.send_to(&success_response(&buf[..n], from, true), from);
        }
    });
    addr
}

#[test]
fn test_binding_request_and_response_codec() {
    let txid = [7u8; 12];
    let req = build_binding_request(&txid);
    assert_eq!(&req[0..4], &[0x00, 0x01, 0x00, 0x00]);
    assert_eq!(&req[4..8], &0x2112_A442u32.to_be_bytes());
    assert_eq!(&req[8..20], &txid);

    let v4: SocketAddr = "203.0.113.7:40000".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::42]:51820".parse().unwrap();
    assert_eq!(
        parse_binding_response(&success_response(&req, v4, true), &txid),
        Some(v4)
    );
    assert_eq!(
        parse_binding_response(&success_response(&req, v6, true), &txid),
        Some(v6)
    );
    assert_eq!(
        parse_binding_response(&success_response(&req, v4, false), &txid),
        Some(v4)
    );
    assert_eq!(
        parse_binding_response(&success_response(&req, v6, false), &txid),
        Some(v6)
    );

    // Wrong transaction ID, cookie, type, or a truncated message: rejected.
    let good = success_response(&req, v4, true);
    assert_eq!(parse_binding_response(&good, &[8u8; 12]), None);
    let mut bad_cookie = good.clone();
    bad_cookie[4] ^= 1;
    assert_eq!(parse_binding_response(&bad_cookie, &txid), None);
    let mut bad_type = good.clone();
    bad_type[1] = 0x11;
    assert_eq!(parse_binding_response(&bad_type, &txid), None);
    assert_eq!(parse_binding_response(&good[..good.len() - 3], &txid), None);
    assert_eq!(parse_binding_response(&good[..10], &txid), None);
    // Success with no address attribute.
    let mut empty = good[..20].to_vec();
    empty[2] = 0;
    empty[3] = 0;
    assert_eq!(parse_binding_response(&empty, &txid), None);
}

#[test]
fn test_real_stun_probe_against_local_responder() {
    let server = spawn_responder();
    let report = probe_stun(&server.to_string(), Duration::from_secs(2)).unwrap();
    assert_eq!(report.stun_server, server.to_string());
    // The responder sees our own address, but it is loopback: that proves
    // nothing about NAT to the internet, so the type stays Unknown.
    assert_eq!(report.nat_type, NatType::Unknown);
    assert!(report
        .notes
        .iter()
        .any(|n| n.contains("non-public address")));
    assert_eq!(report.external_ip.as_deref(), Some("127.0.0.1"));
    assert!(report.local_endpoint.starts_with("127.0.0.1:"));
    assert_eq!(report.hairpinning, None);
    assert_eq!(report.ipv6_direct, None);
    assert_eq!(report.candidates.len(), 2);
    assert_eq!(report.candidates[0].candidate_type, IceCandidateType::Host);
    let srflx = &report.candidates[1];
    assert_eq!(srflx.candidate_type, IceCandidateType::Srflx);
    assert!(srflx.rtt_ms.is_some_and(|r| r >= 0.0));
    assert!(report.notes.iter().any(|n| n.contains("not yipd's")));
    assert!(!report.probe_timestamp.starts_with("2026-10-28"));

    let json = serde_json::to_string(&report).unwrap();
    let back: NatTraversalReport = serde_json::from_str(&json).unwrap();
    assert_eq!(report, back);
}

#[test]
fn test_stun_binding_from_one_socket_to_two_servers() {
    let (a, b) = (spawn_responder(), spawn_responder());
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ba = stun_binding_on(&sock, a, Duration::from_secs(2)).unwrap();
    let bb = stun_binding_on(&sock, b, Duration::from_secs(2)).unwrap();
    assert_eq!(
        ba.mapped, bb.mapped,
        "loopback mapping is endpoint-independent"
    );
    assert_eq!(ba.local, sock.local_addr().unwrap());
}

#[test]
fn test_stun_probe_fails_without_answer() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = silent.local_addr().unwrap();
    assert!(probe_stun(&addr.to_string(), Duration::from_millis(300)).is_err());
    assert!(probe_stun("   ", Duration::from_millis(100)).is_err());
    assert!(probe_stun("no-such-host.invalid", Duration::from_millis(100)).is_err());
    drop(silent);
}
