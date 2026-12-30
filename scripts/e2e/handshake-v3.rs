//! Run with handshake-v3.sh against the matching yip checkout.
//! The byte strings here test framing. The mobile engine tests check CA signatures.
use daemon_probe::handshake::{self, Established, HandshakeState};
use yip_core::mobile::{
    handshake::{LocalStatic, WireHandshake},
    session::{Inbound, YipWireSession},
};
use yip_crypto::{
    generate_keypair, generate_pq_keypair_from_seed_for_algo, generate_pq_seed,
    PqKemAlgorithm as Kem,
};
use yip_transport::ControlFrame;
use yip_wire::fragment::{chunk_handshake_datagram, HandshakeReassembler};

const KEMS: [Kem; 3] = [Kem::MlKem512, Kem::MlKem768, Kem::MlKem1024];

fn assemble(d: &[Vec<u8>]) -> Vec<u8> {
    let mut h = HandshakeReassembler::new();
    let mut packet = None;
    for p in d.iter().rev() {
        assert!(p.len() <= 1400);
        assert!(packet.is_none());
        packet = h.process_datagram(p).unwrap()
    }
    packet.unwrap()
}

fn exchange(mut mobile: YipWireSession, mut daemon: Established) {
    assert_eq!(
        mobile.conn_tag,
        u64::from_be_bytes(daemon.auth_key[..8].try_into().unwrap())
    );
    let frame = ControlFrame::MtuProbe {
        probe_id: 7,
        target_symbol_size: 70,
        padding: vec![0; 64],
    };
    let dg = mobile.seal_control(&frame).unwrap();
    assert_eq!(dg[0], 3);
    let ctr = u64::from_be_bytes(dg[1..9].try_into().unwrap());
    assert_eq!(daemon.session.open(ctr, &dg[9..]).unwrap(), frame.encode());
    assert!(daemon.session.open(ctr, &dg[9..]).is_err());
    let enc = daemon.session.seal(&frame.encode()).unwrap();
    let mut reply = vec![3u8];
    reply.extend_from_slice(&enc.counter.to_be_bytes());
    reply.extend_from_slice(&enc.ciphertext);
    assert_eq!(mobile.open_yipd(&reply).unwrap(), Inbound::Control(frame));
    assert!(mobile.open_yipd(&reply).is_err());
}

fn initiate_from_mobile(kem: Kem, cert: &[u8]) {
    let m = generate_keypair();
    let d = generate_keypair();
    let seed = generate_pq_seed();
    let (pk, _) = generate_pq_keypair_from_seed_for_algo(kem, &seed);
    let (mut pending, request) =
        WireHandshake::start_initiator(&m.private, &d.public, &pk, cert, 1).unwrap();
    assert!(request.len() > 1);
    let request = assemble(&request);
    assert!(handshake::init_mac1_ok(
        &yip_crypto::cookie::Mac1Key::new(&d.public),
        &request
    ));
    let (daemon, response, peer, payload) = HandshakeState::start_responder_with_kem_and_seed(
        &d.private,
        Some(&seed),
        &request,
        cert,
        kem,
    )
    .unwrap();
    assert_eq!(peer, m.public);
    assert_eq!(handshake::parse_init_payload(&payload).unwrap().1, cert);
    assert!(response.len() < request.len());
    let packets = chunk_handshake_datagram(&response, 1400, 2);
    let response = assemble(&packets);
    pending.refresh_init(3).unwrap();
    let (mobile, cert_received) = pending.complete_initiator(&response).unwrap();
    assert_eq!(cert_received, cert);
    exchange(mobile, daemon);
}

fn initiate_from_daemon(kem: Kem, cert: &[u8], response_cert: &[u8]) {
    let m = generate_keypair();
    let d = generate_keypair();
    let seed = generate_pq_seed();
    let (pk, _) = generate_pq_keypair_from_seed_for_algo(kem, &seed);
    let payload = if cert.is_empty() && !response_cert.is_empty() {
        handshake::frame_padded_init_payload(kem, cert, None)
    } else {
        handshake::frame_member_init_payload(kem, cert, None)
    };
    let (pending, request) = HandshakeState::start_initiator_with_kem_and_pq_ek(
        &d.private,
        &m.public,
        &payload,
        kem,
        Some(&pk),
    )
    .unwrap();
    let packets = chunk_handshake_datagram(&request, 1400, 2);
    assert!(packets.len() > 1);
    let request = assemble(&packets);
    assert!(handshake::init_mac1_ok(
        &yip_crypto::cookie::Mac1Key::new(&m.public),
        &request
    ));
    let local = LocalStatic {
        private: &m.private,
        pq_seed: Some(&seed),
    };
    let result = WireHandshake::respond_with_kem(local, &request, response_cert, kem, 3).unwrap();
    assert_eq!(result.remote_static_pub, d.public);
    assert_eq!(result.peer_cert_bytes, cert);
    let response = assemble(&result.response_datagrams);
    assert!(response.len() < request.len());
    let (daemon, cert_received) = pending.read_response(&response).unwrap();
    assert_eq!(cert_received, response_cert);
    exchange(result.session, daemon);
}

#[test]
fn mobile_plain_inits() {
    for kem in KEMS {
        initiate_from_mobile(kem, b"")
    }
}

#[test]
fn daemon_plain_inits() {
    for kem in KEMS {
        initiate_from_daemon(kem, b"", b"")
    }
}

#[test]
fn daemon_padded_root_retry_allows_a_full_member_response() {
    for kem in KEMS {
        initiate_from_daemon(kem, b"", &[0x34; 2048]);
    }
}

#[test]
fn mobile_membership_inits() {
    for kem in KEMS {
        for size in [2, 1350, 2048] {
            initiate_from_mobile(kem, &vec![0x34; size])
        }
    }
}

#[test]
fn daemon_membership_inits() {
    for kem in KEMS {
        for size in [2, 1350, 2048] {
            let cert = vec![0x34; size];
            initiate_from_daemon(kem, &cert, &cert)
        }
    }
}

#[test]
fn mobile_cookie_retries() {
    use yip_core::mobile::handshake::init_ephemeral;
    use yip_crypto::cookie::{reply_tag, Mac1Key};
    use yip_wire::cookie::{decode_init_with_cookie, split_mac1, CookieReply, COOKIE_LEN};
    for kem in KEMS {
        for len in [0, 2, 2048] {
            let cert = vec![0x35; len];
            let mobile = generate_keypair();
            let daemon = generate_keypair();
            let seed = generate_pq_seed();
            let (pk, _) = generate_pq_keypair_from_seed_for_algo(kem, &seed);
            let (mut pending, first) =
                WireHandshake::start_initiator(&mobile.private, &daemon.public, &pk, &cert, 1)
                    .unwrap();
            let cookie = [7; COOKIE_LEN];
            let ephemeral = init_ephemeral(&assemble(&first)).unwrap();
            let tag = reply_tag(&daemon.public, &ephemeral, &cookie);
            let retry = assemble(
                &pending
                    .answer_cookie(&CookieReply { cookie, tag }.encode(), 2)
                    .unwrap(),
            );
            assert!(handshake::init_mac1_ok(
                &Mac1Key::new(&daemon.public),
                &retry
            ));
            // The daemon checks MAC1 on the complete retry, then hands
            // the unwrapped Init to the handshake state machine.
            let body = split_mac1(&retry).unwrap();
            let (outer, msg) = decode_init_with_cookie(body).unwrap();
            assert_eq!(outer, cookie);
            let mut init = vec![0];
            init.extend_from_slice(msg);
            init.extend_from_slice(&retry[body.len()..]);
            let (session, response, peer, payload) =
                HandshakeState::start_responder_with_kem_and_seed(
                    &daemon.private,
                    Some(&seed),
                    &init,
                    &cert,
                    kem,
                )
                .unwrap();
            assert_eq!(peer, mobile.public);
            let (_, inner, received) = handshake::parse_init_payload_with_cookie(&payload).unwrap();
            assert_eq!(outer, inner);
            assert_eq!(received, cert);
            assert!(handshake::parse_init_payload(&payload).is_none());
            let (session_mobile, returned) = pending.complete_initiator(&response).unwrap();
            assert_eq!(returned, cert);
            exchange(session_mobile, session);
        }
    }
}
