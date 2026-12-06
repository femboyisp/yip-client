use yip_core::crypto::{
    derive_overlay_ipv6, node_addr, verify_addr, HandshakeResponseMessage,
    HybridHandshakeNegotiator, KemAlgorithm, MLKEM1024_CIPHERTEXT_LEN, MLKEM1024_EK_LEN,
    MLKEM768_CIPHERTEXT_LEN, MLKEM768_EK_LEN, MLKEM_SHARED_SECRET_LEN, PROTOCOL_NAME,
    PROTOCOL_NAME_MLKEM1024, PROTOCOL_NAME_MLKEM512, PROTOCOL_NAME_MLKEM768,
};

#[test]
fn test_overlay_ipv6_derivation_and_verification() {
    let pk = [7u8; 32];
    let addr = derive_overlay_ipv6(&pk);
    assert_eq!(addr.octets()[0], 0xfd, "must be in fd00::/8 ULA space");
    assert_eq!(addr, node_addr(&pk));
    assert!(verify_addr(addr, &pk));
    assert!(!verify_addr(addr, &[8u8; 32]));
}

#[test]
fn test_yip_crypto_pq_encapsulation_and_decapsulation() {
    for algo in [
        yip_crypto::PqKemAlgorithm::MlKem512,
        yip_crypto::PqKemAlgorithm::MlKem768,
        yip_crypto::PqKemAlgorithm::MlKem1024,
    ] {
        let (ek, dk) = yip_crypto::generate_pq_keypair_for_algo(algo);
        assert_eq!(ek.as_bytes().len(), algo.encaps_key_len());
        let (ct, encap_ss) = yip_crypto::pq_encapsulate(&ek).expect("encapsulate");
        assert_eq!(ct.as_bytes().len(), algo.ciphertext_len());
        assert_eq!(encap_ss.len(), MLKEM_SHARED_SECRET_LEN);

        let decap_ss = yip_crypto::pq_decapsulate(&dk, &ct).expect("decapsulate");
        assert_eq!(decap_ss, encap_ss);
    }
}

#[test]
fn test_kem_algorithm_metadata_and_serde() {
    assert_eq!(KemAlgorithm::MlKem512.as_str(), "ML-KEM-512");
    assert_eq!(KemAlgorithm::MlKem768.as_str(), "ML-KEM-768");
    assert_eq!(KemAlgorithm::MlKem1024.as_str(), "ML-KEM-1024");
    assert_eq!(KemAlgorithm::MlKem768.ek_len(), MLKEM768_EK_LEN);
    assert_eq!(KemAlgorithm::MlKem768.ct_len(), MLKEM768_CIPHERTEXT_LEN);
    assert_eq!(KemAlgorithm::MlKem1024.ek_len(), MLKEM1024_EK_LEN);
    assert_eq!(KemAlgorithm::MlKem1024.ct_len(), MLKEM1024_CIPHERTEXT_LEN);
    assert_eq!(KemAlgorithm::MlKem512.total_security_bits(), 256);
    assert_eq!(KemAlgorithm::MlKem768.total_security_bits(), 320);
    assert_eq!(KemAlgorithm::MlKem1024.total_security_bits(), 384);
    assert!(KemAlgorithm::MlKem768
        .security_category()
        .contains("Level 3"));

    assert_eq!(
        PROTOCOL_NAME,
        b"PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3"
    );
    assert_eq!(PROTOCOL_NAME_MLKEM768, PROTOCOL_NAME);
    assert_eq!(
        PROTOCOL_NAME_MLKEM512,
        b"PQNoise_IKpsk2_25519_MLKEM512_ChaChaPoly_BLAKE3"
    );
    assert_eq!(
        PROTOCOL_NAME_MLKEM1024,
        b"PQNoise_IKpsk2_25519_MLKEM1024_ChaChaPoly_BLAKE3"
    );

    for algo in [
        KemAlgorithm::MlKem512,
        KemAlgorithm::MlKem768,
        KemAlgorithm::MlKem1024,
    ] {
        let json = serde_json::to_string(&algo).expect("serialize");
        let parsed: KemAlgorithm = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, algo);
        let pq: yip_crypto::PqKemAlgorithm = algo.into();
        assert_eq!(KemAlgorithm::from(pq), algo);
    }
}

#[test]
fn test_hybrid_wire_handshake_all_kem_algorithms() {
    for kem in [
        KemAlgorithm::MlKem512,
        KemAlgorithm::MlKem768,
        KemAlgorithm::MlKem1024,
    ] {
        let (init_msg, pending) =
            HybridHandshakeNegotiator::initiate(kem).expect("initiator start");
        assert_eq!(init_msg.kem_algorithm, kem);
        assert_eq!(init_msg.pq_encaps_key.len(), kem.ek_len());

        let (resp_msg, _) = HybridHandshakeNegotiator::respond(&init_msg).expect("responder");
        assert_eq!(resp_msg.negotiated_kem, kem);
        assert_eq!(resp_msg.pq_ciphertext.len(), kem.ct_len());

        let result = HybridHandshakeNegotiator::complete(pending, &resp_msg).expect("complete");
        assert_eq!(result.negotiated_kem, kem);
        assert_eq!(result.security_bits, kem.total_security_bits());
        assert_ne!(result.session_key, [0u8; 32]);
    }
}

#[test]
fn test_hybrid_wire_handshake_error_handling() {
    let (mut init_msg, _) =
        HybridHandshakeNegotiator::initiate(KemAlgorithm::MlKem768).expect("initiate");
    init_msg.pq_encaps_key.truncate(10);
    assert!(HybridHandshakeNegotiator::respond(&init_msg).is_err());

    let (_init_msg, pending) =
        HybridHandshakeNegotiator::initiate(KemAlgorithm::MlKem768).expect("initiate");
    let mismatch_resp = HandshakeResponseMessage {
        negotiated_kem: KemAlgorithm::MlKem512,
        x25519_public: [0u8; 32],
        pq_ciphertext: vec![0u8; KemAlgorithm::MlKem512.ct_len()],
    };
    assert!(HybridHandshakeNegotiator::complete(pending, &mismatch_resp).is_err());

    let (_init_msg, pending2) =
        HybridHandshakeNegotiator::initiate(KemAlgorithm::MlKem768).expect("initiate");
    let bad_len_resp = HandshakeResponseMessage {
        negotiated_kem: KemAlgorithm::MlKem768,
        x25519_public: [0u8; 32],
        pq_ciphertext: vec![0u8; 10],
    };
    assert!(HybridHandshakeNegotiator::complete(pending2, &bad_len_resp).is_err());
}
