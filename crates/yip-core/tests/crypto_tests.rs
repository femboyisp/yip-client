use yip_core::crypto::{
    combine_hybrid_secrets, derive_hybrid_session_key, generate_hybrid_identity,
    generate_mlkem1024_keypair, generate_mlkem768_keypair, mlkem1024_decapsulate,
    mlkem1024_encapsulate, mlkem768_decapsulate, mlkem768_encapsulate, KemAlgorithm,
    MlKem1024Ciphertext, MlKem1024EncapsKey, MlKem768Ciphertext, MlKem768EncapsKey,
    MLKEM1024_CIPHERTEXT_LEN, MLKEM1024_EK_LEN, MLKEM768_CIPHERTEXT_LEN, MLKEM768_EK_LEN,
    MLKEM_SHARED_SECRET_LEN, PROTOCOL_NAME, PROTOCOL_NAME_MLKEM1024, PROTOCOL_NAME_MLKEM512,
    PROTOCOL_NAME_MLKEM768,
};
use yip_core::crypto::{HandshakeResponseMessage, HybridHandshakeNegotiator};

#[test]
fn test_generate_hybrid_identity_produces_valid_keys() {
    let identity = generate_hybrid_identity().expect("failed to generate identity");
    assert_eq!(identity.ed25519_public_bytes().len(), 32);
    assert_eq!(identity.ed25519_secret_bytes().len(), 32);
    assert_eq!(identity.ml_kem_public_bytes().len(), 800); // ML-KEM-512 public key is 800 bytes
    assert_eq!(identity.ml_kem_secret_bytes().len(), 64);

    let ipv6 = identity.overlay_ipv6_address();
    assert!(!ipv6.is_unspecified());

    let octets = ipv6.octets();
    assert_eq!(octets[0], 0xfd, "must be in fd00::/8 ULA space");
    assert!(yip_core::crypto::verify_addr(
        ipv6,
        &identity.ed25519_public_bytes()
    ));
}

#[test]
fn test_generated_identities_are_unique() {
    let id1 = generate_hybrid_identity().expect("id1");
    let id2 = generate_hybrid_identity().expect("id2");

    assert_ne!(id1.ed25519_public_bytes(), id2.ed25519_public_bytes());
    assert_ne!(id1.ml_kem_public_bytes(), id2.ml_kem_public_bytes());
    assert_ne!(id1.overlay_ipv6_address(), id2.overlay_ipv6_address());
}

#[test]
fn test_mlkem768_keypair_generation_encapsulation_and_decapsulation() {
    let (ek, dk) = generate_mlkem768_keypair().expect("keypair generation");
    assert_eq!(ek.as_bytes().len(), MLKEM768_EK_LEN);
    assert_eq!(ek.to_vec().len(), MLKEM768_EK_LEN);

    let (ct, encap_ss) = mlkem768_encapsulate(&ek).expect("encapsulation");
    assert_eq!(ct.as_bytes().len(), MLKEM768_CIPHERTEXT_LEN);
    assert_eq!(ct.to_vec().len(), MLKEM768_CIPHERTEXT_LEN);
    assert_eq!(encap_ss.len(), MLKEM_SHARED_SECRET_LEN);

    let decap_ss = mlkem768_decapsulate(&dk, &ct).expect("decapsulation");
    assert_eq!(decap_ss, encap_ss);

    // Verify debug formatting masks decapsulation key
    let dk_debug = format!("{dk:?}");
    assert!(dk_debug.contains("[REDACTED]"));

    let ek_debug = format!("{ek:?}");
    assert!(ek_debug.contains("MlKem768EncapsKey"));

    let ct_debug = format!("{ct:?}");
    assert!(ct_debug.contains("MlKem768Ciphertext"));
}

#[test]
fn test_mlkem768_tampered_ciphertext_implicit_rejection() {
    let (ek, dk) = generate_mlkem768_keypair().expect("keypair generation");
    let (mut ct, genuine_ss) = mlkem768_encapsulate(&ek).expect("encapsulation");

    // Tamper with several bits of the ciphertext
    ct.0[42] ^= 0x5a;
    ct.0[100] ^= 0xff;

    // FIPS 203 IND-CCA2 requires implicit rejection: decapsulation succeeds without leaking oracle error,
    // but deterministically outputs a pseudorandom secret distinct from genuine_ss
    let tampered_ss = mlkem768_decapsulate(&dk, &ct).expect("implicit rejection output");
    assert_ne!(tampered_ss, genuine_ss);
}

#[test]
fn test_mlkem768_length_validation_errors() {
    let short_bytes = vec![0u8; 100];
    let err_ek = MlKem768EncapsKey::from_bytes(&short_bytes);
    assert!(err_ek.is_err());
    assert!(format!("{err_ek:?}").contains("Invalid ML-KEM-768 encapsulation key length"));

    let err_ct = MlKem768Ciphertext::from_bytes(&short_bytes);
    assert!(err_ct.is_err());
    assert!(format!("{err_ct:?}").contains("Invalid ML-KEM-768 ciphertext length"));
}

#[test]
fn test_mlkem768_fips203_modulus_validation() {
    let (mut ek, _dk) = generate_mlkem768_keypair().expect("keypair generation");

    // FIPS 203 Section 7.2 ByteDecode_12: inject invalid coefficient >= 3329 (e.g. 3333 = 0x0D05)
    // Chunk bytes: chunk[0] = 0x05, chunk[1] = 0x0D -> d0 = 0x05 | (0x0D << 8) = 3333
    ek.0[0] = 0x05;
    ek.0[1] = 0x0d;

    let err = mlkem768_encapsulate(&ek);
    assert!(err.is_err());
    assert!(format!("{err:?}").contains("Invalid FIPS 203 ML-KEM-768 coefficient modulus"));
}

#[test]
fn test_hybrid_secrets_combiner_and_blake3_derivation() {
    let pqc_ss = [0x42u8; 32];
    let x25519_ss = [0x99u8; 32];

    let combined = combine_hybrid_secrets(&pqc_ss, &x25519_ss);
    assert_eq!(combined.len(), 64);
    assert_eq!(&combined[..32], &pqc_ss);
    assert_eq!(&combined[32..], &x25519_ss);

    let k1 = derive_hybrid_session_key(&pqc_ss, &x25519_ss, "tunnel-a");
    let k2 = derive_hybrid_session_key(&pqc_ss, &x25519_ss, "tunnel-b");
    let k3 = derive_hybrid_session_key(&pqc_ss, &[0x98u8; 32], "tunnel-a");

    // Different contexts must derive separate keys
    assert_ne!(k1, k2);
    // Different Diffie-Hellman secrets must derive separate keys
    assert_ne!(k1, k3);
}

#[test]
fn test_hybrid_wire_handshake_mlkem768_negotiation() {
    // Initiator starts handshake with ML-KEM-768 preference
    let (init_msg, pending) =
        HybridHandshakeNegotiator::initiate(KemAlgorithm::MlKem768).expect("initiator start");
    assert_eq!(init_msg.kem_algorithm, KemAlgorithm::MlKem768);
    assert_eq!(init_msg.kem_encaps_key.len(), MLKEM768_EK_LEN);

    // Responder receives init, encapsulates ML-KEM-768, and derives session key
    let (resp_msg, responder_session_key) =
        HybridHandshakeNegotiator::respond(&init_msg).expect("responder respond");
    assert_eq!(resp_msg.negotiated_kem, KemAlgorithm::MlKem768);
    assert_eq!(resp_msg.kem_ciphertext.len(), MLKEM768_CIPHERTEXT_LEN);

    // Initiator completes handshake
    let initiator_result =
        HybridHandshakeNegotiator::complete(pending, &resp_msg).expect("initiator complete");

    // Both parties arrive at byte-for-byte identical hybrid session key
    assert_eq!(initiator_result.session_key, responder_session_key);
    assert_eq!(initiator_result.negotiated_kem, KemAlgorithm::MlKem768);
    assert_eq!(initiator_result.security_bits, 320);
    assert!(!initiator_result.session_fingerprint.is_empty());
}

#[test]
fn test_hybrid_wire_handshake_mlkem512_negotiation() {
    // Initiator starts handshake with ML-KEM-512
    let (init_msg, pending) =
        HybridHandshakeNegotiator::initiate(KemAlgorithm::MlKem512).expect("initiator start");
    assert_eq!(init_msg.kem_algorithm, KemAlgorithm::MlKem512);
    assert_eq!(init_msg.kem_encaps_key.len(), 800);

    // Responder receives init, encapsulates ML-KEM-512, and derives session key
    let (resp_msg, responder_session_key) =
        HybridHandshakeNegotiator::respond(&init_msg).expect("responder respond");
    assert_eq!(resp_msg.negotiated_kem, KemAlgorithm::MlKem512);
    assert_eq!(resp_msg.kem_ciphertext.len(), 768);

    // Initiator completes handshake
    let initiator_result =
        HybridHandshakeNegotiator::complete(pending, &resp_msg).expect("initiator complete");

    // Both parties arrive at byte-for-byte identical hybrid session key
    assert_eq!(initiator_result.session_key, responder_session_key);
    assert_eq!(initiator_result.negotiated_kem, KemAlgorithm::MlKem512);
    assert_eq!(initiator_result.security_bits, 256);
}

#[test]
fn test_hybrid_wire_handshake_tampered_response_derives_different_key() {
    let (init_msg, pending) =
        HybridHandshakeNegotiator::initiate(KemAlgorithm::MlKem768).expect("initiator start");
    let (mut resp_msg, responder_session_key) =
        HybridHandshakeNegotiator::respond(&init_msg).expect("responder respond");

    // Adversary tampers with peer x25519 public key
    resp_msg.peer_x25519_public[0] ^= 0x01;

    let initiator_result =
        HybridHandshakeNegotiator::complete(pending, &resp_msg).expect("initiator complete");
    assert_ne!(initiator_result.session_key, responder_session_key);
}

#[test]
fn test_hybrid_wire_handshake_error_handling() {
    let (_init_msg, pending) =
        HybridHandshakeNegotiator::initiate(KemAlgorithm::MlKem768).expect("initiator start");

    // Malformed ciphertext in response
    let invalid_resp = HandshakeResponseMessage {
        peer_x25519_public: [0u8; 32],
        negotiated_kem: KemAlgorithm::MlKem768,
        kem_ciphertext: vec![0u8; 10], // Corrupt length
    };

    let err = HybridHandshakeNegotiator::complete(pending, &invalid_resp);
    assert!(err.is_err());
}

#[test]
fn test_kem_algorithm_metadata_and_serde() {
    let algo768 = KemAlgorithm::MlKem768;
    assert_eq!(algo768.as_str(), "ML-KEM-768");
    assert_eq!(algo768.ek_len(), MLKEM768_EK_LEN);
    assert_eq!(algo768.ct_len(), MLKEM768_CIPHERTEXT_LEN);
    assert_eq!(algo768.total_security_bits(), 320);
    assert!(algo768.security_category().contains("Level 3"));

    let algo512 = KemAlgorithm::MlKem512;
    assert_eq!(algo512.as_str(), "ML-KEM-512");
    assert_eq!(algo512.ek_len(), 800);
    assert_eq!(algo512.ct_len(), 768);
    assert_eq!(algo512.total_security_bits(), 256);
    assert!(algo512.security_category().contains("Level 1"));

    let algo1024 = KemAlgorithm::MlKem1024;
    assert_eq!(algo1024.as_str(), "ML-KEM-1024");
    assert_eq!(algo1024.ek_len(), MLKEM1024_EK_LEN);
    assert_eq!(algo1024.ct_len(), MLKEM1024_CIPHERTEXT_LEN);
    assert_eq!(algo1024.total_security_bits(), 384);
    assert!(algo1024.security_category().contains("Level 5"));

    // Serde roundtrip
    let json768 = serde_json::to_string(&algo768).expect("json serialize");
    assert_eq!(json768, "\"ML-KEM-768\"");
    let de768: KemAlgorithm = serde_json::from_str(&json768).expect("json deserialize");
    assert_eq!(de768, algo768);

    let json512 = serde_json::to_string(&algo512).expect("json serialize");
    assert_eq!(json512, "\"ML-KEM-512\"");
    let de512: KemAlgorithm = serde_json::from_str(&json512).expect("json deserialize");
    assert_eq!(de512, algo512);

    let json1024 = serde_json::to_string(&algo1024).expect("json serialize");
    assert_eq!(json1024, "\"ML-KEM-1024\"");
    let de1024: KemAlgorithm = serde_json::from_str(&json1024).expect("json deserialize");
    assert_eq!(de1024, algo1024);

    // Protocol names
    assert_eq!(PROTOCOL_NAME, PROTOCOL_NAME_MLKEM768);
    assert!(PROTOCOL_NAME_MLKEM1024.starts_with(b"PQNoise_IKpsk2_25519_MLKEM1024"));
    assert!(PROTOCOL_NAME_MLKEM512.starts_with(b"PQNoise_IKpsk2_25519_MLKEM512"));
}

#[test]
fn test_mlkem1024_keypair_generation_encapsulation_and_decapsulation() {
    let (ek, dk) = generate_mlkem1024_keypair().expect("keypair generation");
    assert_eq!(ek.as_bytes().len(), MLKEM1024_EK_LEN);
    assert_eq!(ek.to_vec().len(), MLKEM1024_EK_LEN);

    let (ct, encap_ss) = mlkem1024_encapsulate(&ek).expect("encapsulation");
    assert_eq!(ct.as_bytes().len(), MLKEM1024_CIPHERTEXT_LEN);
    assert_eq!(ct.to_vec().len(), MLKEM1024_CIPHERTEXT_LEN);
    assert_eq!(encap_ss.len(), MLKEM_SHARED_SECRET_LEN);

    let decap_ss = mlkem1024_decapsulate(&dk, &ct).expect("decapsulation");
    assert_eq!(decap_ss, encap_ss);

    // Verify debug formatting masks decapsulation key
    let dk_debug = format!("{dk:?}");
    assert!(dk_debug.contains("[REDACTED]"));

    let ek_debug = format!("{ek:?}");
    assert!(ek_debug.contains("MlKem1024EncapsKey"));

    let ct_debug = format!("{ct:?}");
    assert!(ct_debug.contains("MlKem1024Ciphertext"));
}

#[test]
fn test_mlkem1024_tampered_ciphertext_implicit_rejection() {
    let (ek, dk) = generate_mlkem1024_keypair().expect("keypair generation");
    let (mut ct, genuine_ss) = mlkem1024_encapsulate(&ek).expect("encapsulation");

    // Tamper with several bits of the ciphertext
    ct.0[42] ^= 0x5a;
    ct.0[100] ^= 0xff;

    // FIPS 203 IND-CCA2 requires implicit rejection
    let tampered_ss = mlkem1024_decapsulate(&dk, &ct).expect("implicit rejection output");
    assert_ne!(tampered_ss, genuine_ss);
}

#[test]
fn test_mlkem1024_length_validation_errors() {
    let short_bytes = vec![0u8; 100];
    let err_ek = MlKem1024EncapsKey::from_bytes(&short_bytes);
    assert!(err_ek.is_err());
    assert!(format!("{err_ek:?}").contains("Invalid ML-KEM-1024 encapsulation key length"));

    let err_ct = MlKem1024Ciphertext::from_bytes(&short_bytes);
    assert!(err_ct.is_err());
    assert!(format!("{err_ct:?}").contains("Invalid ML-KEM-1024 ciphertext length"));
}

#[test]
fn test_mlkem1024_fips203_modulus_validation() {
    let (mut ek, _dk) = generate_mlkem1024_keypair().expect("keypair generation");

    // FIPS 203 Section 7.2 ByteDecode_12: inject invalid coefficient >= 3329 (e.g. 3333 = 0x0D05)
    ek.0[0] = 0x05;
    ek.0[1] = 0x0d;

    let err = mlkem1024_encapsulate(&ek);
    assert!(err.is_err());
    assert!(format!("{err:?}").contains("Invalid FIPS 203 ML-KEM-1024 coefficient modulus"));
}

#[test]
fn test_hybrid_handshake_full_flow_mlkem1024() {
    // 1. Client initiates proposing ML-KEM-1024
    let (init, pending) =
        HybridHandshakeNegotiator::initiate(KemAlgorithm::MlKem1024).expect("initiate");
    assert_eq!(init.kem_algorithm, KemAlgorithm::MlKem1024);
    assert_eq!(init.kem_encaps_key.len(), MLKEM1024_EK_LEN);

    // 2. Peer responds
    let (resp, peer_session_key) = HybridHandshakeNegotiator::respond(&init).expect("respond");
    assert_eq!(resp.negotiated_kem, KemAlgorithm::MlKem1024);
    assert_eq!(resp.kem_ciphertext.len(), MLKEM1024_CIPHERTEXT_LEN);

    // 3. Client completes
    let client_result =
        HybridHandshakeNegotiator::complete(pending, &resp).expect("client complete");
    assert_eq!(client_result.negotiated_kem, KemAlgorithm::MlKem1024);
    assert_eq!(client_result.session_key, peer_session_key);
    assert_eq!(client_result.security_bits, 384);
}
