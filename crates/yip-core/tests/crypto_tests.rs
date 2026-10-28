use yip_core::crypto::generate_hybrid_identity;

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
    assert_eq!(octets[0], 0xfd);
    assert_eq!(octets[1], 0x00);
    assert_eq!(octets[2], 0x79); // 'y'
    assert_eq!(octets[3], 0x69); // 'i'
    assert_eq!(octets[4], 0x70); // 'p'
}

#[test]
fn test_generated_identities_are_unique() {
    let id1 = generate_hybrid_identity().expect("id1");
    let id2 = generate_hybrid_identity().expect("id2");

    assert_ne!(id1.ed25519_public_bytes(), id2.ed25519_public_bytes());
    assert_ne!(id1.ml_kem_public_bytes(), id2.ml_kem_public_bytes());
    assert_ne!(id1.overlay_ipv6_address(), id2.overlay_ipv6_address());
}
