use yip_core::certificate::{hex_decode, hex_encode, CertificateStatus, ThresholdCaCoordinator};
use yip_core::profile::{Profile, ProfileStore, RouteMode};

#[test]
fn test_hex_encode_and_decode() {
    let data = b"hello post-quantum threshold mesh!";
    let hex = hex_encode(data);
    assert_eq!(hex_decode(&hex).unwrap(), data);

    // Invalid length
    assert!(hex_decode("abc").is_err());
    // Invalid characters
    assert!(hex_decode("zz").is_err());
}

#[test]
fn test_threshold_coordinator_enrollment_and_frost_verification() {
    let seed = [0x42u8; 32];
    let coordinator = ThresholdCaCoordinator::new(&seed, "https://ca.mesh.local:4443", 2, 3);
    assert_eq!(coordinator.threshold(), 2);
    assert_eq!(coordinator.total_signers(), 3);
    assert_eq!(
        coordinator.coordinator_endpoint(),
        "https://ca.mesh.local:4443"
    );
    assert_eq!(coordinator.root_pubkey().len(), 64); // 32 bytes in hex

    let member_pubkey = hex_encode(&[0x11u8; 32]);
    let member_sign_pubkey = hex_encode(&[0x22u8; 32]);
    let network_id = hex_encode(&[0x99u8; 16]);

    let now_secs = 1_700_000_000;
    let ttl_secs = 86_400; // 24 hours

    let cert = coordinator
        .enroll(
            &member_pubkey,
            &member_sign_pubkey,
            &network_id,
            now_secs,
            ttl_secs,
        )
        .expect("enrollment should succeed");

    assert_eq!(cert.version, 1);
    assert_eq!(cert.not_before, now_secs);
    assert_eq!(cert.not_after, now_secs + ttl_secs);
    assert!(!cert.is_revoked);

    // Verify valid signature against coordinator's root group public key
    let verify_res = cert.verify_frost_quorum(coordinator.root_pubkey(), now_secs + 100, 30);
    assert!(verify_res.is_ok());

    // Status is Valid
    assert_eq!(
        cert.status(coordinator.root_pubkey(), now_secs + 100, 30),
        CertificateStatus::Valid
    );
}

#[test]
fn test_frost_verification_failures() {
    let seed1 = [0x42u8; 32];
    let seed2 = [0x77u8; 32];
    let coord1 = ThresholdCaCoordinator::new(&seed1, "https://ca1", 2, 3);
    let coord2 = ThresholdCaCoordinator::new(&seed2, "https://ca2", 2, 3);

    let member_pk = hex_encode(&[0x01u8; 32]);
    let sign_pk = hex_encode(&[0x02u8; 32]);
    let net_id = hex_encode(&[0x03u8; 16]);

    let now = 1_000_000;
    let ttl = 10_000;

    let mut cert = coord1
        .enroll(&member_pk, &sign_pk, &net_id, now, ttl)
        .unwrap();

    // 1. Wrong root group public key
    assert!(cert
        .verify_frost_quorum(coord2.root_pubkey(), now + 100, 0)
        .is_err());
    assert_eq!(
        cert.status(coord2.root_pubkey(), now + 100, 0),
        CertificateStatus::InvalidSignature
    );

    // 2. Corrupted signature
    let orig_sig = cert.ca_sig.clone();
    cert.ca_sig = hex_encode(&[0x99u8; 64]);
    assert!(cert
        .verify_frost_quorum(coord1.root_pubkey(), now + 100, 0)
        .is_err());
    cert.ca_sig = orig_sig;

    // 3. Not yet valid (clock skew exceeded)
    assert!(cert
        .verify_frost_quorum(coord1.root_pubkey(), now - 500, 60)
        .is_err());

    // 4. Expired
    assert!(cert
        .verify_frost_quorum(coord1.root_pubkey(), now + ttl + 500, 60)
        .is_err());
    assert_eq!(
        cert.status(coord1.root_pubkey(), now + ttl + 500, 60),
        CertificateStatus::Expired
    );

    // 5. Revocation
    cert.revoke("Compromised session private key".to_string());
    assert!(cert.is_revoked);
    let rev_err = cert
        .verify_frost_quorum(coord1.root_pubkey(), now + 100, 0)
        .unwrap_err();
    assert!(format!("{rev_err}").contains("Compromised session private key"));
    assert_eq!(
        cert.status(coord1.root_pubkey(), now + 100, 0),
        CertificateStatus::Revoked {
            reason: "Compromised session private key".to_string()
        }
    );
}

#[test]
fn test_70_percent_ttl_auto_renewal_evaluation() {
    let seed = [0x55u8; 32];
    let coord = ThresholdCaCoordinator::new(&seed, "https://ca", 2, 3);

    let member_pk = hex_encode(&[0xaa; 32]);
    let sign_pk = hex_encode(&[0xbb; 32]);
    let net_id = hex_encode(&[0xcc; 16]);

    let not_before = 1000;
    let ttl = 100; // total_ttl = 100s

    let cert = coord
        .enroll(&member_pk, &sign_pk, &net_id, not_before, ttl)
        .unwrap();

    // at 1000s (0% elapsed) -> not due
    assert!(!cert.is_due_for_renewal(1000));
    assert_eq!(cert.renewal_progress(1000), 0.0);
    assert_eq!(cert.ttl_remaining_secs(1000), 100);

    // at 1050s (50% elapsed) -> not due
    assert!(!cert.is_due_for_renewal(1050));
    assert_eq!(cert.renewal_progress(1050), 50.0);
    assert_eq!(cert.ttl_remaining_secs(1050), 50);

    // at 1069s (69% elapsed) -> not due
    assert!(!cert.is_due_for_renewal(1069));
    assert_eq!(cert.renewal_progress(1069), 69.0);

    // at 1070s (70% elapsed) -> DUE!
    assert!(cert.is_due_for_renewal(1070));
    assert_eq!(cert.renewal_progress(1070), 70.0);
    assert_eq!(
        cert.status(coord.root_pubkey(), 1070, 0),
        CertificateStatus::DueForRenewal
    );

    // at 1085s (85% elapsed) -> due
    assert!(cert.is_due_for_renewal(1085));

    // renewal
    let renewed = coord
        .renew(&cert, 1070, 100)
        .expect("renewal should succeed");
    assert_eq!(renewed.not_before, 1070);
    assert_eq!(renewed.not_after, 1170);
    assert!(renewed
        .verify_frost_quorum(coord.root_pubkey(), 1070, 0)
        .is_ok());

    // renewing revoked cert fails
    let mut revoked = cert.clone();
    revoked.revoke("Test revocation".to_string());
    assert!(coord.renew(&revoked, 1070, 100).is_err());
}

#[test]
fn test_profile_store_certificate_auto_renewal_lifecycle() {
    let temp_dir = tempfile::tempdir().unwrap();
    let config_path = temp_dir.path().join("profiles.json");
    let mut store = ProfileStore::new(config_path);

    let seed = [0x88u8; 32];
    let coord = ThresholdCaCoordinator::new(&seed, "https://coordinator.yip.mesh", 2, 3);

    let mut profile = Profile::new(
        "MeshCA".to_string(),
        "net-frost-99".to_string(),
        RouteMode::MeshOnly,
    );
    let prof_id = profile.id.clone();

    // 1. Enroll and attach certificate
    let cert = coord
        .enroll(
            &hex_encode(&[0x12; 32]),
            &hex_encode(&[0x34; 32]),
            &hex_encode(&[0x56; 16]),
            1000,
            100,
        )
        .unwrap();

    profile.certificate = Some(cert);
    profile.ca_server = Some(coord.coordinator_endpoint().to_string());
    profile.ca_root_pubkey = Some(coord.root_pubkey().to_string());

    store.add(profile).unwrap();

    // 2. Before 70% (e.g. 1050s, 50% elapsed) -> no renewals triggered
    let renewed = store.check_and_renew_certificates(1050, &coord, 100);
    assert!(renewed.is_empty());

    // 3. At 70% (1070s) -> auto-renewal triggered!
    let renewed = store.check_and_renew_certificates(1070, &coord, 100);
    assert_eq!(renewed, vec![prof_id.clone()]);

    let updated_prof = store.get(&prof_id).unwrap();
    let updated_cert = updated_prof.certificate.as_ref().unwrap();
    assert_eq!(updated_cert.not_before, 1070);
    assert_eq!(updated_cert.not_after, 1170);

    // 4. Revocation
    let revoked = store
        .revoke_profile_certificate(&prof_id, "Compromised key".to_string())
        .unwrap();
    assert!(revoked);

    let revoked_prof = store.get(&prof_id).unwrap();
    let revoked_cert = revoked_prof.certificate.as_ref().unwrap();
    assert!(revoked_cert.is_revoked);
    assert_eq!(
        revoked_cert.revocation_reason.as_deref(),
        Some("Compromised key")
    );
}

#[test]
fn test_certificate_tags_and_validation_edge_cases() {
    let seed = [0x99u8; 32];
    let coord = ThresholdCaCoordinator::new(&seed, "https://ca.test", 2, 3);

    let member_pk = hex_encode(&[0xaa; 32]);
    let sign_pk = hex_encode(&[0xbb; 32]);
    let net_id = hex_encode(&[0xcc; 16]);

    let mut cert = coord
        .enroll(&member_pk, &sign_pk, &net_id, 1000, 100)
        .unwrap();

    // Attach tags
    cert.tags.push((1, hex_encode(b"admin-role")));
    cert.tags.push((2, hex_encode(b"vip-tier")));

    // Re-sign with tags
    let body = cert.signing_body().unwrap();
    assert!(body.len() > 100);

    // Bad pubkey lengths
    let mut bad_cert = cert.clone();
    bad_cert.member_pubkey = "1234".to_string(); // not 32 bytes
    assert!(bad_cert.signing_body().is_err());

    let mut bad_sign_cert = cert.clone();
    bad_sign_cert.member_sign_pubkey = "1234".to_string();
    assert!(bad_sign_cert.signing_body().is_err());

    let mut bad_net_cert = cert.clone();
    bad_net_cert.network_id = "1234".to_string();
    assert!(bad_net_cert.signing_body().is_err());

    // Bad root pubkey length
    assert!(cert.verify_frost_quorum("1234", 1050, 0).is_err());
    assert!(cert.verify_signature("1234").is_err());

    // Bad signature hex length
    let mut bad_sig_cert = cert.clone();
    bad_sig_cert.ca_sig = "1234".to_string();
    assert!(bad_sig_cert.verify_signature(coord.root_pubkey()).is_err());

    // Attach certificate to nonexistent profile
    let temp_dir = tempfile::tempdir().unwrap();
    let mut store = ProfileStore::new(temp_dir.path().join("profiles.json"));
    let attached = store
        .attach_certificate("nonexistent", cert.clone())
        .unwrap();
    assert!(!attached);

    // Revoke nonexistent profile
    let revoked = store
        .revoke_profile_certificate("nonexistent", "reason".to_string())
        .unwrap();
    assert!(!revoked);

    // Total TTL = 0 edge case
    let mut zero_ttl_cert = cert.clone();
    zero_ttl_cert.not_after = zero_ttl_cert.not_before;
    assert!(!zero_ttl_cert.is_due_for_renewal(1000));
    assert_eq!(zero_ttl_cert.renewal_progress(1000), 100.0);
}
