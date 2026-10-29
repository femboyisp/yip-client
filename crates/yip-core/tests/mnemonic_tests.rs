use yip_core::mnemonic::{
    create_backup_quiz, generate_mnemonic_phrase, generate_node_mnemonic_full,
    validate_mnemonic_phrase, verify_quiz_answers,
};

#[test]
fn test_generate_and_validate_24_word_mnemonic() {
    let result = generate_node_mnemonic_full(None).expect("generate mnemonic");
    assert_eq!(result.word_count, 24);
    assert_eq!(result.words.len(), 24);
    assert!(result.checksum_valid);
    assert!(result.overlay_ipv6.starts_with("fd00:7969:70"));
    assert_eq!(result.node_ed25519_pubkey.len(), 64);
    assert_eq!(result.node_mlkem768_pubkey_fingerprint.len(), 16);

    // Validate generated phrase
    let val = validate_mnemonic_phrase(&result.phrase);
    assert!(val.valid);
    assert!(val.checksum_valid);
    assert_eq!(val.word_count, 24);
    assert_eq!(val.derived_ipv6.unwrap(), result.overlay_ipv6);
    assert_eq!(val.derived_pubkey.unwrap(), result.node_ed25519_pubkey);
}

#[test]
fn test_mnemonic_validation_failures() {
    // Bad word count
    let short_phrase = "abandon abandon abandon";
    let val_short = validate_mnemonic_phrase(short_phrase);
    assert!(!val_short.valid);
    assert!(val_short.error.unwrap().contains("Invalid word count"));

    // Invalid word not in BIP-39 dictionary
    let invalid_word_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notabip39word";
    let val_word = validate_mnemonic_phrase(invalid_word_phrase);
    assert!(!val_word.valid);
    assert!(val_word
        .error
        .unwrap()
        .contains("BIP-39 checksum or word validation failed"));

    // Invalid checksum (24 words, but bad final checksum word)
    let bad_checksum = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    let val_sum = validate_mnemonic_phrase(bad_checksum);
    assert!(!val_sum.valid);
    assert!(!val_sum.checksum_valid);
}

#[test]
fn test_create_and_verify_backup_quiz() {
    let result = generate_node_mnemonic_full(None).unwrap();
    let quiz = create_backup_quiz(&result.phrase, 3).expect("create quiz");

    assert_eq!(quiz.questions.len(), 3);
    for q in &quiz.questions {
        assert!(q.slot >= 1 && q.slot <= 24);
        assert_eq!(q.options.len(), 4);
        assert!(q.options.contains(&q.correct_word));
        assert_eq!(result.words[q.slot - 1], q.correct_word);
    }

    // Verify correct answers
    let correct_answers: Vec<(usize, &str)> = quiz
        .questions
        .iter()
        .map(|q| (q.slot, q.correct_word.as_str()))
        .collect();
    assert!(verify_quiz_answers(&result.phrase, &correct_answers));

    // Verify with one wrong answer
    let wrong_answers = vec![(quiz.questions[0].slot, "wrongword")];
    assert!(!verify_quiz_answers(&result.phrase, &wrong_answers));

    // Verify empty answers
    assert!(!verify_quiz_answers(&result.phrase, &[]));
}

#[test]
fn test_deterministic_derivation_with_passphrase() {
    let mnemonic = generate_mnemonic_phrase().unwrap();
    let words: Vec<String> = mnemonic.words().map(|s| s.to_string()).collect();
    let phrase = words.join(" ");

    let (ip1, ed1, kem1) = yip_core::mnemonic::derive_node_credentials(&mnemonic, "pass1");
    let (ip2, ed2, kem2) = yip_core::mnemonic::derive_node_credentials(&mnemonic, "pass1");
    let (ip3, ed3, kem3) = yip_core::mnemonic::derive_node_credentials(&mnemonic, "pass2");

    // Same passphrase yields identical keys
    assert_eq!(ip1, ip2);
    assert_eq!(ed1, ed2);
    assert_eq!(kem1, kem2);

    // Different passphrase yields distinct keys
    assert_ne!(ip1, ip3);
    assert_ne!(ed1, ed3);
    assert_ne!(kem1, kem3);

    // restore_node_identity matches derive_node_credentials
    let (ip_restored, ed_restored, kem_restored) =
        yip_core::mnemonic::restore_node_identity(&phrase, Some("pass1")).unwrap();
    assert_eq!(ip1, ip_restored);
    assert_eq!(ed1, ed_restored);
    assert_eq!(kem1, kem_restored);
}
