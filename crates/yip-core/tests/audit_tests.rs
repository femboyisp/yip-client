use yip_core::audit::{
    AuditEventType, AuditLevel, AuditLogEntry, CryptoAuditStore, KeylogExporter, PcapngBuilder,
    SessionKeyEntry, WiresharkDissectorExporter,
};

#[test]
fn test_audit_store_ring_buffer_retention() {
    let mut store = CryptoAuditStore::new(5);
    assert_eq!(store.capacity(), 5);

    for i in 0..10 {
        store.record_event(
            if i % 2 == 0 {
                AuditLevel::Info
            } else {
                AuditLevel::Warn
            },
            AuditEventType::EpochRotation,
            format!("peer-{i}"),
            Some(format!("node-{i}")),
            Some(i as u64),
            "ML-KEM-768",
            format!("Rotated to epoch {i}"),
            serde_json::json!({ "index": i }),
        );
    }

    assert_eq!(store.len(), 5);

    // Oldest surviving entry should be peer-5
    let entries = store.entries();
    assert_eq!(entries.len(), 5);
    assert_eq!(entries[0].peer_id, "peer-5");
    assert_eq!(entries[4].peer_id, "peer-9");

    // Clear store
    store.clear();
    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
}

#[test]
fn test_audit_store_filtering_permutations() {
    let mut store = CryptoAuditStore::new(20);

    store.record(AuditLogEntry {
        id: "entry-001".to_string(),
        timestamp_ms: 1000,
        level: AuditLevel::Info,
        event_type: AuditEventType::KemRenegotiation,
        peer_id: "peer-alpha".to_string(),
        peer_name: Some("gateway-1".to_string()),
        epoch: Some(1),
        kem_algo: "ML-KEM-768".to_string(),
        summary: "Hybrid handshake completed".to_string(),
        details: serde_json::json!({ "cipher": "ChaCha20-Poly1305" }),
    });

    store.record(AuditLogEntry {
        id: "entry-002".to_string(),
        timestamp_ms: 2000,
        level: AuditLevel::Warn,
        event_type: AuditEventType::AntiReplayAlert,
        peer_id: "peer-beta".to_string(),
        peer_name: None,
        epoch: Some(1),
        kem_algo: "ML-KEM-768".to_string(),
        summary: "Out-of-window packet detected".to_string(),
        details: serde_json::json!({ "counter": 999 }),
    });

    store.record(AuditLogEntry {
        id: "entry-003".to_string(),
        timestamp_ms: 3000,
        level: AuditLevel::SecCrit,
        event_type: AuditEventType::FrostCertUpdate,
        peer_id: "coordinator".to_string(),
        peer_name: Some("ca.mesh".to_string()),
        epoch: Some(2),
        kem_algo: "ML-KEM-1024".to_string(),
        summary: "Quorum signed certificate updated".to_string(),
        details: serde_json::json!({ "quorum": "2/3" }),
    });

    // Level filter
    assert_eq!(store.filter(Some(AuditLevel::Info), None, None).len(), 1);
    assert_eq!(store.filter(Some(AuditLevel::Warn), None, None).len(), 1);
    assert_eq!(store.filter(Some(AuditLevel::SecCrit), None, None).len(), 1);

    // Timestamp filter
    assert_eq!(store.filter(None, None, Some(1500)).len(), 2);
    assert_eq!(store.filter(None, None, Some(2500)).len(), 1);
    assert_eq!(store.filter(None, None, Some(3500)).len(), 0);

    // Text query filter
    assert_eq!(store.filter(None, Some("gateway-1"), None).len(), 1);
    assert_eq!(store.filter(None, Some("out-of-window"), None).len(), 1);
    assert_eq!(store.filter(None, Some("1024"), None).len(), 1);
    assert_eq!(store.filter(None, Some("nonexistent"), None).len(), 0);
}

#[test]
fn test_audit_export_csv_and_json_fidelity() {
    let mut store = CryptoAuditStore::new(10);
    store.record(AuditLogEntry {
        id: "log-1".to_string(),
        timestamp_ms: 1700000000000,
        level: AuditLevel::SecCrit,
        event_type: AuditEventType::KeylogExport,
        peer_id: "peer-audit".to_string(),
        peer_name: Some("Audit Node".to_string()),
        epoch: Some(42),
        kem_algo: "ML-KEM-768".to_string(),
        summary: "Exported forward-secrecy keylog with, comma".to_string(),
        details: serde_json::json!({ "entries": 3 }),
    });

    let csv = store.export_csv(None, None);
    assert!(csv.contains("\"Exported forward-secrecy keylog with, comma\""));
    assert!(csv.contains("SEC_CRIT"));
    assert!(csv.contains("KEYLOG_EXPORT"));

    let json = store.export_json(None, None).expect("JSON serialization");
    let parsed: Vec<AuditLogEntry> = serde_json::from_str(&json).expect("JSON deserialization");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].epoch, Some(42));
    assert_eq!(parsed[0].level, AuditLevel::SecCrit);
    assert_eq!(parsed[0].event_type, AuditEventType::KeylogExport);
}

#[test]
fn test_keylog_generation_formats() {
    let entries = vec![
        SessionKeyEntry {
            peer_id: "0102030405060708090a0b0c0d0e0f10".to_string(),
            peer_name: Some("remote-edge".to_string()),
            epoch: 5,
            cipher_suite: "ChaCha20Poly1305".to_string(),
            client_random: [0xaa; 32],
            traffic_secret: [0xbb; 32],
        },
        SessionKeyEntry {
            peer_id: "1112131415161718191a1b1c1d1e1f20".to_string(),
            peer_name: None,
            epoch: 6,
            cipher_suite: "AES256GCM".to_string(),
            client_random: [0xcc; 32],
            traffic_secret: [0xdd; 32],
        },
    ];

    let sslkeylog = KeylogExporter::export_sslkeylogfile(&entries);
    let lines: Vec<&str> = sslkeylog.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("CLIENT_TRAFFIC_SECRET_0 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));

    let yip_keylog = KeylogExporter::export_yip_keylog(&entries);
    let yip_lines: Vec<&str> = yip_keylog.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(yip_lines.len(), 2);
    assert!(yip_lines[0].starts_with("YIP_CLIENT_SESSION_KEY 0102030405060708090a0b0c0d0e0f10 5 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
    assert!(yip_lines[0].contains("# peer=remote-edge cipher=ChaCha20Poly1305"));
}

#[test]
fn test_wireshark_lua_dissector_ports_and_fields() {
    let lua = WiresharkDissectorExporter::generate_lua_dissector(&[443, 8443, 9999]);
    assert!(lua.contains("Proto(\"yip\""));
    assert!(lua.contains("f_type"));
    assert!(lua.contains("f_flags"));
    assert!(lua.contains("f_epoch"));
    assert!(lua.contains("f_nonce"));
    assert!(lua.contains("f_sender_id"));
    assert!(lua.contains("f_payload_len"));
    assert!(lua.contains("f_payload"));
    assert!(lua.contains("f_auth_tag"));
    assert!(lua.contains("udp_table:add(443, proto_yip)"));
    assert!(lua.contains("udp_table:add(8443, proto_yip)"));
    assert!(lua.contains("udp_table:add(9999, proto_yip)"));
}

#[test]
fn test_pcapng_rfc9649_binary_layout() {
    let mut builder = PcapngBuilder::new();
    let if_id = builder.add_interface("overlay0", 101, 65535);
    assert_eq!(if_id, 0);

    let sender = [1, 2, 3, 4, 5, 6, 7, 8];
    let auth_tag = [0xee; 16];
    builder.add_sanitized_yip_packet(if_id, 100_000, 2, 10, 101, &sender, 64, &auth_tag);

    let pcap = builder.build();
    assert!(pcap.len() >= 64);

    // Section Header Block (SHB) type: 0x0A0D0D0A
    let shb_type = u32::from_le_bytes(pcap[0..4].try_into().unwrap());
    assert_eq!(shb_type, 0x0A0D0D0A);

    let shb_len = u32::from_le_bytes(pcap[4..8].try_into().unwrap()) as usize;
    let shb_byte_order = u32::from_le_bytes(pcap[8..12].try_into().unwrap());
    assert_eq!(shb_byte_order, 0x1A2E3B4C);

    let shb_end_len = u32::from_le_bytes(pcap[shb_len - 4..shb_len].try_into().unwrap()) as usize;
    assert_eq!(shb_len, shb_end_len);

    // Interface Description Block (IDB) type: 0x00000001
    let idb_offset = shb_len;
    let idb_type = u32::from_le_bytes(pcap[idb_offset..idb_offset + 4].try_into().unwrap());
    assert_eq!(idb_type, 0x00000001);

    let idb_len =
        u32::from_le_bytes(pcap[idb_offset + 4..idb_offset + 8].try_into().unwrap()) as usize;
    let idb_end_len = u32::from_le_bytes(
        pcap[idb_offset + idb_len - 4..idb_offset + idb_len]
            .try_into()
            .unwrap(),
    ) as usize;
    assert_eq!(idb_len, idb_end_len);

    // Enhanced Packet Block (EPB) type: 0x00000006
    let epb_offset = idb_offset + idb_len;
    let epb_type = u32::from_le_bytes(pcap[epb_offset..epb_offset + 4].try_into().unwrap());
    assert_eq!(epb_type, 0x00000006);

    let epb_len =
        u32::from_le_bytes(pcap[epb_offset + 4..epb_offset + 8].try_into().unwrap()) as usize;
    let epb_end_len = u32::from_le_bytes(
        pcap[epb_offset + epb_len - 4..epb_offset + epb_len]
            .try_into()
            .unwrap(),
    ) as usize;
    assert_eq!(epb_len, epb_end_len);
}
