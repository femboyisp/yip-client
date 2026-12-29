use std::fs;
use tempfile::tempdir;
use yip_core::errors::YipError;
use yip_core::profile::{Profile, ProfileStore, RouteMode};

#[test]
fn test_profile_crud_operations() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("profiles.json");
    let mut store = ProfileStore::new(config_path.clone());

    let profile = Profile::new(
        "femboy-mesh".into(),
        "e4f892a0b1c2d3e4".into(),
        RouteMode::MeshOnly,
    );
    let id = profile.id.clone();
    store.add(profile).expect("failed to add profile");

    assert_eq!(store.list().len(), 1);
    assert_eq!(store.get(&id).unwrap().name, "femboy-mesh");

    store
        .set_active(Some(id.clone()))
        .expect("failed to set active");
    assert_eq!(store.get_active().unwrap().id, id);

    store.save().expect("failed to save to disk");

    let loaded = ProfileStore::load(config_path).expect("failed to reload store");
    assert_eq!(loaded.list().len(), 1);
    assert_eq!(loaded.get_active().unwrap().id, id);
}

#[test]
fn test_profile_remove_active_clears_active() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("profiles.json");
    let mut store = ProfileStore::new(config_path);

    let p1 = Profile::new("mesh-1".into(), "net1".into(), RouteMode::MeshOnly);
    let id1 = p1.id.clone();
    store.add(p1).unwrap();

    let p2 = Profile::new("mesh-2".into(), "net2".into(), RouteMode::FullExitNode);
    let id2 = p2.id.clone();
    store.add(p2).unwrap();
    assert_eq!(store.get(&id2).unwrap().name, "mesh-2");

    store.set_active(Some(id1.clone())).unwrap();
    assert_eq!(store.get_active().unwrap().id, id1);

    // Remove active profile -> active profile should become None
    let removed = store.remove(&id1).unwrap();
    assert!(removed);
    assert_eq!(store.get_active(), None);
    assert_eq!(store.list().len(), 1);

    // Remove non-existent profile returns false
    let removed_again = store.remove("non-existent-id").unwrap();
    assert!(!removed_again);
}

#[test]
fn test_set_active_validation() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("profiles.json");
    let mut store = ProfileStore::new(config_path);

    // Setting active to non-existent id returns error
    let res = store.set_active(Some("missing-id".into()));
    assert!(matches!(res, Err(YipError::Profile(_))));

    // Setting active to None succeeds
    assert!(store.set_active(None).is_ok());
    assert_eq!(store.get_active(), None);
}

#[test]
fn test_load_non_existent_file() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("non_existent_dir").join("profiles.json");
    let store = ProfileStore::load(config_path).unwrap();

    assert!(store.list().is_empty());
    assert_eq!(store.get_active(), None);
}

#[test]
fn test_load_corrupted_json() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("corrupted.json");
    fs::write(&config_path, b"not valid json").unwrap();

    let res = ProfileStore::load(config_path);
    assert!(matches!(res, Err(YipError::Profile(_))));
}

#[test]
fn test_profile_update_existing() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("profiles.json");
    let mut store = ProfileStore::new(config_path);

    let mut p1 = Profile::new("mesh-1".into(), "net1".into(), RouteMode::MeshOnly);
    p1.endpoint = Some("1.2.3.4:443".into());
    let id = p1.id.clone();
    store.add(p1).unwrap();

    // Add again with different endpoint
    let mut p1_updated = Profile::new("mesh-1".into(), "net1".into(), RouteMode::FullExitNode);
    p1_updated.endpoint = Some("5.6.7.8:443".into());
    // Adding never replaces: the same id is refused and nothing changes.
    assert!(store.add(p1_updated.clone()).is_err());
    assert_eq!(
        store.get(&id).unwrap().endpoint.as_deref(),
        Some("1.2.3.4:443")
    );
    store.replace(p1_updated).unwrap();

    assert_eq!(store.list().len(), 1);
    let retrieved = store.get(&id).unwrap();
    assert_eq!(retrieved.endpoint.as_deref(), Some("5.6.7.8:443"));
    assert_eq!(retrieved.route_mode, RouteMode::FullExitNode);
}

#[test]
fn test_save_creates_nested_directories_and_atomic_write() {
    let dir = tempdir().unwrap();
    let nested_path = dir.path().join("nested").join("sub").join("profiles.json");
    let mut store = ProfileStore::new(nested_path.clone());

    let profile = Profile::new("test".into(), "net".into(), RouteMode::MeshOnly);
    store.add(profile).unwrap();
    store.save().expect("save should create parent directories");

    assert!(nested_path.exists());
    let loaded = ProfileStore::load(nested_path.clone()).unwrap();
    assert_eq!(loaded.path(), &nested_path);
    assert_eq!(loaded.list().len(), 1);
}

#[test]
fn test_minimal_ui_json_payload_deserialization() {
    let json = r#"{
        "id": "prof-12345",
        "name": "corp-mesh",
        "network_id": "net-555",
        "route_mode": "ExitNode"
    }"#;
    let profile: Profile =
        serde_json::from_str(json).expect("failed to deserialize minimal profile");
    assert_eq!(profile.id, "prof-12345");
    assert_eq!(profile.name, "corp-mesh");
    assert_eq!(profile.route_mode, RouteMode::FullExitNode);
    assert!(profile.daita_enabled);
    assert!(!profile.auto_connect);
    assert_eq!(profile.created_at, "2026-10-27T20:00:00Z");
}

#[test]
fn test_save_relative_path_without_parent() {
    let filename = format!("test_profiles_{}.json", std::process::id());
    let path = std::path::PathBuf::from(&filename);
    let mut store = ProfileStore::new(path.clone());
    let p = Profile::new("rel".into(), "net".into(), RouteMode::MeshOnly);
    store.add(p).unwrap();
    store.save().unwrap();

    assert!(path.exists());
    let loaded = ProfileStore::load(path.clone()).unwrap();
    assert_eq!(loaded.list().len(), 1);

    // Clean up temporary file
    let _ = fs::remove_file(path);
}

#[test]
fn test_profile_and_route_mode_serde() {
    let profile = Profile {
        id: "custom-id".into(),
        name: "test-net".into(),
        network_id: "net-123".into(),
        endpoint: Some("10.0.0.1:443".into()),
        assigned_ip: Some("fd00:yip::1".into()),
        route_mode: RouteMode::FullExitNode,
        split_tunnel: None,
        daita_enabled: false,
        daita_config: None,
        auto_connect: true,
        certificate: None,
        ca_server: None,
        ca_root_pubkey: None,
        member_cert_hex: None,
        roots_hex: None,
        local_private_hex: None,
        local_pq_seed_hex: None,
        member_sign_private_hex: None,
        obf_psk_hex: None,
        control_url: None,
        control_ticket: None,
        control_mesh_id: None,
        control_node_id: None,
        control_sign_private_hex: None,
        relays: Vec::new(),
        exit_gateway_endpoint: None,
        exit_gateway_public_key: None,
        exit_gateway_pq_public_key: None,
        device_name: Some("test-device".into()),
        mdns_enabled: false,
        fec_config: None,
        magic_dns: None,
        mnemonic_backup: None,
        crypto_workers: 4,
        directory_node_id: None,
        created_at: "2026-10-27T20:00:00Z".into(),
    };

    let serialized = serde_json::to_string(&profile).unwrap();
    assert!(serialized.contains("\"route_mode\":\"ExitNode\""));
    assert!(serialized.contains("\"crypto_workers\":4"));
    let deserialized: Profile = serde_json::from_str(&serialized).unwrap();
    assert_eq!(profile, deserialized);
}

#[test]
fn test_profile_crypto_workers_config() {
    let p = Profile::new("mesh".into(), "net".into(), RouteMode::ExitNode).with_crypto_workers(8);
    assert_eq!(p.crypto_workers, 8);
    assert_eq!(p.route_mode, RouteMode::ExitNode);
    assert_eq!(p.route_mode.as_str(), "ExitNode");

    let json = serde_json::to_string(&p).unwrap();
    assert!(json.contains("\"route_mode\":\"ExitNode\""));
    assert!(json.contains("\"crypto_workers\":8"));

    let de: Profile = serde_json::from_str(&json).unwrap();
    assert_eq!(de.crypto_workers, 8);
    assert_eq!(de.route_mode, RouteMode::ExitNode);
}

#[test]
fn test_split_tunnel_config_validation_and_routing() {
    use yip_core::profile::{SplitMode, SplitTunnelConfig};

    // 1. Default config: Exclude mode, disabled
    let default_cfg = SplitTunnelConfig::default();
    assert!(!default_cfg.enabled);
    assert_eq!(default_cfg.mode, SplitMode::Exclude);
    assert!(default_cfg.validate().is_ok());
    // When disabled, all traffic should route through overlay
    assert!(default_cfg.should_route_overlay(Some("1.1.1.1"), Some("example.com"), Some("curl")));

    // 2. Valid Exclude Mode config
    let exclude_cfg = SplitTunnelConfig {
        enabled: true,
        mode: SplitMode::Exclude,
        cidrs: vec![
            "192.168.1.0/24".into(),
            "10.0.0.1".into(),
            "fd00:cafe::/64".into(),
        ],
        domains: vec!["*.netflix.com".into(), "internal.lan".into()],
        apps: vec!["steam".into(), "/usr/bin/obs".into()],
    };
    assert!(exclude_cfg.validate().is_ok());

    // Matches CIDR -> bypass (false)
    assert!(!exclude_cfg.should_route_overlay(Some("192.168.1.50"), None, None));
    assert!(!exclude_cfg.should_route_overlay(Some("10.0.0.1"), None, None));
    assert!(!exclude_cfg.should_route_overlay(Some("fd00:cafe::42"), None, None));
    // Non-matching IP -> route overlay (true)
    assert!(exclude_cfg.should_route_overlay(Some("8.8.8.8"), None, None));

    // Matches Domain -> bypass (false)
    assert!(!exclude_cfg.should_route_overlay(None, Some("video.netflix.com"), None));
    assert!(!exclude_cfg.should_route_overlay(None, Some("netflix.com"), None));
    assert!(!exclude_cfg.should_route_overlay(None, Some("internal.lan"), None));
    // Non-matching Domain -> route overlay (true)
    assert!(exclude_cfg.should_route_overlay(None, Some("rust-lang.org"), None));

    // Matches App -> bypass (false)
    assert!(!exclude_cfg.should_route_overlay(None, None, Some("steam")));
    assert!(!exclude_cfg.should_route_overlay(None, None, Some("/usr/bin/steam")));
    assert!(!exclude_cfg.should_route_overlay(None, None, Some("obs")));
    assert!(!exclude_cfg.should_route_overlay(None, None, Some("/usr/bin/obs")));
    // Non-matching App -> route overlay (true)
    assert!(exclude_cfg.should_route_overlay(None, None, Some("firefox")));

    // 3. Include Mode config
    let include_cfg = SplitTunnelConfig {
        enabled: true,
        mode: SplitMode::Include,
        cidrs: vec!["10.0.0.0/8".into()],
        domains: vec!["corp.yip.mesh".into()],
        apps: vec!["internal-tool".into()],
    };
    assert!(include_cfg.validate().is_ok());

    // Matches rule -> route overlay (true)
    assert!(include_cfg.should_route_overlay(Some("10.5.2.1"), None, None));
    assert!(include_cfg.should_route_overlay(None, Some("corp.yip.mesh"), None));
    assert!(include_cfg.should_route_overlay(None, None, Some("internal-tool")));

    // Non-matching rule -> bypass overlay (false)
    assert!(!include_cfg.should_route_overlay(Some("1.1.1.1"), None, None));
    assert!(!include_cfg.should_route_overlay(None, Some("google.com"), None));
    assert!(!include_cfg.should_route_overlay(None, None, Some("curl")));

    // 4. Validation errors
    let bad_cidr = SplitTunnelConfig {
        enabled: true,
        mode: SplitMode::Exclude,
        cidrs: vec!["not_an_ip/24".into()],
        domains: vec![],
        apps: vec![],
    };
    assert!(bad_cidr.validate().is_err());

    let bad_prefix_v4 = SplitTunnelConfig {
        enabled: true,
        mode: SplitMode::Exclude,
        cidrs: vec!["192.168.1.1/33".into()],
        domains: vec![],
        apps: vec![],
    };
    assert!(bad_prefix_v4.validate().is_err());

    let bad_prefix_v6 = SplitTunnelConfig {
        enabled: true,
        mode: SplitMode::Exclude,
        cidrs: vec!["fd00::1/129".into()],
        domains: vec![],
        apps: vec![],
    };
    assert!(bad_prefix_v6.validate().is_err());

    let bad_domain = SplitTunnelConfig {
        enabled: true,
        mode: SplitMode::Exclude,
        cidrs: vec![],
        domains: vec!["has whitespace.com".into()],
        apps: vec![],
    };
    assert!(bad_domain.validate().is_err());

    let bad_app = SplitTunnelConfig {
        enabled: true,
        mode: SplitMode::Exclude,
        cidrs: vec![],
        domains: vec![],
        apps: vec!["   ".into()],
    };
    assert!(bad_app.validate().is_err());
}

#[test]
fn test_profile_store_update_split_tunnel() {
    use yip_core::profile::{SplitMode, SplitTunnelConfig};

    let dir = tempdir().unwrap();
    let config_path = dir.path().join("profiles.json");
    let mut store = ProfileStore::new(config_path);

    let profile = Profile::new(
        "split-test".into(),
        "net-split".into(),
        RouteMode::SplitTunnel,
    );
    let id = profile.id.clone();
    store.add(profile).unwrap();

    let cfg = SplitTunnelConfig {
        enabled: true,
        mode: SplitMode::Exclude,
        cidrs: vec!["192.168.0.0/16".into()],
        domains: vec!["local.corp".into()],
        apps: vec!["zoom".into()],
    };

    let updated = store.update_split_tunnel(&id, cfg.clone()).unwrap();
    assert_eq!(updated.split_tunnel, Some(cfg.clone()));
    assert_eq!(store.get(&id).unwrap().split_tunnel, Some(cfg));

    // Update non-existent profile returns error
    let res = store.update_split_tunnel("unknown-id", SplitTunnelConfig::default());
    assert!(matches!(res, Err(YipError::Profile(_))));
}

#[test]
fn test_daita_presets_quantization_and_scheduler() {
    use yip_core::profile::{DaitaConfig, DaitaCoverScheduler, DaitaMode};

    // 1. Preset defaults
    let disabled = DaitaMode::Off;
    assert_eq!(disabled, DaitaMode::Disabled);
    assert_eq!(disabled.default_buckets(), &[] as &[usize]);
    assert_eq!(disabled.default_cover_interval_ms(), None);
    assert_eq!(disabled.default_burst_max(), 0);
    assert_eq!(disabled.default_jitter_max_ms(), 0);
    assert_eq!(disabled.expected_overhead_range(), (0, 0));

    let conservative = DaitaMode::Conservative;
    assert_eq!(conservative, DaitaMode::LowOverhead);
    assert_eq!(conservative, DaitaMode::Balanced);
    assert_eq!(conservative.default_buckets(), &[256, 512, 1024, 1420]);
    assert_eq!(conservative.default_cover_interval_ms(), Some(500));
    assert_eq!(conservative.default_burst_max(), 2);
    assert_eq!(conservative.expected_overhead_range(), (15, 25));

    let aggressive = DaitaMode::Aggressive;
    assert_eq!(aggressive, DaitaMode::MaxResilience);
    assert_eq!(aggressive.default_buckets(), &[512, 1420]);
    assert_eq!(aggressive.default_cover_interval_ms(), Some(150));
    assert_eq!(aggressive.default_burst_max(), 4);
    assert_eq!(aggressive.expected_overhead_range(), (40, 80));

    // 2. Quantization logic
    let cfg_balanced = DaitaConfig::for_mode(DaitaMode::Balanced);
    assert!(cfg_balanced.padding_enabled);
    assert_eq!(cfg_balanced.quantize_packet_len(100, 1420), 256);
    assert_eq!(cfg_balanced.calculate_padding_bytes(100, 1420), 156);
    assert_eq!(cfg_balanced.quantize_packet_len(256, 1420), 256);
    assert_eq!(cfg_balanced.calculate_padding_bytes(256, 1420), 0);
    assert_eq!(cfg_balanced.quantize_packet_len(300, 1420), 512);
    assert_eq!(cfg_balanced.quantize_packet_len(700, 1420), 1024);
    assert_eq!(cfg_balanced.quantize_packet_len(1200, 1420), 1420);
    assert_eq!(cfg_balanced.quantize_packet_len(1420, 1420), 1420);
    assert_eq!(cfg_balanced.quantize_packet_len(1500, 1420), 1500);

    // Disabled mode bypasses quantization
    let cfg_disabled = DaitaConfig::for_mode(DaitaMode::Disabled);
    assert_eq!(cfg_disabled.quantize_packet_len(100, 1420), 100);
    assert_eq!(cfg_disabled.calculate_padding_bytes(100, 1420), 0);

    // Padding disabled override
    let mut cfg_no_pad = DaitaConfig::for_mode(DaitaMode::Balanced);
    cfg_no_pad.padding_enabled = false;
    assert_eq!(cfg_no_pad.quantize_packet_len(100, 1420), 100);

    // Custom buckets
    let mut cfg_custom = DaitaConfig::for_mode(DaitaMode::Balanced);
    cfg_custom.custom_buckets = vec![400, 800, 1200];
    assert_eq!(cfg_custom.active_buckets(), &[400, 800, 1200]);
    assert_eq!(cfg_custom.quantize_packet_len(200, 1420), 400);

    // Validation
    assert!(cfg_balanced.validate().is_ok());
    let mut invalid_bucket = cfg_balanced.clone();
    invalid_bucket.custom_buckets = vec![0];
    assert!(invalid_bucket.validate().is_err());

    let mut invalid_burst = cfg_balanced.clone();
    invalid_burst.max_burst_packets = 100;
    assert!(invalid_burst.validate().is_err());

    let mut invalid_jitter = cfg_balanced.clone();
    invalid_jitter.max_jitter_ms = 2000;
    assert!(invalid_jitter.validate().is_err());

    // 3. Client Cover Traffic Scheduler
    let mut scheduler = DaitaCoverScheduler::new(cfg_balanced.clone(), 1000);
    assert_eq!(scheduler.config(), &cfg_balanced);

    // Not due yet (1200ms < 1000 + 500ms)
    assert!(scheduler.poll_cover_burst(1200, 1420).is_none());

    // Due at 1550ms
    let burst = scheduler.poll_cover_burst(1550, 1420);
    assert!(burst.is_some());
    let sizes = burst.unwrap();
    assert!(!sizes.is_empty());
    assert!(sizes.len() <= 2);
    for sz in sizes {
        assert!(cfg_balanced.active_buckets().contains(&sz));
    }

    // Cover traffic disabled
    let mut cfg_no_cover = cfg_balanced.clone();
    cfg_no_cover.cover_traffic_enabled = false;
    scheduler.update_config(cfg_no_cover);
    assert!(scheduler.poll_cover_burst(3000, 1420).is_none());

    // Record authentic egress resets idle interval
    scheduler.update_config(cfg_balanced);
    scheduler.record_egress(5000);
    assert!(scheduler.poll_cover_burst(5200, 1420).is_none());
}

#[test]
fn test_profile_store_update_daita_config() {
    use yip_core::profile::{DaitaConfig, DaitaMode};

    let dir = tempdir().unwrap();
    let config_path = dir.path().join("profiles.json");
    let mut store = ProfileStore::new(config_path);

    let profile = Profile::new("daita-test".into(), "net-daita".into(), RouteMode::MeshOnly);
    let id = profile.id.clone();
    store.add(profile).unwrap();

    let cfg = DaitaConfig::for_mode(DaitaMode::MaxResilience);
    let updated = store.update_daita_config(&id, cfg.clone()).unwrap();
    assert!(updated.daita_enabled);
    assert_eq!(updated.daita_config, Some(cfg.clone()));
    assert_eq!(store.get(&id).unwrap().daita_config, Some(cfg));

    // Disable DAITA
    let disabled_cfg = DaitaConfig::for_mode(DaitaMode::Disabled);
    let updated_disabled = store
        .update_daita_config(&id, disabled_cfg.clone())
        .unwrap();
    assert!(!updated_disabled.daita_enabled);
    assert_eq!(updated_disabled.daita_config, Some(disabled_cfg));

    // Non-existent profile
    let res = store.update_daita_config("unknown-id", DaitaConfig::default());
    assert!(matches!(res, Err(YipError::Profile(_))));
}

#[test]
fn test_fec_presets_and_profile_store_update() {
    use yip_core::profile::{FecConfig, FecMode};

    // 1. Presets and defaults
    let def = FecConfig::default();
    assert_eq!(def.mode, FecMode::Adaptive);
    assert_eq!(def.data_shards, 10);
    assert_eq!(def.parity_shards, 2);
    assert!(def.adaptive_scaling);
    assert_eq!(def.max_burst_recovery, 2);
    assert!((def.effective_overhead_pct() - 20.0).abs() < 0.01);
    assert!(def.validate().is_ok());

    let off = FecConfig::for_mode(FecMode::Off);
    assert_eq!(off.mode, FecMode::Off);
    assert_eq!(off.parity_shards, 0);
    assert_eq!(off.effective_overhead_pct(), 0.0);

    let low = FecConfig::for_mode(FecMode::Low);
    assert_eq!(low.mode, FecMode::Low);
    assert_eq!(low.data_shards, 20);
    assert_eq!(low.parity_shards, 1);
    assert!((low.effective_overhead_pct() - 5.0).abs() < 0.01);

    let hostile = FecConfig::for_mode(FecMode::Hostile);
    assert_eq!(hostile.mode, FecMode::Hostile);
    assert_eq!(hostile.mode, FecMode::HostileWan);
    assert_eq!(hostile.data_shards, 7);
    assert_eq!(hostile.parity_shards, 3);
    assert_eq!(hostile.max_burst_recovery, 3);

    // Validation edge cases
    let mut invalid_zero_k = def.clone();
    invalid_zero_k.data_shards = 0;
    assert!(invalid_zero_k.validate().is_err());
    assert_eq!(invalid_zero_k.effective_overhead_pct(), 0.0);

    let mut invalid_too_large = def.clone();
    invalid_too_large.data_shards = 200;
    invalid_too_large.parity_shards = 60; // 260 > 256
    assert!(invalid_too_large.validate().is_err());

    // 2. Profile store update
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("profiles.json");
    let mut store = ProfileStore::new(config_path);

    let profile = Profile::new("fec-test".into(), "net-fec".into(), RouteMode::MeshOnly);
    let id = profile.id.clone();
    assert_eq!(
        profile.fec_config,
        Some(FecConfig::for_mode(FecMode::Adaptive))
    );
    store.add(profile).unwrap();

    let updated = store
        .update_fec_config(&id, FecConfig::for_mode(FecMode::HostileWan))
        .unwrap();
    assert_eq!(
        updated.fec_config,
        Some(FecConfig::for_mode(FecMode::HostileWan))
    );

    // Non-existent profile
    let res = store.update_fec_config("unknown-id", FecConfig::default());
    assert!(matches!(res, Err(YipError::Profile(_))));
}

#[cfg(unix)]
#[test]
fn test_profiles_json_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let path = dir.path().join("profiles.json");

    // Created 0600.
    let mut store = ProfileStore::new(path.clone());
    store
        .add(Profile::new("a".into(), "net".into(), RouteMode::MeshOnly))
        .unwrap();
    store.save().unwrap();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);

    // A file an older build left 0644 is tightened on load and on save.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let store = ProfileStore::load(path.clone()).unwrap();
    assert_eq!(mode(&path), 0o600);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    store.save().unwrap();
    assert_eq!(mode(&path), 0o600);

    // No temp file is left behind.
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());

    // A leftover from an interrupted save is removed on load; a save still
    // works next to it, and a symlink with a matching name is left alone.
    let stale = dir.path().join(".profiles.json.1234.tmp");
    std::fs::write(&stale, b"partial").unwrap();
    let other = dir.path().join("unrelated.tmp");
    std::fs::write(&other, b"keep").unwrap();
    let link = dir.path().join(".profiles.json.link.tmp");
    std::os::unix::fs::symlink(&other, &link).unwrap();
    let store = ProfileStore::load(path.clone()).unwrap();
    assert!(!stale.exists());
    assert!(other.exists());
    assert!(std::fs::symlink_metadata(&link).is_ok());
    store.save().unwrap();
    assert_eq!(mode(&path), 0o600);
}

#[test]
fn an_unreadable_file_is_reported_and_never_overwritten() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("profiles.json");
    let new = ProfileStore::open(path.clone());
    assert!(new.unreadable().is_none());
    new.save().unwrap();
    assert!(ProfileStore::open(path.clone()).unreadable().is_none());

    for broken in [&b"{\"profiles\": [{\"id\": \"home\""[..], b"\xff\xfe"] {
        fs::write(&path, broken).unwrap();
        let mut store = ProfileStore::open(path.clone());
        let why = store.unreadable().unwrap().to_string();
        assert!(why.contains(path.to_str().unwrap()), "{why}");
        store
            .add(Profile::new(
                "new".into(),
                "net".into(),
                RouteMode::MeshOnly,
            ))
            .unwrap();
        assert!(store.save().is_err());
        assert_eq!(fs::read(&path).unwrap(), broken);
    }
}
