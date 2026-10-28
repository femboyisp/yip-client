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
    p1.endpoint = Some("1.2.3.4:51820".into());
    let id = p1.id.clone();
    store.add(p1).unwrap();

    // Add again with different endpoint
    let mut p1_updated = Profile::new("mesh-1".into(), "net1".into(), RouteMode::FullExitNode);
    p1_updated.endpoint = Some("5.6.7.8:51820".into());
    store.add(p1_updated).unwrap();

    assert_eq!(store.list().len(), 1);
    let retrieved = store.get(&id).unwrap();
    assert_eq!(retrieved.endpoint.as_deref(), Some("5.6.7.8:51820"));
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
        endpoint: Some("10.0.0.1:51820".into()),
        assigned_ip: Some("fd00:yip::1".into()),
        route_mode: RouteMode::FullExitNode,
        split_tunnel: None,
        daita_enabled: false,
        auto_connect: true,
        certificate: None,
        ca_server: None,
        ca_root_pubkey: None,
        created_at: "2026-10-27T20:00:00Z".into(),
    };

    let serialized = serde_json::to_string(&profile).unwrap();
    let deserialized: Profile = serde_json::from_str(&serialized).unwrap();
    assert_eq!(profile, deserialized);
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
