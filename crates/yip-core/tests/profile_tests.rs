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
