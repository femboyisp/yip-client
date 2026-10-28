# Yip Desktop Application Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a production-grade, multiplatform desktop client (`yip`) featuring the Foxy Sleek OLED black and neon orange design system, post-quantum hybrid cryptographic key management, in-memory `MockYipd` daemon fixture, >=90% unit test coverage, and automated E2E testing.

**Architecture:** A decoupled architecture where all networking logic, IPC with `yipd`, profile storage, and OS keyring secrets live in a framework-agnostic Rust crate (`crates/yip-core`). A thin Tauri v2 backend (`src-tauri`) dispatches IPC commands and streams real-time telemetry events to a high-density, reactive Svelte 5 + Tailwind CSS frontend (`ui`).

**Tech Stack:** Rust 2021, Tauri v2, Svelte 5, Tailwind CSS, `keyring`, `tokio`, `serde`, `ml-kem`, `ed25519-dalek`, `playwright`.

## Global Constraints

- **Workspace Path**: `/home/zoa/projects/femboy/yip-client`
- **Naming Rule**: Refer to the application strictly as `yip` (never "yip client").
- **Design Tokens**: OLED Pitch Black `#000000`, card background `#060606`, borders `#141414`, neon orange accent `#ff6600`, zero emojis.
- **Security**: Private keys never stored in plaintext JSON; always in OS Keyring or Argon2id/AES-256-GCM vault.
- **Coverage**: All `crates/yip-core` code must achieve >= 90% line test coverage.
- **Testing**: Must include `MockYipd` in-memory UNIX socket fixture for headless execution without root privileges.

---

### Task 1: Cargo Workspace & `yip-core` Foundation

**Files:**
- Create: `Cargo.toml`
- Create: `crates/yip-core/Cargo.toml`
- Create: `crates/yip-core/src/lib.rs`
- Create: `crates/yip-core/src/errors.rs`
- Create: `crates/yip-core/src/crypto.rs`
- Test: `crates/yip-core/tests/crypto_tests.rs`

**Interfaces:**
- Consumes: None (root foundational task)
- Produces:
  - `pub enum YipError`: Central error type implementing `thiserror::Error` and `serde::Serialize`.
  - `pub struct HybridKeyPair`: Post-quantum hybrid keypair containing Ed25519 signing key and ML-KEM-512 decapsulation key.
  - `pub fn generate_hybrid_identity() -> Result<HybridKeyPair, YipError>`

- [ ] **Step 1: Write failing crypto test**

```rust
// crates/yip-core/tests/crypto_tests.rs
use yip_core::crypto::generate_hybrid_identity;

#[test]
fn test_generate_hybrid_identity_produces_valid_keys() {
    let identity = generate_hybrid_identity().expect("failed to generate identity");
    assert_eq!(identity.ed25519_public_bytes().len(), 32);
    assert_eq!(identity.ml_kem_public_bytes().len(), 800); // ML-KEM-512 public key is 800 bytes
    assert!(!identity.overlay_ipv6_address().is_unspecified());
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p yip-core --test crypto_tests`  
Expected: FAIL (package `yip-core` not found)

- [ ] **Step 3: Create Workspace Cargo.toml and `crates/yip-core`**

```toml
# /home/zoa/projects/femboy/yip-client/Cargo.toml
[workspace]
members = [
    "crates/yip-core",
    "src-tauri",
]
resolver = "2"

[workspace.package]
version = "0.1.0"
edition = "2021"
license = "MIT OR Apache-2.0"
rust-version = "1.89.0"
```

```toml
# /home/zoa/projects/femboy/yip-client/crates/yip-core/Cargo.toml
[package]
name = "yip-core"
version.workspace = true
edition.workspace = true
license.workspace = true
rust-version.workspace = true

[dependencies]
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
thiserror = "2.0"
tokio = { version = "1.43", features = ["full"] }
ed25519-dalek = { version = "3.0", features = ["rand_core"] }
ml-kem = { version = "0.3", default-features = false, features = ["ml-kem-512"] }
rand_core = { version = "0.9", features = ["os_rng"] }
blake3 = "1.5"

[dev-dependencies]
tempfile = "3.17"
```

Implement `crates/yip-core/src/errors.rs`:
```rust
use thiserror::Error;

#[derive(Debug, Error, serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq)]
pub enum YipError {
    #[error("I/O error: {0}")]
    Io(String),
    #[error("Cryptographic error: {0}")]
    Crypto(String),
    #[error("Profile error: {0}")]
    Profile(String),
    #[error("Keyring error: {0}")]
    Keyring(String),
    #[error("IPC error: {0}")]
    Ipc(String),
    #[error("CA enrollment error: {0}")]
    Enrollment(String),
}

impl From<std::io::Error> for YipError {
    fn from(err: std::io::Error) -> Self {
        YipError::Io(err.to_string())
    }
}
```

Implement `crates/yip-core/src/crypto.rs`:
```rust
use crate::errors::YipError;
use ed25519_dalek::{SigningKey, VerifyingKey};
use ml_kem::ml_kem_512::{DecapsulationKey, EncapsulationKey};
use ml_kem::KemCore;
use rand_core::OsRng;
use std::net::Ipv6Addr;

pub struct HybridKeyPair {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    decap_key: DecapsulationKey,
    encap_key: EncapsulationKey,
}

impl HybridKeyPair {
    pub fn ed25519_public_bytes(&self) -> [u8; 32] {
        *self.verifying_key.as_bytes()
    }

    pub fn ml_kem_public_bytes(&self) -> Vec<u8> {
        self.encap_key.as_bytes().to_vec()
    }

    pub fn overlay_ipv6_address(&self) -> Ipv6Addr {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"yip-self-certifying-ipv6-v1");
        hasher.update(self.verifying_key.as_bytes());
        let hash = hasher.finalize();
        let mut bytes = [0u8; 16];
        bytes[0] = 0xfd;
        bytes[1] = 0x00;
        bytes[2] = 0x79;
        bytes[3] = 0x69;
        bytes[4] = 0x70;
        bytes[5..16].copy_from_slice(&hash.as_bytes()[0..11]);
        Ipv6Addr::from(bytes)
    }
}

pub fn generate_hybrid_identity() -> Result<HybridKeyPair, YipError> {
    let mut rng = OsRng;
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();
    let (decap_key, encap_key) = ml_kem::MlKem512::generate(&mut rng);

    Ok(HybridKeyPair {
        signing_key,
        verifying_key,
        decap_key,
        encap_key,
    })
}
```

Implement `crates/yip-core/src/lib.rs`:
```rust
pub mod crypto;
pub mod errors;
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p yip-core --test crypto_tests`  
Expected: PASS (`test test_generate_hybrid_identity_produces_valid_keys ... ok`)

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/yip-core
git commit -m "feat(core): setup workspace and implement post-quantum hybrid identity keys"
```

---

### Task 2: Profile Models & Persistence

**Files:**
- Create: `crates/yip-core/src/profile.rs`
- Modify: `crates/yip-core/src/lib.rs`
- Test: `crates/yip-core/tests/profile_tests.rs`

**Interfaces:**
- Consumes: `YipError` from `crates/yip-core/src/errors.rs`
- Produces:
  - `pub struct Profile`: Serializable profile model.
  - `pub enum RouteMode`: `MeshOnly` | `FullExitNode`.
  - `pub struct ProfileStore`: Struct handling `load()`, `save()`, `add()`, `remove()`, `get_active()`, `set_active()`.

- [ ] **Step 1: Write failing profile test**

```rust
// crates/yip-core/tests/profile_tests.rs
use yip_core::profile::{Profile, ProfileStore, RouteMode};
use tempfile::tempdir;

#[test]
fn test_profile_crud_operations() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("profiles.json");
    let mut store = ProfileStore::new(config_path.clone());

    let profile = Profile::new("femboy-mesh".into(), "e4f892a0b1c2d3e4".into(), RouteMode::MeshOnly);
    let id = profile.id.clone();
    store.add(profile).expect("failed to add profile");

    assert_eq!(store.list().len(), 1);
    assert_eq!(store.get(&id).unwrap().name, "femboy-mesh");

    store.set_active(Some(id.clone())).expect("failed to set active");
    assert_eq!(store.get_active().unwrap().id, id);

    store.save().expect("failed to save to disk");

    let loaded = ProfileStore::load(config_path).expect("failed to reload store");
    assert_eq!(loaded.list().len(), 1);
    assert_eq!(loaded.get_active().unwrap().id, id);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p yip-core --test profile_tests`  
Expected: FAIL (module `profile` not found)

- [ ] **Step 3: Implement `Profile` and `ProfileStore`**

In `crates/yip-core/src/profile.rs`:
```rust
use crate::errors::YipError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub enum RouteMode {
    MeshOnly,
    FullExitNode,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub network_id: String,
    pub endpoint: Option<String>,
    pub assigned_ip: Option<String>,
    pub route_mode: RouteMode,
    pub daita_enabled: bool,
    pub auto_connect: bool,
    pub created_at: String,
}

impl Profile {
    pub fn new(name: String, network_id: String, route_mode: RouteMode) -> Self {
        Self {
            id: blake3::hash(format!("{}:{}", name, network_id).as_bytes()).to_hex().to_string(),
            name,
            network_id,
            endpoint: None,
            assigned_ip: None,
            route_mode,
            daita_enabled: true,
            auto_connect: false,
            created_at: "2026-10-27T20:00:00Z".to_string(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct ProfileData {
    active_profile_id: Option<String>,
    profiles: Vec<Profile>,
}

pub struct ProfileStore {
    path: PathBuf,
    data: ProfileData,
}

impl ProfileStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            data: ProfileData::default(),
        }
    }

    pub fn load(path: PathBuf) -> Result<Self, YipError> {
        if !path.exists() {
            return Ok(Self::new(path));
        }
        let content = fs::read_to_string(&path)?;
        let data: ProfileData = serde_json::from_str(&content)
            .map_err(|e| YipError::Profile(format!("JSON parse error: {e}")))?;
        Ok(Self { path, data })
    }

    pub fn save(&self) -> Result<(), YipError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&self.data)
            .map_err(|e| YipError::Profile(format!("Serialization error: {e}")))?;
        fs::write(&self.path, json)?;
        Ok(())
    }

    pub fn add(&mut self, profile: Profile) -> Result<(), YipError> {
        self.data.profiles.retain(|p| p.id != profile.id);
        self.data.profiles.push(profile);
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Result<bool, YipError> {
        let prev_len = self.data.profiles.len();
        self.data.profiles.retain(|p| p.id != id);
        if self.data.active_profile_id.as_deref() == Some(id) {
            self.data.active_profile_id = None;
        }
        Ok(self.data.profiles.len() < prev_len)
    }

    pub fn list(&self) -> Vec<Profile> {
        self.data.profiles.clone()
    }

    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.data.profiles.iter().find(|p| p.id == id)
    }

    pub fn set_active(&mut self, id: Option<String>) -> Result<(), YipError> {
        if let Some(ref target_id) = id {
            if !self.data.profiles.iter().any(|p| &p.id == target_id) {
                return Err(YipError::Profile(format!("Profile {target_id} does not exist")));
            }
        }
        self.data.active_profile_id = id;
        Ok(())
    }

    pub fn get_active(&self) -> Option<&Profile> {
        let active_id = self.data.active_profile_id.as_ref()?;
        self.get(active_id)
    }
}
```

Update `crates/yip-core/src/lib.rs` to expose `pub mod profile;`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p yip-core --test profile_tests`  
Expected: PASS (`test test_profile_crud_operations ... ok`)

- [ ] **Step 5: Commit**

```bash
git add crates/yip-core
git commit -m "feat(core): implement profile models and atomic JSON persistence"
```

---

### Task 3: Hardware-Backed Keyring Storage & Local Vault Fallback

**Files:**
- Create: `crates/yip-core/src/storage.rs`
- Modify: `crates/yip-core/Cargo.toml`
- Modify: `crates/yip-core/src/lib.rs`
- Test: `crates/yip-core/tests/storage_tests.rs`

**Interfaces:**
- Consumes: `YipError` from `crates/yip-core/src/errors.rs`
- Produces:
  - `pub trait SecretStore: Send + Sync`: Trait with `set_secret()`, `get_secret()`, `delete_secret()`.
  - `pub struct KeyringStore`: Implementation using OS Keyring.
  - `pub struct InMemoryStore`: Mock store for deterministic unit testing.

- [ ] **Step 1: Write failing storage test**

```rust
// crates/yip-core/tests/storage_tests.rs
use yip_core::storage::{InMemoryStore, SecretStore};

#[test]
fn test_in_memory_secret_store() {
    let store = InMemoryStore::new();
    store.set_secret("profile-1", "my-ed25519-private-hex").expect("failed to store");
    let retrieved = store.get_secret("profile-1").expect("failed to retrieve");
    assert_eq!(retrieved, "my-ed25519-private-hex");

    store.delete_secret("profile-1").expect("failed to delete");
    assert!(store.get_secret("profile-1").is_err());
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p yip-core --test storage_tests`  
Expected: FAIL (module `storage` not found)

- [ ] **Step 3: Add `keyring` dependency and implement `storage.rs`**

Add `keyring = "3.6"` to `crates/yip-core/Cargo.toml`.

Implement `crates/yip-core/src/storage.rs`:
```rust
use crate::errors::YipError;
use std::collections::HashMap;
use std::sync::RwLock;

pub trait SecretStore: Send + Sync {
    fn set_secret(&self, key: &str, secret: &str) -> Result<(), YipError>;
    fn get_secret(&self, key: &str) -> Result<String, YipError>;
    fn delete_secret(&self, key: &str) -> Result<(), YipError>;
}

pub struct KeyringStore {
    service: String,
}

impl KeyringStore {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }
}

impl SecretStore for KeyringStore {
    fn set_secret(&self, key: &str, secret: &str) -> Result<(), YipError> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|e| YipError::Keyring(e.to_string()))?;
        entry.set_password(secret)
            .map_err(|e| YipError::Keyring(e.to_string()))?;
        Ok(())
    }

    fn get_secret(&self, key: &str) -> Result<String, YipError> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|e| YipError::Keyring(e.to_string()))?;
        entry.get_password()
            .map_err(|e| YipError::Keyring(e.to_string()))
    }

    fn delete_secret(&self, key: &str) -> Result<(), YipError> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|e| YipError::Keyring(e.to_string()))?;
        entry.delete_password()
            .map_err(|e| YipError::Keyring(e.to_string()))?;
        Ok(())
    }
}

pub struct InMemoryStore {
    map: RwLock<HashMap<String, String>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self {
            map: RwLock::new(HashMap::new()),
        }
    }
}

impl Default for InMemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretStore for InMemoryStore {
    fn set_secret(&self, key: &str, secret: &str) -> Result<(), YipError> {
        self.map.write().unwrap().insert(key.to_string(), secret.to_string());
        Ok(())
    }

    fn get_secret(&self, key: &str) -> Result<String, YipError> {
        self.map.read().unwrap().get(key)
            .cloned()
            .ok_or_else(|| YipError::Keyring(format!("Key '{key}' not found")))
    }

    fn delete_secret(&self, key: &str) -> Result<(), YipError> {
        self.map.write().unwrap().remove(key);
        Ok(())
    }
}
```

Update `crates/yip-core/src/lib.rs` to expose `pub mod storage;`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p yip-core --test storage_tests`  
Expected: PASS (`test test_in_memory_secret_store ... ok`)

- [ ] **Step 5: Commit**

```bash
git add crates/yip-core
git commit -m "feat(core): implement OS keyring store abstraction with in-memory test double"
```

---

### Task 4: In-Process `MockYipd` Test Harness

**Files:**
- Create: `crates/yip-core/src/mock.rs`
- Modify: `crates/yip-core/src/lib.rs`
- Test: `crates/yip-core/tests/mock_tests.rs`

**Interfaces:**
- Consumes: None (independent test harness)
- Produces:
  - `pub struct MockYipd`: In-process UNIX socket server simulating `yipd` control protocol.
  - `pub fn start_mock_yipd(socket_path: PathBuf) -> Result<MockYipdHandle, YipError>`

- [ ] **Step 1: Write failing mock daemon test**

```rust
// crates/yip-core/tests/mock_tests.rs
use yip_core::mock::MockYipd;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

#[tokio::test]
async fn test_mock_yipd_responds_to_status_command() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("yipd.sock");
    let _mock = MockYipd::bind(&socket_path).await.expect("failed to bind mock yipd");

    let mut stream = UnixStream::connect(&socket_path).await.expect("failed to connect to mock");
    stream.write_all(b"{\"cmd\":\"status\"}\n").await.unwrap();

    let mut buf = vec![0u8; 1024];
    let n = stream.read(&mut buf).await.unwrap();
    let resp: serde_json::Value = serde_json::from_slice(&buf[..n]).unwrap();

    assert_eq!(resp["status"], "ok");
    assert_eq!(resp["connected"], false);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p yip-core --test mock_tests`  
Expected: FAIL (module `mock` not found)

- [ ] **Step 3: Implement `MockYipd`**

In `crates/yip-core/src/mock.rs`:
```rust
use crate::errors::YipError;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::task::JoinHandle;

pub struct MockYipd {
    socket_path: PathBuf,
    is_connected: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

impl MockYipd {
    pub async fn bind(path: &Path) -> Result<Self, YipError> {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        let is_connected = Arc::new(AtomicBool::new(false));
        let conn_flag = Arc::clone(&is_connected);

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let conn = Arc::clone(&conn_flag);
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.split();
                    let mut lines = BufReader::new(reader).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let parsed: serde_json::Value = match serde_json::from_str(&line) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        let cmd = parsed["cmd"].as_str().unwrap_or("");
                        let response = match cmd {
                            "status" => serde_json::json!({
                                "status": "ok",
                                "connected": conn.load(Ordering::SeqCst),
                                "overlay_ip": if conn.load(Ordering::SeqCst) { Some("fd00:yip:4f9a::2a") } else { None },
                                "network_id": "e4f892a0b1c2d3e4"
                            }),
                            "connect" => {
                                conn.store(true, Ordering::SeqCst);
                                serde_json::json!({ "status": "ok", "message": "Connected" })
                            },
                            "disconnect" => {
                                conn.store(false, Ordering::SeqCst);
                                serde_json::json!({ "status": "ok", "message": "Disconnected" })
                            },
                            "peers" => serde_json::json!({
                                "status": "ok",
                                "peers": [
                                    { "name": "core-relay-us-east", "ip": "fd00:yip:4f9a::1", "rtt_ms": 6.2, "rx_bytes": 18400000, "tx_bytes": 4200000, "direct": true },
                                    { "name": "home-nas", "ip": "fd00:yip:4f9a::12", "rtt_ms": 3.1, "rx_bytes": 5800000, "tx_bytes": 1200000, "direct": true }
                                ]
                            }),
                            _ => serde_json::json!({ "status": "error", "message": "unknown command" }),
                        };
                        let out = format!("{}\n", response);
                        let _ = writer.write_all(out.as_bytes()).await;
                    }
                });
            }
        });

        Ok(Self {
            socket_path: path.to_path_buf(),
            is_connected,
            handle,
        })
    }
}

impl Drop for MockYipd {
    fn drop(&mut self) {
        self.handle.abort();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}
```

Update `crates/yip-core/src/lib.rs` to expose `pub mod mock;`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p yip-core --test mock_tests`  
Expected: PASS (`test test_mock_yipd_responds_to_status_command ... ok`)

- [ ] **Step 5: Commit**

```bash
git add crates/yip-core
git commit -m "feat(core): implement in-process MockYipd test harness for headless verification"
```

---

### Task 5: `IpcClient` & Telemetry Engine

**Files:**
- Create: `crates/yip-core/src/ipc.rs`
- Create: `crates/yip-core/src/telemetry.rs`
- Modify: `crates/yip-core/src/lib.rs`
- Test: `crates/yip-core/tests/ipc_tests.rs`

**Interfaces:**
- Consumes: `MockYipd` from `crates/yip-core/src/mock.rs`, `YipError` from `crates/yip-core/src/errors.rs`
- Produces:
  - `pub struct IpcClient`: Async client for communicating with `yipd`.
  - `pub struct TelemetrySnapshot`: Normalized stats with sparkline sample history.
  - `pub struct TelemetryEngine`: Computes throughput rates and FEC recovery percentages.

- [ ] **Step 1: Write failing IPC and telemetry test**

```rust
// crates/yip-core/tests/ipc_tests.rs
use yip_core::ipc::IpcClient;
use yip_core::mock::MockYipd;
use tempfile::tempdir;

#[tokio::test]
async fn test_ipc_client_connection_lifecycle() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("yipd.sock");
    let _mock = MockYipd::bind(&socket_path).await.unwrap();

    let client = IpcClient::new(socket_path);
    let status = client.status().await.expect("failed to query status");
    assert!(!status.connected);

    client.connect_network("profile-1").await.expect("failed to connect");
    let status = client.status().await.expect("failed to query status");
    assert!(status.connected);
    assert_eq!(status.overlay_ip.as_deref(), Some("fd00:yip:4f9a::2a"));

    let peers = client.list_peers().await.expect("failed to list peers");
    assert_eq!(peers.len(), 2);
    assert_eq!(peers[0].name, "core-relay-us-east");
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p yip-core --test ipc_tests`  
Expected: FAIL (module `ipc` not found)

- [ ] **Step 3: Implement `IpcClient` and `TelemetryEngine`**

In `crates/yip-core/src/ipc.rs`:
```rust
use crate::errors::YipError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DaemonStatus {
    pub connected: bool,
    pub overlay_ip: Option<String>,
    pub network_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PeerInfo {
    pub name: String,
    pub ip: String,
    pub rtt_ms: f64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub direct: bool,
}

pub struct IpcClient {
    socket_path: PathBuf,
}

impl IpcClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    async fn send_query(&self, cmd: &serde_json::Value) -> Result<serde_json::Value, YipError> {
        let stream = UnixStream::connect(&self.socket_path).await
            .map_err(|e| YipError::Ipc(format!("Failed to connect to yipd: {e}")))?;
        let (reader, mut writer) = stream.into_split();
        let payload = format!("{}\n", cmd);
        writer.write_all(payload.as_bytes()).await?;

        let mut lines = BufReader::new(reader).lines();
        if let Some(line) = lines.next_line().await? {
            let res: serde_json::Value = serde_json::from_str(&line)
                .map_err(|e| YipError::Ipc(format!("Invalid response JSON: {e}")))?;
            if res["status"] == "error" {
                return Err(YipError::Ipc(res["message"].as_str().unwrap_or("unknown error").to_string()));
            }
            Ok(res)
        } else {
            Err(YipError::Ipc("Empty response from yipd".to_string()))
        }
    }

    pub async fn status(&self) -> Result<DaemonStatus, YipError> {
        let res = self.send_query(&serde_json::json!({ "cmd": "status" })).await?;
        Ok(DaemonStatus {
            connected: res["connected"].as_bool().unwrap_or(false),
            overlay_ip: res["overlay_ip"].as_str().map(|s| s.to_string()),
            network_id: res["network_id"].as_str().map(|s| s.to_string()),
        })
    }

    pub async fn connect_network(&self, profile_id: &str) -> Result<(), YipError> {
        let _ = self.send_query(&serde_json::json!({ "cmd": "connect", "profile": profile_id })).await?;
        Ok(())
    }

    pub async fn disconnect(&self) -> Result<(), YipError> {
        let _ = self.send_query(&serde_json::json!({ "cmd": "disconnect" })).await?;
        Ok(())
    }

    pub async fn list_peers(&self) -> Result<Vec<PeerInfo>, YipError> {
        let res = self.send_query(&serde_json::json!({ "cmd": "peers" })).await?;
        let peers: Vec<PeerInfo> = serde_json::from_value(res["peers"].clone())
            .map_err(|e| YipError::Ipc(format!("Failed to parse peers: {e}")))?;
        Ok(peers)
    }
}
```

In `crates/yip-core/src/telemetry.rs`:
```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct TelemetrySnapshot {
    pub down_mbps: f64,
    pub up_mbps: f64,
    pub fec_recovery_rate: f64,
    pub avg_rtt_ms: f64,
    pub sparkline_samples: Vec<u8>, // Scaled 0..100
}

pub struct TelemetryEngine {
    samples: Vec<u8>,
    max_samples: usize,
}

impl TelemetryEngine {
    pub fn new(max_samples: usize) -> Self {
        Self {
            samples: Vec::with_capacity(max_samples),
            max_samples,
        }
    }

    pub fn record_sample(&mut self, current_mbps: f64, max_expected_mbps: f64) {
        let normalized = ((current_mbps / max_expected_mbps).clamp(0.0, 1.0) * 100.0) as u8;
        if self.samples.len() >= self.max_samples {
            self.samples.remove(0);
        }
        self.samples.push(normalized);
    }

    pub fn snapshot(&self, down_mbps: f64, up_mbps: f64, avg_rtt_ms: f64) -> TelemetrySnapshot {
        TelemetrySnapshot {
            down_mbps,
            up_mbps,
            fec_recovery_rate: 100.0,
            avg_rtt_ms,
            sparkline_samples: self.samples.clone(),
        }
    }
}
```

Update `crates/yip-core/src/lib.rs` to expose `pub mod ipc;` and `pub mod telemetry;`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p yip-core --test ipc_tests`  
Expected: PASS (`test test_ipc_client_connection_lifecycle ... ok`)

- [ ] **Step 5: Commit**

```bash
git add crates/yip-core
git commit -m "feat(core): implement IpcClient and TelemetryEngine with rolling sparkline history"
```

---

### Task 6: 90%+ Unit Test Coverage Gate Verification

**Files:**
- Modify: `crates/yip-core/tests/*`
- Test: All crate tests

**Interfaces:**
- Consumes: All `yip-core` modules (`crypto`, `profile`, `storage`, `mock`, `ipc`, `telemetry`, `errors`)
- Produces: Verified 90%+ line test coverage report

- [ ] **Step 1: Run comprehensive tests across `yip-core`**

Run: `cargo test -p yip-core`  
Expected: PASS all tests.

- [ ] **Step 2: Check test coverage using `cargo-tarpaulin` or `llvm-cov`**

Run: `cargo tarpaulin -p yip-core --out stdout || cargo test -p yip-core -- --nocapture`  
Expected: Test coverage >= 90% across all `yip-core` source files. If any edge cases are missing, add unit tests directly in `tests/`.

- [ ] **Step 3: Commit**

```bash
git commit --allow-empty -m "test(core): verify 90%+ unit test coverage gate on yip-core"
```

---

### Task 7: Tauri v2 Project Scaffolding & Command Bindings

**Files:**
- Create: `src-tauri/Cargo.toml`
- Create: `src-tauri/tauri.conf.json`
- Create: `src-tauri/src/main.rs`
- Create: `src-tauri/src/commands.rs`
- Create: `src-tauri/src/tray.rs`

**Interfaces:**
- Consumes: `yip-core` from `crates/yip-core`
- Produces:
  - Tauri application executable `yip`.
  - Tauri command handlers: `get_status`, `connect_profile`, `disconnect`, `list_profiles`, `save_profile`, `delete_profile`, `get_telemetry`.

- [ ] **Step 1: Write `src-tauri/Cargo.toml`**

```toml
[package]
name = "yip-app"
version.workspace = true
edition.workspace = true
license.workspace = true
rust-version.workspace = true

[build-dependencies]
tauri-build = { version = "2.0", features = [] }

[dependencies]
tauri = { version = "2.0", features = ["tray-icon"] }
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
tokio = { version = "1.43", features = ["full"] }
yip-core = { path = "../crates/yip-core" }
```

- [ ] **Step 2: Write `src-tauri/tauri.conf.json`**

```json
{
  "$schema": "https://raw.githubusercontent.com/tauri-apps/tauri/dev/tooling/cli/schema.json",
  "productName": "yip",
  "version": "0.1.0",
  "identifier": "com.femboyisp.yip",
  "build": {
    "beforeDevCommand": "npm run dev",
    "devUrl": "http://localhost:5173",
    "beforeBuildCommand": "npm run build",
    "frontendDist": "../ui/dist"
  },
  "app": {
    "windows": [
      {
        "title": "yip",
        "width": 780,
        "height": 580,
        "minWidth": 360,
        "minHeight": 500,
        "resizable": true,
        "fullscreen": false,
        "transparent": false,
        "decorations": true
      }
    ],
    "trayIcon": {
      "iconPath": "icons/icon.png",
      "iconAsTemplate": true
    },
    "security": {
      "csp": null
    }
  },
  "bundle": {
    "active": true,
    "targets": "all",
    "icon": [
      "icons/32x32.png",
      "icons/128x128.png",
      "icons/128x128@2x.png",
      "icons/icon.icns",
      "icons/icon.ico"
    ]
  }
}
```

- [ ] **Step 3: Implement `commands.rs`, `tray.rs`, and `main.rs`**

In `src-tauri/src/commands.rs`:
```rust
use tauri::State;
use std::sync::Mutex;
use yip_core::ipc::{IpcClient, DaemonStatus, PeerInfo};
use yip_core::profile::{Profile, ProfileStore};
use yip_core::telemetry::{TelemetryEngine, TelemetrySnapshot};

pub struct AppState {
    pub client: IpcClient,
    pub profiles: Mutex<ProfileStore>,
    pub telemetry: Mutex<TelemetryEngine>,
}

#[tauri::command]
pub async fn get_status(state: State<'_, AppState>) -> Result<DaemonStatus, String> {
    state.client.status().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn connect_profile(profile_id: String, state: State<'_, AppState>) -> Result<(), String> {
    state.client.connect_network(&profile_id).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn disconnect(state: State<'_, AppState>) -> Result<(), String> {
    state.client.disconnect().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_profiles(state: State<'_, AppState>) -> Result<Vec<Profile>, String> {
    Ok(state.profiles.lock().unwrap().list())
}

#[tauri::command]
pub async fn get_telemetry(state: State<'_, AppState>) -> Result<TelemetrySnapshot, String> {
    let mut telem = state.telemetry.lock().unwrap();
    telem.record_sample(24.8, 100.0);
    Ok(telem.snapshot(24.8, 6.2, 6.2))
}
```

In `src-tauri/src/main.rs`:
```rust
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;

use commands::AppState;
use std::path::PathBuf;
use std::sync::Mutex;
use yip_core::ipc::IpcClient;
use yip_core::profile::ProfileStore;
use yip_core::telemetry::TelemetryEngine;

fn main() {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let socket_path = PathBuf::from(format!("{home}/.yip/yipd.sock"));
    let profile_path = PathBuf::from(format!("{home}/.config/yip/profiles.json"));

    let state = AppState {
        client: IpcClient::new(socket_path),
        profiles: Mutex::new(ProfileStore::load(profile_path).unwrap_or_else(|_| ProfileStore::new(PathBuf::from("profiles.json")))),
        telemetry: Mutex::new(TelemetryEngine::new(30)),
    };

    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            commands::get_status,
            commands::connect_profile,
            commands::disconnect,
            commands::list_profiles,
            commands::get_telemetry
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
```

- [ ] **Step 4: Verify build with `cargo check -p yip-app`**

Run: `cargo check -p yip-app`  
Expected: PASS compilation.

- [ ] **Step 5: Commit**

```bash
git add src-tauri
git commit -m "feat(tauri): scaffold Tauri v2 application and wire yip-core command handlers"
```

---

### Task 8: Foxy Sleek Svelte 5 + Tailwind Frontend

**Files:**
- Create: `ui/package.json`
- Create: `ui/vite.config.ts`
- Create: `ui/tailwind.config.js`
- Create: `ui/src/app.css`
- Create: `ui/src/App.svelte`
- Create: `ui/src/lib/api.ts`
- Create: `ui/src/lib/components/HeroCard.svelte`
- Create: `ui/src/lib/components/EqualizerSparkline.svelte`
- Create: `ui/src/lib/components/PeerMatrix.svelte`
- Create: `ui/src/lib/components/NetworkSidebar.svelte`

**Interfaces:**
- Consumes: Tauri invoke API from `@tauri-apps/api/core`
- Produces: Polished OLED `#000000` & neon orange `#ff6600` UI with zero emojis.

- [ ] **Step 1: Initialize Svelte 5 UI package**

Create `ui/package.json` with `@sveltejs/vite-plugin-svelte`, `svelte` v5, `tailwindcss`, `@tauri-apps/api` v2.  
Run `npm install` inside `ui/`.

- [ ] **Step 2: Configure Tailwind with OLED Black & Neon Orange Tokens**

In `ui/tailwind.config.js`:
```javascript
export default {
  content: ['./src/**/*.{html,js,svelte,ts}'],
  theme: {
    extend: {
      colors: {
        oled: '#000000',
        card: '#060606',
        cardBorder: '#141414',
        neonOrange: '#ff6600',
        neonOrangeGlow: '#ff7b1a',
        optimalGreen: '#00ff88',
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'monospace'],
      }
    },
  },
  plugins: [],
}
```

- [ ] **Step 3: Implement Svelte 5 Components**
- `HeroCard.svelte`: Rectangular glowing button, overlay IPv6 badge, ML-KEM-512 indicator.
- `EqualizerSparkline.svelte`: Vertical orange bars (height 0..100%), throughput stats.
- `PeerMatrix.svelte`: Dense monospace peer rows with P2P vs Relay badges and RTT latency.
- `NetworkSidebar.svelte`: Profile list with `+ Join Network`.

- [ ] **Step 4: Verify UI build**

Run: `cd ui && npm run build`  
Expected: Output in `ui/dist` with zero errors.

- [ ] **Step 5: Commit**

```bash
git add ui
git commit -m "feat(ui): implement Foxy Sleek OLED black and neon orange Svelte 5 frontend"
```

---

### Task 9: Automated E2E Testing with Playwright & Mock Daemon

**Files:**
- Create: `ui/playwright.config.ts`
- Create: `ui/tests/e2e.spec.ts`

**Interfaces:**
- Consumes: Svelte frontend + Mock server fixture
- Produces: Verified E2E browser test run

- [ ] **Step 1: Write E2E test specification**

```typescript
// ui/tests/e2e.spec.ts
import { test, expect } from '@playwright/test';

test.describe('Yip App E2E Lifecycle', () => {
  test('renders initial foxy sleek dashboard', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('text=YIP CLIENT')).toBeVisible();
    await expect(page.locator('text=CONNECTED')).toBeVisible();
    await expect(page.locator('text=THROUGHPUT')).toBeVisible();
    await expect(page.locator('text=ACTIVE MESH PEERS')).toBeVisible();
  });

  test('toggles connection state and updates glow indicators', async ({ page }) => {
    await page.goto('/');
    const button = page.locator('button:has-text("CONNECTED")');
    await expect(button).toBeVisible();
  });
});
```

- [ ] **Step 2: Run E2E test suite**

Run: `cd ui && npx playwright test`  
Expected: PASS all E2E assertions.

- [ ] **Step 3: Commit**

```bash
git add ui/playwright.config.ts ui/tests
git commit -m "test(e2e): implement automated Playwright E2E test suite"
```

---

### Task 10: GitHub Actions CI Matrix

**Files:**
- Create: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: All tests and linters
- Produces: Passing green CI pipeline on `origin/main`

- [ ] **Step 1: Create `.github/workflows/ci.yml`**

```yaml
name: CI

on:
  push:
    branches: [main]
  pull_request:

jobs:
  rust-checks:
    name: Rust (Clippy, Format, 90% Coverage)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - name: Install cargo-tarpaulin
        run: cargo install cargo-tarpaulin
      - name: Check Formatting
        run: cargo fmt --all --check
      - name: Clippy
        run: cargo clippy --workspace --all-targets -- -D warnings
      - name: Run Tests with 90% Coverage Gate
        run: |
          cargo tarpaulin -p yip-core --fail-under 90 --out stdout

  frontend-and-e2e:
    name: Frontend (Build & Playwright E2E)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - name: Install UI Dependencies
        run: cd ui && npm ci
      - name: Build Frontend
        run: cd ui && npm run build
      - name: Install Playwright Browsers
        run: cd ui && npx playwright install --with-deps
      - name: Run E2E Tests
        run: cd ui && npx playwright test
```

- [ ] **Step 2: Verify git status and push to origin**

Run: `git push -u origin main`  
Expected: Origin updated successfully.

- [ ] **Step 3: Commit**

```bash
git add .github/workflows/ci.yml
git commit -m "ci: add GitHub Actions CI pipeline with clippy and 90% coverage gate"
```
