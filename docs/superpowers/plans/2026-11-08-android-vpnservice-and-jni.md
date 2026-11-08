# Android VpnService & JNI Tunnel Bridge Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement Android platform support for YIP using Tauri v2 mobile and Android's native `android.net.VpnService` with a high-performance JNI tunnel bridge into `crates/yip-core`.

**Architecture:** Create a shared embedded mobile tunnel engine in `crates/yip-core/src/mobile/` providing an asynchronous `PacketChannel` abstraction, socket egress protection hooks (`EgressProtector`), and JNI bindings (`Java_com_femboyisp_yip_YipVpnService_...`). Wrap this in Kotlin `YipVpnService` on Android to allocate the virtual TUN interface (`ParcelFileDescriptor`), configure self-certifying IPv6 addressing (`fd00:7969:70...`), enforce socket exclusion (`protect(socketFd)`), and secure private keys using Android Keystore StrongBox/TEE envelope encryption.

**Tech Stack:** Rust 2021 (1.89+), Tokio, JNI (`jni` crate), Android NDK / SDK, Kotlin, `android.net.VpnService`, Android Keystore, Tauri v2 Mobile CLI.

## Global Constraints

- Strictly `#![forbid(unsafe_code)]` across all Rust modules except required FFI boundary blocks in `ffi_jni.rs` where `unsafe extern "C"` is strictly encapsulated.
- Strictly ZERO emojis in code, comments, test logs, commit messages, and PR titles/descriptions.
- Strictly adhere to the Foxy Sleek visual palette and OLED pitch-black telemetry design.
- 100% test passing across all crates and 0 warnings under `cargo clippy --workspace --all-targets -- -D warnings`.
- No plaintext packets permitted to escape unencrypted: virtual TUN interface teardown on error or disconnect must blackhole instantly.

---

## File Structure

```
crates/yip-core/
├── Cargo.toml                   # EXTEND: add optional jni, async-trait dependencies
├── src/
│   ├── lib.rs                   # EXTEND: pub mod mobile
│   └── mobile/
│       ├── mod.rs               # NEW: MobileConfig, MobilePeerSession, MobileStats
│       ├── channel.rs           # NEW: PacketChannel trait, MockPacketChannel, FdPacketChannel
│       ├── engine.rs            # NEW: MobileTunnelEngine (async packet loop & crypto framing)
│       └── ffi_jni.rs           # NEW: JNI exports for YipVpnService
tests/
└── mobile_tests.rs              # NEW: In-memory mobile packet channel, protector, and engine tests
src-tauri/
├── src/
│   ├── mobile.rs                # NEW: MobileVpnBridge & native platform command integration
│   ├── commands.rs              # EXTEND: Mobile bridge dispatch for connect/disconnect/status
│   └── main.rs                  # EXTEND: Mobile bridge registration
gen/android/ (Target com.femboyisp.yip)
├── app/src/main/
│   ├── java/com/femboyisp/yip/
│   │   ├── MainActivity.kt      # NEW: Tauri Android Base Activity
│   │   ├── YipVpnService.kt     # NEW: Android VpnService with TUN FD & sticky notification
│   │   └── KeystoreVault.kt     # NEW: Hardware StrongBox/TEE envelope key storage
│   └── AndroidManifest.xml      # NEW: BIND_VPN_SERVICE, FOREGROUND_SERVICE declarations
```

---

## Tasks

### Task 1: Mobile PacketChannel Abstraction & Socket Protector (`crates/yip-core/src/mobile/channel.rs`)

**Files:**
- Create: `crates/yip-core/src/mobile/mod.rs`
- Create: `crates/yip-core/src/mobile/channel.rs`
- Modify: `crates/yip-core/src/lib.rs:1-15`
- Modify: `crates/yip-core/Cargo.toml:1-25`
- Test: `crates/yip-core/tests/mobile_tests.rs`

**Interfaces:**
- Consumes: `crate::errors::YipError`
- Produces: `PacketChannel` trait, `MockPacketChannel`, `FdPacketChannel`, `EgressProtector`, `MobileConfig`

- [ ] **Step 1.1: Add dependencies to `crates/yip-core/Cargo.toml`**

Add `jni = { version = "0.21", default-features = false }` to dependencies.

- [ ] **Step 1.2: Define `PacketChannel` trait and `EgressProtector` in `channel.rs`**

```rust
use crate::errors::YipError;
use std::sync::Arc;

pub type SocketProtectCallback = Arc<dyn Fn(i32) -> bool + Send + Sync>;

#[derive(Clone, Default)]
pub struct EgressProtector {
    callback: Option<SocketProtectCallback>,
}

impl EgressProtector {
    pub fn new(cb: Option<SocketProtectCallback>) -> Self {
        Self { callback: cb }
    }

    pub fn protect(&self, fd: i32) -> bool {
        if let Some(ref cb) = self.callback {
            cb(fd)
        } else {
            true
        }
    }
}

#[async_trait::async_trait]
pub trait PacketChannel: Send + 'static {
    async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, YipError>;
    async fn write_packet(&mut self, buf: &[u8]) -> Result<(), YipError>;
}
```

- [ ] **Step 1.3: Implement `MockPacketChannel` for in-memory testing**

Provide a channel backed by `tokio::sync::mpsc::channel` allowing unit tests to inject synthetic IP packets and assert output packets without real OS file descriptors.

- [ ] **Step 1.4: Implement `FdPacketChannel` for Unix and Android raw TUN descriptors**

Using standard Unix file descriptor I/O or `tokio::io::unix::AsyncFd` wrapped with non-blocking polling.

- [ ] **Step 1.5: Register `pub mod mobile;` in `crates/yip-core/src/lib.rs`**

- [ ] **Step 1.6: Write tests in `crates/yip-core/tests/mobile_tests.rs`**

Verify `MockPacketChannel` bi-directional I/O and `EgressProtector` callback invocation.

- [ ] **Step 1.7: Run tests and commit**

```bash
cargo test -p yip-core --test mobile_tests
git add crates/yip-core/
git commit -m "feat(mobile): add PacketChannel abstraction and EgressProtector hook"
```

---

### Task 2: Mobile Tunnel Engine & Cryptographic Packet Loop (`crates/yip-core/src/mobile/engine.rs`)

**Files:**
- Create: `crates/yip-core/src/mobile/engine.rs`
- Modify: `crates/yip-core/src/mobile/mod.rs`
- Test: `crates/yip-core/tests/mobile_tests.rs`

**Interfaces:**
- Consumes: `PacketChannel`, `EgressProtector`, `crate::crypto::*`
- Produces: `MobileTunnelEngine`, `MobileStats`, `MobileTunnelHandle`

- [ ] **Step 2.1: Write failing test in `mobile_tests.rs` for `MobileTunnelEngine`**

Write test `test_mobile_tunnel_engine_packet_encryption_and_telemetry` that creates a `MobileTunnelEngine` with `MockPacketChannel`, injects a plaintext IPv6 packet, and verifies that the engine encrypts it, produces valid YIP packet framing, updates telemetry counters (`tx_packets`, `tx_bytes`), and decrypts return traffic.

- [ ] **Step 2.2: Implement `MobileTunnelEngine` in `engine.rs`**

- Support packet framing:
  `[Type(1 byte) | Flags(1 byte) | Epoch(8 bytes) | Nonce(8 bytes) | SenderId(8 bytes) | PayloadLen(2 bytes) | Payload | AuthTag(16 bytes)]`
- Dual-direction packet loop:
  - Outbound: reads from `PacketChannel`, encrypts using ChaCha20-Poly1305 with BLAKE3 key derivation, writes to transport UDP socket.
  - Inbound: reads from transport UDP socket, checks anti-replay window, decrypts, writes plaintext IP packet back to `PacketChannel`.
- Endpoint Roaming: updates peer `SocketAddr` when valid authenticated packet arrives from new IP/port.
- 25s keepalive timer to keep carrier NAT translation active.
- Telemetry: tracks `rx_bytes`, `tx_bytes`, `rx_packets`, `tx_packets`, `replay_drops`.

- [ ] **Step 2.3: Run tests to verify passing**

```bash
cargo test -p yip-core --test mobile_tests
```

- [ ] **Step 2.4: Commit**

```bash
git add crates/yip-core/
git commit -m "feat(mobile): implement MobileTunnelEngine with async dual-direction packet loop"
```

---

### Task 3: JNI Tunnel Bridge Exports (`crates/yip-core/src/mobile/ffi_jni.rs`)

**Files:**
- Create: `crates/yip-core/src/mobile/ffi_jni.rs`
- Modify: `crates/yip-core/src/mobile/mod.rs`
- Test: `crates/yip-core/tests/mobile_tests.rs`

**Interfaces:**
- Consumes: `MobileTunnelEngine`, `FdPacketChannel`, `EgressProtector`
- Produces: JNI functions `startTunnel`, `stopTunnel`, `getStatsJson` matching `com.femboyisp.yip.YipVpnService`

- [ ] **Step 3.1: Implement JNI exports in `ffi_jni.rs`**

```rust
#[no_mangle]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_startTunnel(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    tun_fd: jni::sys::jint,
    config_json: jni::objects::JString,
    socket_protector: jni::objects::JObject,
) -> jni::sys::jlong
```
- Converts `tun_fd` into `FdPacketChannel`.
- Creates `EgressProtector` wrapping the Java `socket_protector.protect(int fd)` method.
- Deserializes `config_json` into `MobileConfig`.
- Spawns Tokio runtime/task running `MobileTunnelEngine`.
- Returns pointer to `MobileTunnelHandle` as `jlong`.

```rust
#[no_mangle]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_stopTunnel(
    _env: jni::JNIEnv,
    _class: jni::objects::JClass,
    handle: jni::sys::jlong,
)
```
- Signals engine shutdown, closes TUN channel, releases memory.

```rust
#[no_mangle]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_getStatsJson(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    handle: jni::sys::jlong,
) -> jni::sys::jstring
```
- Queries current `MobileStats` and returns JSON string to Kotlin.

- [ ] **Step 3.2: Write unit test in `mobile_tests.rs` verifying JNI config parsing and stats JSON generation**

- [ ] **Step 3.3: Commit**

```bash
git add crates/yip-core/
git commit -m "feat(mobile): add JNI tunnel bridge exports for YipVpnService"
```

---

### Task 4: Tauri Mobile VPN Bridge & Unified Commands (`src-tauri/src/mobile.rs`, `commands.rs`)

**Files:**
- Create: `src-tauri/src/mobile.rs`
- Modify: `src-tauri/src/commands.rs:1-80,105-140`
- Modify: `src-tauri/src/main.rs:1-40`
- Test: `src-tauri/src/commands.rs:tests`

**Interfaces:**
- Consumes: `crates/yip-core/src/mobile/*`
- Produces: `MobileVpnBridge`, unified Tauri command dispatching

- [ ] **Step 4.1: Create `src-tauri/src/mobile.rs`**

Define `MobileVpnBridge` interface providing `start_mobile_vpn`, `stop_mobile_vpn`, and `get_mobile_status`. When running on desktop without mobile targets, provides an in-process mock driver for simulation and testing.

- [ ] **Step 4.2: Update `AppState` in `src-tauri/src/commands.rs`**

Add `pub mobile_bridge: Arc<MobileVpnBridge>` to `AppState`.
Update `connect_profile_inner`, `disconnect_inner`, `get_status_inner`, and `get_telemetry_inner` to check if mobile mode is active: if active, dispatch via `mobile_bridge`; otherwise, use desktop `IpcClient`.

- [ ] **Step 4.3: Write integration tests in `src-tauri/src/commands.rs`**

Test profile connection and status retrieval when operating via `MobileVpnBridge`.

- [ ] **Step 4.4: Run workspace tests and commit**

```bash
cargo test --workspace
git add src-tauri/
git commit -m "feat(mobile): integrate MobileVpnBridge into Tauri command handlers"
```

---

### Task 5: Android Platform Scaffolding & Native VpnService (`gen/android/`)

**Files:**
- Create: `gen/android/app/src/main/AndroidManifest.xml`
- Create: `gen/android/app/src/main/java/com/femboyisp/yip/MainActivity.kt`
- Create: `gen/android/app/src/main/java/com/femboyisp/yip/YipVpnService.kt`
- Create: `gen/android/app/src/main/java/com/femboyisp/yip/KeystoreVault.kt`

**Interfaces:**
- Consumes: JNI symbols from `crates/yip-core` (`startTunnel`, `stopTunnel`, `getStatsJson`)
- Produces: Complete Android native VpnService package `com.femboyisp.yip`

- [ ] **Step 5.1: Create `AndroidManifest.xml`**

Declare permissions:
- `android.permission.INTERNET`
- `android.permission.FOREGROUND_SERVICE`
- `android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE`
- `android.permission.POST_NOTIFICATIONS`
Declare `YipVpnService` with `android.permission.BIND_VPN_SERVICE`.

- [ ] **Step 5.2: Implement `YipVpnService.kt`**

- Subclasses `android.net.VpnService`.
- Configures virtual interface via `Builder()`:
  - MTU 1380
  - Address: self-certifying IPv6 (`fd00:7969:70...`)
  - Route: `fd00::/8` (MeshOnly) or `::/0` and `0.0.0.0/0` (ExitNode)
  - Split tunneling: calls `.addDisallowedApplication(pkg)` for excluded apps.
- Calls `establish()`, detaches raw FD via `detachFd()`.
- Calls native `startTunnel(rawFd, configJson, this)`.
- Implements `SocketProtector`: `fun protectSocket(fd: Int): Boolean = protect(fd)`.
- Sticky foreground notification with live stats and "DISCONNECT" action button.

- [ ] **Step 5.3: Implement `KeystoreVault.kt`**

- Uses Android `KeyStore` with `KeyGenParameterSpec` backed by hardware StrongBox / TEE.
- Generates AES-256-GCM envelope key.
- Encrypts and decrypts node private keys (Ed25519 signing key, ML-KEM-768 seed) into `EncryptedSharedPreferences`.

- [ ] **Step 5.4: Implement `MainActivity.kt`**

Extends Tauri Activity and exposes `VpnService.prepare()` handling for the UI.

- [ ] **Step 5.5: Commit Android scaffolding**

```bash
git add gen/android/
git commit -m "feat(android): add YipVpnService, KeystoreVault, and Android native scaffolding"
```

---

### Task 6: End-to-End Verification & Lints

- [ ] **Step 6.1: Run `npm --prefix ui run check`**
Ensure 0 Svelte / TypeScript errors.

- [ ] **Step 6.2: Run `cargo fmt --check`**
Ensure 100% formatted.

- [ ] **Step 6.3: Run `cargo clippy --workspace --all-targets -- -D warnings`**
Ensure 0 clippy warnings.

- [ ] **Step 6.4: Run `cargo test --workspace`**
Ensure all tests pass.

- [ ] **Step 6.5: Verify zero emojis in diff**

- [ ] **Step 6.6: Push branch and open Pull Request referencing #1**
