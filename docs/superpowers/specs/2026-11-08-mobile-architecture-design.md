# YIP Mobile Platform Architecture & Platform Adapters (Android & iOS)

- **Author**: Antigravity & Zoa Hickenlooper
- **Date**: 2026-11-08
- **Status**: Approved Design Spec
- **Target Issues**: [femboyisp/yip-client#1](https://github.com/femboyisp/yip-client/issues/1) (Android VpnService) & [femboyisp/yip-client#2](https://github.com/femboyisp/yip-client/issues/2) (iOS NetworkExtension)

---

## 1. Executive Summary

This specification defines the shared mobile architecture for YIP on Android and iOS. Unlike desktop environments where a standalone background system daemon (`yipd`) communicates with the Tauri frontend over a UNIX domain socket, mobile operating systems strictly prohibit third-party daemons with root TUN privileges.

To achieve native performance, power efficiency, and zero packet fragmentation across mobile networks, YIP implements a **Dual-Layer Architecture**:
1. **Shared Embedded Mobile Core (`crates/yip-core/src/mobile/`)**: A pure Rust `#![forbid(unsafe_code)]` mobile tunnel engine providing an asynchronous packet stream abstraction (`PacketChannel`), socket anti-loop protector callbacks (`EgressProtector`), hybrid post-quantum key exchange (ML-KEM-768/512 + Ed25519), anti-replay filters, and ChaCha20-Poly1305 / AES-GCM packet framing.
2. **Native Platform Adapters**:
   - **Android (`com.femboyisp.yip.YipVpnService`)**: A native Kotlin `android.net.VpnService` that allocates the virtual TUN file descriptor, enforces socket exclusion (`protect(socketFd)`), manages persistent foreground notifications, and secures private keys using Android Keystore StrongBox/TEE envelope encryption.
   - **iOS (`NEPacketTunnelProvider`)**: A native Swift NetworkExtension App Extension target that configures `NEPacketTunnelNetworkSettings`, streams packet buffers via `NEPacketTunnelFlow`, respects iOS Jetsam memory budgets (<15MB), and secures private keys using Apple Keychain access groups.

---

## 2. Architectural Design & Boundaries

### 2.1 File & Module Hierarchy

```
crates/yip-core/
├── src/
│   ├── mobile/
│   │   ├── mod.rs               # Public mobile configuration, types, and error mapping
│   │   ├── channel.rs           # PacketChannel abstraction (FD vs in-memory buffer queue)
│   │   ├── engine.rs            # MobileTunnelEngine (async packet loop & peer session state)
│   │   ├── ffi_c.rs             # C-ABI export symbols for iOS Swift bridging
│   │   └── ffi_jni.rs           # JNI export symbols for Android Kotlin bridging
│   └── lib.rs                   # Feature gate: pub mod mobile
src-tauri/
├── src/
│   ├── mobile.rs                # Mobile platform detection & native VPN manager bridge
│   ├── commands.rs              # Unified Tauri commands (desktop daemon vs mobile in-process)
│   └── main.rs                  # Mobile initialization hooks
gen/android/ (Target: com.femboyisp.yip)
├── app/src/main/
│   ├── java/com/femboyisp/yip/
│   │   ├── MainActivity.kt      # Tauri mobile activity
│   │   ├── YipVpnService.kt     # VpnService implementation (TUN FD, sticky notification)
│   │   └── KeystoreVault.kt     # Android Keystore StrongBox/TEE envelope encryption
│   └── AndroidManifest.xml      # BIND_VPN_SERVICE & FOREGROUND_SERVICE declarations
gen/apple/ (Target: com.femboyisp.yip)
├── yip-ios/                     # Main Tauri webview application target
└── yip-tunnel/                  # NEPacketTunnelProvider Extension target
    ├── PacketTunnelProvider.swift # Bridge to Rust C-ABI & NEPacketTunnelFlow
    ├── KeychainVault.swift      # Apple Keychain hardware envelope encryption
    └── Info.plist               # NetworkExtension bundle registration
```

### 2.2 System Component Topology

```
+-------------------------------------------------------------------------+
|                        Tauri Frontend (Svelte 5 UI)                     |
|            OLED Cyberpunk Telemetry, Topology, Profiles, Settings       |
+-------------------------------------------------------------------------+
                                    │
                                    ▼ Tauri IPC / Plugin
+-------------------------------------------------------------------------+
|                  Native OS VPN Controller (Main App Process)            |
|   - Android: VpnService.prepare() Intent & LocalBroadcastReceiver       |
|   - iOS: NETunnelProviderManager & NEVPNStatusDidChangeNotification     |
+-------------------------------------------------------------------------+
                                    │
                  ┌─────────────────┴─────────────────┐
                  ▼                                   ▼
+------------------------------------+ +------------------------------------+
| Android OS Service Context         | | iOS App Extension Context (<15MB)  |
| YipVpnService.kt                   | | PacketTunnelProvider.swift         |
| - VpnService.Builder()             | | - NEPacketTunnelNetworkSettings    |
| - ParcelFileDescriptor.detachFd()  | | - NEPacketTunnelFlow loop          |
| - VpnService.protect(socketFd)     | | - AppGroup Shared Keychain         |
+------------------------------------+ +------------------------------------+
                  │                                   │
                  ▼ JNI Bridge                        ▼ C-ABI Bridge
+-------------------------------------------------------------------------+
|               crates/yip-core/src/mobile/MobileTunnelEngine             |
|   - Async Dual-Direction Packet Loop (Tokio / AsyncFd / Buffer Queue)   |
|   - Hybrid Post-Quantum Handshakes (ML-KEM-768/512 + Ed25519)           |
|   - Packet Framing: [Type(1) | Flags(1) | Epoch(8) | Nonce(8) | Tag]   |
|   - ChaCha20-Poly1305 / AES-GCM AEAD Encryption & Decryption            |
|   - Sliding Anti-Replay Window Verification                             |
|   - Egress UDP Transport Sockets (with Android protect hook)            |
+-------------------------------------------------------------------------+
```

---

## 3. Shared Mobile Core Engine (`crates/yip-core/src/mobile/`)

### 3.1 PacketChannel Trait

The core engine remains completely decoupled from platform-specific I/O through the `PacketChannel` trait:

```rust
#[async_trait::async_trait]
pub trait PacketChannel: Send + 'static {
    /// Read an outbound IP packet from the OS virtual network interface.
    async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, YipError>;

    /// Write a decrypted inbound IP packet to the OS virtual network interface.
    async fn write_packet(&mut self, buf: &[u8]) -> Result<(), YipError>;
}
```

- **`FdPacketChannel` (Android)**: Wraps the raw file descriptor returned by `ParcelFileDescriptor.detachFd()`. Uses `tokio::io::unix::AsyncFd` for non-blocking asynchronous readiness polling (`poll_read_ready` / `poll_write_ready`).
- **`BufferPacketChannel` (iOS)**: Maintains a bounded, lockless ring buffer fed synchronously by the C-ABI from `NEPacketTunnelFlow.readPackets` and drained to `NEPacketTunnelFlow.writePackets`.

### 3.2 Egress Socket Protection Hook

To prevent routing loops on Android where the tunnel's own encrypted UDP traffic is routed back into its TUN interface:

```rust
pub type SocketProtectCallback = Box<dyn Fn(i32) -> bool + Send + Sync>;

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
```

### 3.3 MobileTunnelEngine Lifecycle & Event Loop

`MobileTunnelEngine` runs an asynchronous event loop managing:
1. **Outbound Path (TUN -> Remote UDP)**:
   - Reads plaintext IP packet from `PacketChannel`.
   - Checks destination IP against peer overlay routing table.
   - Encrypts payload with current session epoch key and increments monotonic 64-bit counter.
   - Appends Poly1305 / BLAKE3 MAC authentication tag.
   - Sends datagram over UDP transport socket.
2. **Inbound Path (Remote UDP -> TUN)**:
   - Receives encrypted UDP datagram from remote peer.
   - Verifies packet type, epoch, and authentication tag.
   - Verifies nonce against the 64-bit sliding anti-replay window (`replay_floor` .. `replay_latest`).
   - Decrypts payload into plaintext IP packet.
   - Writes packet directly into `PacketChannel`.
3. **Endpoint Roaming**:
   - When an authenticated packet arrives from an unexpected remote `SocketAddr`, the peer's known endpoint is updated dynamically to support seamless roaming across cellular and Wi-Fi networks.
4. **Periodic Keepalive**:
   - Emits a minimal 25-second UDP keepalive packet during idle periods to maintain carrier NAT state without keeping cellular baseband processors in high-power states.

---

## 4. Foreign Function Interfaces (FFI)

### 4.1 C-ABI Specifications for iOS (`ffi_c.rs`)

Compiled as a universal static library (`libyip_core.a`) for `aarch64-apple-ios` and `aarch64-apple-ios-sim`:

```rust
#[repr(C)]
pub struct YipMobileHandle {
    _private: [u8; 0],
}

#[no_mangle]
pub unsafe extern "C" fn yip_mobile_tunnel_create(
    config_json: *const std::os::raw::c_char,
) -> *mut YipMobileHandle;

#[no_mangle]
pub unsafe extern "C" fn yip_mobile_tunnel_start(
    handle: *mut YipMobileHandle,
) -> std::os::raw::c_int;

#[no_mangle]
pub unsafe extern "C" fn yip_mobile_tunnel_feed_packet(
    handle: *mut YipMobileHandle,
    data: *const u8,
    len: usize,
) -> std::os::raw::c_int;

#[no_mangle]
pub unsafe extern "C" fn yip_mobile_tunnel_poll_inbound(
    handle: *mut YipMobileHandle,
    out_buf: *mut u8,
    max_len: usize,
) -> std::os::raw::c_int;

#[no_mangle]
pub unsafe extern "C" fn yip_mobile_tunnel_get_stats(
    handle: *mut YipMobileHandle,
) -> *const std::os::raw::c_char;

#[no_mangle]
pub unsafe extern "C" fn yip_mobile_tunnel_free_string(
    ptr: *const std::os::raw::c_char,
);

#[no_mangle]
pub unsafe extern "C" fn yip_mobile_tunnel_stop(
    handle: *mut YipMobileHandle,
);

#[no_mangle]
pub unsafe extern "C" fn yip_mobile_tunnel_destroy(
    handle: *mut YipMobileHandle,
);
```

### 4.2 JNI Specifications for Android (`ffi_jni.rs`)

Exported from `libyip_core.so` for `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`:

```rust
#[no_mangle]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_startTunnel(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    tun_fd: jni::sys::jint,
    config_json: jni::objects::JString,
    socket_protector: jni::objects::JObject,
) -> jni::sys::jlong;

#[no_mangle]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_stopTunnel(
    _env: jni::JNIEnv,
    _class: jni::objects::JClass,
    handle: jni::sys::jlong,
);

#[no_mangle]
pub unsafe extern "C" fn Java_com_femboyisp_yip_YipVpnService_getStatsJson(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    handle: jni::sys::jlong,
) -> jni::sys::jstring;
```

---

## 5. Platform-Specific Adapters

### 5.1 Android Adapter (`YipVpnService.kt`)

1. **Permission Check**: Calls `VpnService.prepare(activity)`. If an Intent is returned, launches system dialog; once granted, proceeds.
2. **Interface Configuration**:
   ```kotlin
   val builder = Builder()
       .setSession("yip")
       .setMtu(1380)
       .addAddress(profile.overlayIpv6, 128)

   when (profile.routeMode) {
       RouteMode.MeshOnly -> builder.addRoute("fd00::", 8)
       RouteMode.ExitNode -> {
           builder.addRoute("::", 0)
           builder.addRoute("0.0.0.0", 0)
       }
       RouteMode.SplitTunnel -> {
           builder.addRoute("fd00::", 8)
           profile.splitTunnel?.cidrs?.forEach { builder.addRoute(it.address, it.prefix) }
           profile.splitTunnel?.apps?.forEach { builder.addDisallowedApplication(it) }
       }
   }
   val pfd = builder.establish() ?: throw IllegalStateException("Failed to establish VPN")
   val rawFd = pfd.detachFd()
   ```
3. **Socket Protector Implementation**:
   ```kotlin
   class AndroidSocketProtector(val service: VpnService) {
       fun protectSocket(fd: Int): Boolean = service.protect(fd)
   }
   ```
4. **Foreground Notification**:
   - Channel: `NotificationChannel("yip_vpn", "YIP Mesh Service", IMPORTANCE_LOW)`
   - Displays real-time throughput, active KEM, and an inline Disconnect action.
5. **Key Storage (`KeystoreVault.kt`)**:
   - Android Keystore AES-256-GCM hardware master key generated via `KeyGenParameterSpec.Builder(..., PURPOSE_ENCRYPT or PURPOSE_DECRYPT).setUserAuthenticationRequired(false)`.
   - Profile identity keys (Ed25519 signing key, ML-KEM-768 seed) stored encrypted in `EncryptedSharedPreferences`.

### 5.2 iOS Adapter (`PacketTunnelProvider.swift`)

1. **App Extension Memory Budget**:
   - The NetworkExtension target enforces a strict ~15MB memory ceiling.
   - `crates/yip-core` is statically linked with zero-allocation packet ring buffers and compact data structures to ensure steady-state RSS remains under 8MB.
2. **Network Settings**:
   ```swift
   let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
   settings.ipv6Settings = NEIPv6Settings(
       addresses: [profile.overlayIpv6],
       networkPrefixLengths: [128]
   )
   if profile.routeMode == .meshOnly {
       settings.ipv6Settings?.includedRoutes = [NEIPv6Route(destinationAddress: "fd00::", networkPrefixLength: 8)]
   } else {
       settings.ipv6Settings?.includedRoutes = [NEIPv6Route.default()]
       settings.ipv4Settings = NEIPv4Settings(addresses: ["10.254.0.2"], subnetMasks: ["255.255.255.255"])
       settings.ipv4Settings?.includedRoutes = [NEIPv4Route.default()]
   }
   settings.mtu = 1380
   ```
3. **Keychain Hardware Protection (`KeychainVault.swift`)**:
   - Stored in shared Keychain Access Group `group.com.femboyisp.yip`.
   - Wrapped with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.

---

## 6. Onboarding & Identity Strategy

- **Default Mobile Flow**: Fast, zero-friction setup. Every new mobile install generates a fresh ephemeral node identity (Ed25519 + ML-KEM-768) and enrolls into the mesh by scanning a desktop QR code (`QrShareModal`).
- **Disaster Recovery**: If a mobile phone is lost or stolen, standard security protocol revokes that phone's certificate from the mesh immediately.
- **Advanced Power-User Recovery (BIP-39)**: An optional "Advanced: Restore from Seed Phrase" modal remains accessible in settings, allowing power users to restore static identities deterministically via `mnemonic.rs`.

---

## 7. Verification & CI Strategy

1. **Rust Core Integration Tests (`crates/yip-core/tests/mobile_tests.rs`)**:
   - `test_mobile_packet_channel_synthetic_flow`: Pumps 1,000 synthetic IPv6 packets across `MockPacketChannel` and verifies symmetric framing, encryption, and telemetry.
   - `test_egress_socket_protector_callback`: Verifies that socket creation invokes the protector hook with valid raw descriptors.
   - `test_c_abi_lifecycle`: Exercises `yip_mobile_tunnel_create`, `start`, `feed_packet`, `poll_inbound`, `get_stats`, and `destroy` to guarantee zero memory leaks or dangling pointers.
2. **Static Analysis & Lint Gates**:
   - `cargo test --workspace`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo fmt --check`
   - `npm --prefix ui run check`
   - Automated zero-emoji verification across all commits.

---

## 8. Implementation Sequencing

- **Phase 1 (Immediate)**: Commit architecture design document to repository.
- **Phase 2 (Issue #1)**: Implement `crates/yip-core/src/mobile/`, `FdPacketChannel`, JNI exports, and Android `VpnService` scaffolding.
- **Phase 3 (Issue #2)**: Implement C-ABI exports, iOS Xcode extension target scaffolding, and `NEPacketTunnelProvider` Swift integration.
