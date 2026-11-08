# iOS NetworkExtension NEPacketTunnelProvider Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement native iOS platform support for `yip` via Apple's `NetworkExtension.framework` (`NEPacketTunnelProvider`), universal C-ABI FFI bindings, zero-allocation packet streaming, and hardware Keychain key storage, closing Issue #2.

**Architecture:** Dual-layer architecture: `crates/yip-core` exports a clean, panic-safe C-ABI (`ffi_c.rs`) operating over a buffered packet channel (`BufferPacketChannel`). The iOS NetworkExtension in Swift (`PacketTunnelProvider.swift`) configures `NEPacketTunnelNetworkSettings` and streams IP datagrams between `NEPacketTunnelFlow` and the Rust engine within the strict 15MB extension memory limit. Wire identities are protected in the shared Keychain access group using `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.

**Tech Stack:** Rust (edition 2021, Tokio, BLAKE3, ML-KEM, libc), Swift 5.9, Apple `NetworkExtension.framework`, `Security.framework`, Tauri v2 mobile CLI.

## Global Constraints

- Strictly ZERO emojis in all files, code comments, tests, commit messages, and PR descriptions.
- Strictly `#![deny(unsafe_code)]` at crate level, with `unsafe` FFI bindings explicitly scoped with `#[allow(unsafe_code)]` and guarded by `std::panic::catch_unwind`.
- Strict memory ceiling: iOS NetworkExtension process enforces a ~15MB RSS hard ceiling; steady-state Rust memory footprint must remain under 8MB.
- MTU must be 1380 to guarantee datagram fit across cellular (LTE/5G) and Wi-Fi networks without fragmentation.
- Self-certifying overlay IPv6 address space (`fd00:7969:...`).
- Minimum test coverage for `yip-core`: line coverage must stay `>= 90%` under `cargo llvm-cov -p yip-core --fail-under-lines 90`.
- 100% clean check under `cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --all --check`.

---

### Task 1: BufferPacketChannel and C-ABI Exports (`crates/yip-core`)

**Files:**
- Modify: `crates/yip-core/src/mobile/channel.rs`
- Create: `crates/yip-core/src/mobile/ffi_c.rs`
- Create: `crates/yip-core/include/yip_mobile.h`
- Modify: `crates/yip-core/src/mobile/mod.rs`
- Test: `crates/yip-core/tests/mobile_tests.rs`

**Interfaces:**
- Consumes: `PacketChannel` trait, `MobileTunnelEngine`, `MobileConfig`, `MobileStats` from `crates/yip-core/src/mobile/`.
- Produces:
  - `BufferPacketChannel`: Queue-backed `PacketChannel` allowing explicit injection (`inject_inbound_packet`) and retrieval (`drain_outbound_packet`).
  - C-ABI symbols:
    - `yip_mobile_tunnel_create(*const c_char) -> *mut YipMobileHandle`
    - `yip_mobile_tunnel_start(*mut YipMobileHandle) -> c_int`
    - `yip_mobile_tunnel_feed_packet(*mut YipMobileHandle, *const u8, usize) -> c_int`
    - `yip_mobile_tunnel_poll_inbound(*mut YipMobileHandle, *mut u8, usize) -> c_int`
    - `yip_mobile_tunnel_get_stats(*mut YipMobileHandle) -> *const c_char`
    - `yip_mobile_tunnel_free_string(*const c_char)`
    - `yip_mobile_tunnel_stop(*mut YipMobileHandle)`
    - `yip_mobile_tunnel_destroy(*mut YipMobileHandle)`
  - C header: `crates/yip-core/include/yip_mobile.h`

- [ ] **Step 1: Write the failing tests for BufferPacketChannel and C-ABI functions**

Add tests to `crates/yip-core/tests/mobile_tests.rs` verifying:
1. `BufferPacketChannel` roundtrip packet injection, polling, and capacity bounds.
2. C-ABI lifecycle: `create` -> `start` -> `feed_packet` -> `poll_inbound` -> `get_stats` -> `free_string` -> `stop` -> `destroy`.
3. Null safety and invalid parameter checks across all C-ABI functions (e.g. passing null pointer to `feed_packet` returns -1).

- [ ] **Step 2: Implement BufferPacketChannel in `crates/yip-core/src/mobile/channel.rs`**

Implement `BufferPacketChannel` using async mpsc queues with bounded capacity (e.g., 256 packets) to prevent memory ballooning in the 15MB extension limit:
```rust
pub struct BufferPacketChannel {
    inbound_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    outbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
}
```

- [ ] **Step 3: Implement C-ABI bridge in `crates/yip-core/src/mobile/ffi_c.rs`**

Implement `YipMobileHandle` encapsulating the `MobileTunnelHandle`, the feed queue, and the poll queue.
Wrap all `extern "C"` functions in `std::panic::catch_unwind` returning error codes (negative numbers) or null on failure.

- [ ] **Step 4: Create C header in `crates/yip-core/include/yip_mobile.h`**

Define the C-ABI function signatures, handle struct, and return status codes.

- [ ] **Step 5: Run tests and verify zero regressions**

```bash
cargo test --workspace --test mobile_tests
cargo llvm-cov -p yip-core --fail-under-lines 90
cargo clippy --workspace --all-targets -- -D warnings
```

- [ ] **Step 6: Commit Task 1**

Commit message: `feat(mobile): add BufferPacketChannel and universal C-ABI exports for iOS NetworkExtension`

---

### Task 2: iOS Platform Scaffolding and NEPacketTunnelProvider

**Files:**
- Create: `gen/apple/YipPacketTunnel/PacketTunnelProvider.swift`
- Create: `gen/apple/YipPacketTunnel/Info.plist`
- Create: `gen/apple/YipPacketTunnel/YipPacketTunnel.entitlements`
- Create: `gen/apple/YipPacketTunnel/BridgingHeader.h`
- Test: `crates/yip-core/tests/mobile_tests.rs` (C-ABI compatibility tests)

**Interfaces:**
- Consumes: C-ABI functions from `yip_mobile.h` (`yip_mobile_tunnel_create`, `feed_packet`, `poll_inbound`, `stop`, `destroy`).
- Produces:
  - `PacketTunnelProvider`: Swift subclass of `NEPacketTunnelProvider` orchestrating the tunnel network settings, packet flow loop, and graceful shutdown.

- [ ] **Step 1: Create bridging header and entitlements for App Extension**

In `gen/apple/YipPacketTunnel/BridgingHeader.h`, import `yip_mobile.h`.
In `gen/apple/YipPacketTunnel/YipPacketTunnel.entitlements`, declare:
- `com.apple.developer.networking.networkextension`: `packet-tunnel-provider`
- `keychain-access-groups`: `$(AppIdentifierPrefix)group.com.femboyisp.yip`

- [ ] **Step 2: Implement PacketTunnelProvider in Swift**

Implement `PacketTunnelProvider.swift`:
1. `startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void)`:
   - Parse configuration JSON from provider options or shared container.
   - Configure `NEPacketTunnelNetworkSettings`:
     - MTU: 1380
     - IPv6 addresses: `[profile.overlayIpv6]`, prefix: `[128]`
     - Routing: `[NEIPv6Route(destinationAddress: "fd00::", networkPrefixLength: 8)]` (or default route if exit-node)
     - DNS: MagicDNS resolvers (`fd00:7969:70::53`)
   - Call `setTunnelNetworkSettings(settings)`
   - Create Rust tunnel handle via `yip_mobile_tunnel_create` and start it with `yip_mobile_tunnel_start`.
   - Launch background packet loop.
2. Packet streaming loop:
   - `startPacketPump()`:
     - Outbound loop: `packetFlow.readPackets { packets, protocols in ... yip_mobile_tunnel_feed_packet(...) }`
     - Inbound loop: Poll `yip_mobile_tunnel_poll_inbound`, write to `packetFlow.writePackets`.
   - Maintain zero retained heap allocations per packet to satisfy 15MB budget.
3. `stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void)`:
   - Call `yip_mobile_tunnel_stop` and `yip_mobile_tunnel_destroy`.
   - Cleanly finish completion handler.

- [ ] **Step 3: Verification of Swift scaffolding syntax and bindings**

Validate Swift syntax and struct layout conformity.

- [ ] **Step 4: Commit Task 2**

Commit message: `feat(ios): add PacketTunnelProvider Swift extension and NetworkExtension scaffolding`

---

### Task 3: Keychain Secure Storage Vault (`KeychainVault.swift`)

**Files:**
- Create: `gen/apple/YipShared/KeychainVault.swift`
- Test: `crates/yip-core/tests/storage_tests.rs`

**Interfaces:**
- Consumes: Apple `Security.framework` (`SecItemAdd`, `SecItemCopyMatching`, `SecItemDelete`).
- Produces:
  - `KeychainVault` Swift API:
    - `saveSecret(key: String, secretData: Data) throws`
    - `loadSecret(key: String) throws -> Data?`
    - `deleteSecret(key: String) throws`

- [ ] **Step 1: Implement KeychainVault in Swift**

In `gen/apple/YipShared/KeychainVault.swift`:
- Target access group: `group.com.femboyisp.yip`
- Access control: `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
- Secure Enclave query flags for hardware-backed keys.
- Methods: `saveSecret`, `loadSecret`, `deleteSecret`.

- [ ] **Step 2: Commit Task 3**

Commit message: `feat(ios): implement KeychainVault hardware-backed credential storage`

---

### Task 4: Tauri App Integration & Native Extension Controller

**Files:**
- Modify: `src-tauri/src/mobile.rs`
- Modify: `src-tauri/src/commands.rs`
- Test: `src-tauri/src/commands.rs`

**Interfaces:**
- Consumes: `MobileVpnBridge` in `src-tauri/src/mobile.rs`.
- Produces:
  - Extended `MobileVpnBridge` supporting iOS `NETunnelProviderManager` commands (connecting, disconnecting, and querying status).

- [ ] **Step 1: Write test for mobile VPN bridge with iOS provider configuration**

Add test in `src-tauri/src/commands.rs` verifying that `connect_tunnel` with an iOS-configured bridge delegates properly and returns valid connection status.

- [ ] **Step 2: Update MobileVpnBridge in `src-tauri/src/mobile.rs`**

Add iOS provider bridge configuration and status handling.

- [ ] **Step 3: Run workspace tests**

```bash
cargo test --workspace
```

- [ ] **Step 4: Commit Task 4**

Commit message: `feat(mobile): integrate iOS NetworkExtension control into MobileVpnBridge`

---

### Task 5: Full Verification Gate and Pull Request

**Files:**
- All created and modified files.

- [ ] **Step 1: Check formatting**

```bash
cargo fmt --all --check
```

- [ ] **Step 2: Run Clippy linter**

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

- [ ] **Step 3: Run full test suite and coverage gate**

```bash
cargo test --workspace
cargo llvm-cov -p yip-core --fail-under-lines 90
```

- [ ] **Step 4: Run UI diagnostics**

```bash
npm --prefix ui run check
```

- [ ] **Step 5: Run zero-emoji verification scan**

Verify 0 emojis across git diff and commit logs.

- [ ] **Step 6: Push branch and open Pull Request for Issue #2**

Open PR closing #2, watch CI, and merge.
