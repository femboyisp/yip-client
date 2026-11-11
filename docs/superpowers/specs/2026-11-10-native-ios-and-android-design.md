# Pure Native Android & iOS Applications Design Specification

**Date:** 2026-11-10  
**Target Projects:** `femboyisp/yip-client` (`android/`, `ios/`, `crates/yip-core`)  
**Status:** Approved  

---

## 1. Executive Summary

This specification establishes the architecture, components, and data flow for replacing the hybrid WebView mobile experience in `yip-client` with pure platform-native mobile applications for both **Android (Kotlin + Jetpack Compose + CameraX)** and **iOS (Swift + SwiftUI + VisionKit)**, backed by a unified post-quantum mesh engine in Rust (`crates/yip-core`).

Desktop platforms (Linux, macOS, Windows) continue using the existing Tauri v2 + Svelte 5 application.

---

## 2. Goals & Success Criteria

1. **True Native Performance**: 100% native views rendering at 120Hz display refresh rates with zero WebKit/Blink overhead or web tap latency.
2. **Instant QR Ticket Scanning**: Direct hardware-accelerated camera access via AndroidX `CameraX` / Google ML Kit on Android and VisionKit `DataScannerViewController` on iOS.
3. **Hardware-Backed Cryptographic Security**: Private keys encrypted via hardware StrongBox/TEE Keystore on Android and Secure Enclave Keychain on iOS.
4. **Seamless OS Integration**:
   - Proper edge-to-edge layout honoring camera cutouts (punch holes) and system navigation bars.
   - Native tactile haptic feedback (`HapticFeedbackConstants` / `UIImpactFeedbackGenerator`).
   - Sticky foreground VPN services with quick disconnect actions.
5. **Unified Protocol Implementation**: Zero divergence in encryption, handshakes, FEC, or wire protocol logic across Android, iOS, and desktop.

---

## 3. Architecture & Directory Structure

```
yip-client/
├── crates/
│   └── yip-core/                   # Single Authoritative Rust Engine
│       ├── src/
│       │   ├── mobile/
│       │   │   ├── channel.rs      # PacketChannel & FdPacketChannel abstraction
│       │   │   ├── engine.rs       # Tokio tunnel engine, FEC & crypto framing
│       │   │   ├── ffi_jni.rs      # JNI exports for Android YipVpnService
│       │   │   └── ffi_c.rs        # C-ABI staticlib exports for iOS SwiftPM
│       │   └── ...
├── android/                        # Pure Native Android Project (Gradle + Compose)
│   ├── app/
│   │   ├── src/main/
│   │   │   ├── java/com/femboyisp/yip/
│   │   │   │   ├── MainActivity.kt # Compose ComponentActivity with edge-to-edge
│   │   │   │   ├── YipVpnService.kt# android.net.VpnService + JNI lifecycle
│   │   │   │   ├── KeystoreVault.kt# Hardware StrongBox/TEE key envelope
│   │   │   │   ├── qr/             # CameraX + ML Kit QR ticket scanner
│   │   │   │   │   ├── QrScannerSheet.kt
│   │   │   │   │   └── QrParser.kt
│   │   │   │   ├── ui/             # Jetpack Compose Material 3 screens & components
│   │   │   │   │   ├── theme/      # OLED pitch-black + Neon Orange palette
│   │   │   │   │   ├── screens/    # TunnelScreen, PeersScreen, StatsScreen, SettingsScreen
│   │   │   │   │   └── components/ # Sparklines, StatusPill, PeerRow, TicketDialog
│   │   │   │   └── data/           # ProfileRepository, TelemetryStateFlow
│   │   │   └── AndroidManifest.xml # Camera, VPN, and Foreground service declarations
│   │   └── build.gradle.kts        # Jetpack Compose, CameraX, ML Kit, JNI bindings
├── ios/                            # Pure Native iOS Project (SwiftPM / Xcode)
│   ├── YipApp/                     # SwiftUI Application
│   │   ├── Views/                  # TunnelView, PeersView, StatsView, SettingsView
│   │   ├── QR/                     # VisionKit / AVFoundation QR scanner sheet
│   │   ├── VpnManager.swift        # NetworkExtension controller
│   │   ├── KeychainVault.swift     # Secure Enclave credential store
│   │   └── Info.plist
│   └── YipPacketTunnel/            # NEPacketTunnelProvider extension
│       ├── PacketTunnelProvider.swift
│       └── Info.plist
├── src-tauri/ & ui/                # Desktop Client (Linux/macOS/Windows)
```

---

## 4. Android Native Specification (Jetpack Compose)

### 4.1 UI Hierarchy & Theme
- **Theme Palette**:
  - Background/Surface: `#000000` (True OLED pitch-black)
  - Card/Container: `#121212` with 1px border `#1F1F1F`
  - Primary Accent: `#FF6600` (Foxy Neon Orange)
  - Optimal Status: `#00FF88` (Vibrant Green)
  - Text: `#EDEDED` (Primary), `#8E8E93` (Secondary)
  - Font: JetBrains Mono for metrics and keys; System Sans for labels
- **Navigation Structure**:
  - Edge-to-edge `Scaffold` honoring `WindowInsets.systemBars` (status bar, punch hole, gesture bar).
  - Bottom `NavigationBar` with 4 primary destinations:
    1. **Tunnel**: Hero status card, large tactile connect button (spring physics + pulse animation), overlay IPv6 badge (`fd00:7969:70...`), profile switcher card, live throughput pill.
    2. **Peers**: Peer card list with public key fingerprints, remote IP:port, live RTT ping, and ML-KEM-768 session status.
    3. **Stats**: Real-time OLED sparkline chart (throughput and latency), Reed-Solomon FEC recovery meter, NAT traversal status.
    4. **Settings**: Hardware Keystore status, split tunneling config, DAITA padding toggles, "Scan QR Ticket" trigger, "Import File", "Backup Mnemonic".

### 4.2 CameraX & QR Scanning
- AndroidX `CameraX` (`androidx.camera:camera-camera2`, `androidx.camera:camera-lifecycle`, `androidx.camera:camera-view`).
- Google ML Kit `com.google.android.gms:play-services-mlkit-barcode-scanning`.
- Viewfinder inside a Compose Modal Bottom Sheet with animated target reticle and torch toggle.
- Background analyzer decodes `yip://ticket?...` payloads, triggers `HapticFeedbackConstants.CONFIRM`, parses profile via Rust FFI, and prompts the user to enroll.
- Includes a gallery picker fallback to import screenshots containing QR codes.

### 4.3 VpnService & JNI Engine
- `MainActivity` prepares VPN using `VpnService.prepare(this)` and requests `POST_NOTIFICATIONS` / `CAMERA` permissions.
- `YipVpnService` manages the virtual TUN interface (`ParcelFileDescriptor`), calls JNI `startTunnel()`, and runs as an Android 14+ `connectedDevice` foreground service.
- Socket exclusion hook: `protect(socketFd)` is called from Rust during UDP socket creation to prevent routing loops.
- `KeystoreVault` protects identity keys with AES-GCM-256 backed by Android Keystore StrongBox/TEE.

---

## 5. iOS Native Specification (SwiftUI)

### 5.1 UI Hierarchy & Theme
- Visual parity with Android: pure OLED pitch-black background, `#FF6600` neon orange accents, SF Symbols iconography.
- Native `TabView` with 4 matching destinations:
  1. **Tunnel**: Tactile power button with spring animation and `UIImpactFeedbackGenerator(style: .medium)`, status badge, profile switcher.
  2. **Peers**: Connected mesh peers with live RTT indicators and cryptographic session info.
  3. **Stats**: Native SwiftUI `Charts` sparkline graphs for download/upload rates and latency jitter, FEC counters, NAT mapping state.
  4. **Settings**: Apple Keychain / Secure Enclave status, split tunneling route management, QR scanner launcher, mnemonic export.

### 5.2 VisionKit QR Scanning
- VisionKit `DataScannerViewController` (iOS 16+) with fallback to `AVCaptureMetadataOutput`.
- Presented as a native SwiftUI sheet with Apple Neural Engine hardware acceleration, optical autofocus, and torch toggle.

### 5.3 NetworkExtension & C-ABI
- `VpnManager.swift` manages `NETunnelProviderManager`, dynamically binds to the active extension bundle ID (`Bundle.main.bundleIdentifier + ".network-extension"`), and shares configuration through App Group `group.com.femboyisp.yip`.
- `PacketTunnelProvider` embeds universal `libyip_core.a` static library via `CYipCore` module map.
- Bridges packets between `NEPacketTunnelFlow` and `yip_mobile_tunnel_feed_packet` / `yip_mobile_tunnel_poll_inbound`.
- Node identity keys are sealed in Apple Keychain with `kSecAccessControlSecureEnclave`.

---

## 6. Shared Core Contracts & FFI Boundaries

### 6.1 Android JNI Interface (`crates/yip-core/src/mobile/ffi_jni.rs`)
```rust
Java_com_femboyisp_yip_YipVpnService_startTunnel(tunFd: Int, configJson: String, socketProtector: Any) -> Long
Java_com_femboyisp_yip_YipVpnService_stopTunnel(handle: Long)
Java_com_femboyisp_yip_YipVpnService_getStatsJson(handle: Long) -> String
Java_com_femboyisp_yip_qr_QrParser_parseTicket(ticketStr: String) -> String
```

### 6.2 iOS C-ABI Interface (`crates/yip-core/src/mobile/ffi_c.rs`)
```c
void* yip_mobile_tunnel_create(const char* config_json);
int32_t yip_mobile_tunnel_start(void* engine);
int32_t yip_mobile_tunnel_feed_packet(void* engine, const uint8_t* data, uintptr_t len);
int32_t yip_mobile_tunnel_poll_inbound(void* engine, uint8_t* out_buf, uintptr_t max_len);
char* yip_mobile_tunnel_get_stats(void* engine);
void yip_mobile_tunnel_free_string(char* s);
int32_t yip_mobile_tunnel_stop(void* engine);
void yip_mobile_tunnel_destroy(void* engine);
```

### 6.3 State Synchronization
- **Android**: `YipVpnService` polls `getStatsJson()` at 1 Hz and updates a thread-safe Kotlin `StateFlow<TunnelTelemetry>`. Compose views observe this flow directly.
- **iOS**: `PacketTunnelProvider` writes snapshots into App Group `group.com.femboyisp.yip/telemetry.json`. `VpnManager` publishes updates to SwiftUI views.

---

## 7. Permissions & Error Handling

### 7.1 Permissions
- **Android**:
  - `INTERNET`
  - `FOREGROUND_SERVICE` & `FOREGROUND_SERVICE_CONNECTED_DEVICE`
  - `POST_NOTIFICATIONS`
  - `CAMERA`
  - `VIBRATE`
  - `BIND_VPN_SERVICE`
- **iOS**:
  - `NSCameraUsageDescription`
  - `com.apple.developer.networking.networkextension` (`packet-tunnel-provider`)
  - App Group: `group.com.femboyisp.yip`

### 7.2 Error Handling & Resilience
- **Camera Denied**: Inline fallback prompt with "Open App Settings" button and "Choose from Gallery" screenshot decoder.
- **VPN Cancelled**: State instantly snaps back to Disconnected; no hanging spinner.
- **Interface Roaming**: Virtual TUN interface remains established during Wi-Fi <-> Cellular handoff while underlying UDP sockets re-bind.
- **Fail-Closed Teardown**: Abnormal engine exit instantly closes the virtual interface to prevent plaintext leakage.

---

## 8. Verification Plan

1. **Build & Packaging**:
   - Compile `yip-core` for `aarch64-linux-android` and package Android APK via Gradle.
   - Cross-compile `libyip_core.a` for `aarch64-apple-ios` and build iOS app via SwiftPM/Xcode.
2. **Device Deployment**:
   - Deploy APK to Samsung Galaxy S20 FE 5G (`SM-G781V`, Android 13) via USB ADB.
   - Deploy iOS app to physical iPhone 15 over USB via xtool.
3. **Interactive Validation**:
   - Verify edge-to-edge rendering without notch/punch-hole clipping.
   - Scan a valid YIP ticket using the native camera viewfinder and verify profile enrollment.
   - Connect tunnel, verify system notification, and observe 120fps live telemetry.
   - Confirm tactile haptic clicks on touch interactions.
