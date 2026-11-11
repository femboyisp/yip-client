# Pure Native Android & iOS Applications Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build pure platform-native mobile clients for both Android (Kotlin + Jetpack Compose + CameraX + ML Kit) and iOS (Swift + SwiftUI + VisionKit) interfacing directly with the shared post-quantum Rust core (`crates/yip-core`).

**Architecture:** A unified Rust core provides asynchronous networking, ML-KEM-768 post-quantum key exchange, and Reed-Solomon FEC over JNI on Android and C-ABI on iOS. Native Android runs via Jetpack Compose with edge-to-edge display insets, `YipVpnService`, and CameraX scanning. Native iOS runs via SwiftUI with VisionKit scanning and `NEPacketTunnelProvider`.

**Tech Stack:** Rust (1.89+), Tokio, Kotlin (1.9+), Jetpack Compose (Material 3), AndroidX CameraX, Google ML Kit Barcode Scanning, Swift 5.9+, SwiftUI, VisionKit, `android.net.VpnService`, NetworkExtension.

## Global Constraints

- Strictly ZERO emojis in any output, code, comments, test logs, commit messages, or PR descriptions.
- Strictly `#![deny(unsafe_code)]` in all Rust crates except encapsulated `unsafe extern "C"` FFI blocks in `ffi_jni.rs` and `ffi_c.rs`.
- True OLED pitch-black background (`#000000`) with `#FF6600` neon orange accents and `#00FF88` optimal green status across both platforms.
- Edge-to-edge layout honoring camera cutouts (punch hole) and system gesture navigation bars.
- 100% test pass rate with zero warnings.

---

## File Structure

```
yip-client/
├── crates/yip-core/
│   ├── src/mobile/
│   │   ├── channel.rs
│   │   ├── engine.rs
│   │   ├── ffi_jni.rs
│   │   └── ffi_c.rs
│   └── tests/mobile_tests.rs
├── android/
│   ├── build.gradle.kts
│   ├── settings.gradle.kts
│   ├── gradle.properties
│   └── app/
│       ├── build.gradle.kts
│       ├── src/main/
│       │   ├── AndroidManifest.xml
│       │   ├── java/com/femboyisp/yip/
│       │   │   ├── MainActivity.kt
│       │   │   ├── YipVpnService.kt
│       │   │   ├── KeystoreVault.kt
│       │   │   ├── data/
│       │   │   │   ├── Models.kt
│       │   │   │   └── VpnRepository.kt
│       │   │   ├── qr/
│       │   │   │   ├── QrParser.kt
│       │   │   │   └── QrScannerSheet.kt
│       │   │   └── ui/
│       │   │       ├── theme/
│       │   │       │   ├── Color.kt
│       │   │       │   ├── Theme.kt
│       │   │       │   └── Type.kt
│       │   │       ├── components/
│       │   │       │   ├── SparklineChart.kt
│       │   │       │   ├── StatusBadge.kt
│       │   │       │   ├── TactileConnectButton.kt
│       │   │       │   └── PeerCard.kt
│       │   │       └── screens/
│       │   │           ├── MainScreen.kt
│       │   │           ├── TunnelScreen.kt
│       │   │           ├── PeersScreen.kt
│       │   │           ├── StatsScreen.kt
│       │   │           └── SettingsScreen.kt
│       │   └── res/
│       │       ├── values/
│       │       │   ├── strings.xml
│       │       │   └── themes.xml
│       │       └── mipmap-.../
├── gen/apple/
│   ├── CYipCore/
│   ├── YipApp/
│   │   ├── YipApp.swift
│   │   ├── ContentView.swift
│   │   ├── VpnManager.swift
│   │   ├── KeychainVault.swift
│   │   ├── Views/
│   │   └── QR/
│   └── YipPacketTunnel/
```

---

## Tasks

### Task 1: Android Native Gradle Scaffolding & Dependencies

**Files:**
- Create: `android/build.gradle.kts`
- Create: `android/settings.gradle.kts`
- Create: `android/gradle.properties`
- Create: `android/app/build.gradle.kts`
- Modify: `crates/yip-core/src/mobile/ffi_jni.rs`

**Interfaces:**
- Consumes: `crates/yip-core` via JNI
- Produces: Compilable Android project with Jetpack Compose (BOM 2024.09.00+), CameraX (1.3.4+), and ML Kit Barcode Scanning (17.3.0+)

- [ ] **Step 1.1: Verify Rust JNI ticket parser export in `crates/yip-core/src/mobile/ffi_jni.rs`**

Add ticket validation and parsing JNI function:
```rust
#[no_mangle]
pub unsafe extern "C" fn Java_com_femboyisp_yip_qr_QrParser_parseTicket(
    mut env: jni::JNIEnv,
    _this: jni::objects::JObject,
    ticket_jstr: jni::objects::JString,
) -> jni::sys::jstring {
    let ticket_str: String = match env.get_string(&ticket_jstr) {
        Ok(s) => s.into(),
        Err(_) => return std::ptr::null_mut(),
    };

    // Decode and validate ticket payload
    let profile_json = match crate::mobile::parse_mobile_ticket(&ticket_str) {
        Ok(json) => json,
        Err(e) => format!("{{\"error\":\"{}\"}}", e),
    };

    match env.new_string(profile_json) {
        Ok(jstr) => jstr.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}
```

- [ ] **Step 1.2: Create `android/settings.gradle.kts` and `android/gradle.properties`**

Configure project name, repositories (Google Maven, Maven Central), and Compose compiler settings.

- [ ] **Step 1.3: Create root `android/build.gradle.kts` and `android/app/build.gradle.kts`**

Enable Compose, Material 3, CameraX, and ML Kit dependencies:
```kotlin
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.femboyisp.yip"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.femboyisp.yip"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "0.1.0"
        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }
    buildFeatures {
        compose = true
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.09.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.5")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.5")
    
    // CameraX & ML Kit
    implementation("androidx.camera:camera-camera2:1.3.4")
    implementation("androidx.camera:camera-lifecycle:1.3.4")
    implementation("androidx.camera:camera-view:1.3.4")
    implementation("com.google.mlkit:barcode-scanning:17.3.0")
    implementation("com.google.guava:guava:33.3.0-android")
}
```

- [ ] **Step 1.4: Run Gradle sync and verify clean configuration**

Run: `JAVA_HOME=/opt/android-studio/jbr ANDROID_HOME=/home/zoa/Android/Sdk ./gradlew tasks`
Expected: `BUILD SUCCESSFUL`

- [ ] **Step 1.5: Commit scaffolding**

```bash
git add android/ crates/yip-core/
git commit -m "chore(android): setup pure native Compose and CameraX Gradle scaffolding"
```

---

### Task 2: Android Compose OLED Theme & Navigation Shell

**Files:**
- Create: `android/app/src/main/java/com/femboyisp/yip/ui/theme/Color.kt`
- Create: `android/app/src/main/java/com/femboyisp/yip/ui/theme/Theme.kt`
- Create: `android/app/src/main/java/com/femboyisp/yip/ui/theme/Type.kt`
- Create: `android/app/src/main/java/com/femboyisp/yip/ui/screens/MainScreen.kt`
- Modify: `android/app/src/main/java/com/femboyisp/yip/MainActivity.kt`

**Interfaces:**
- Consumes: Compose Material 3 `Scaffold`, `NavigationBar`, `NavigationBarItem`
- Produces: 4-tab Edge-to-Edge Navigation shell (`Tunnel`, `Peers`, `Stats`, `Settings`)

- [ ] **Step 2.1: Implement OLED theme tokens in `Color.kt` and `Theme.kt`**

Define `#000000` background, `#FF6600` neon orange primary, `#00FF88` connected status, `#121212` card surface, and border `#1F1F1F`.

- [ ] **Step 2.2: Implement `MainScreen.kt` with persistent bottom NavigationBar**

Create enum `Screen(val route: String, val title: String, val icon: ImageVector)`:
- `Tunnel`
- `Peers`
- `Stats`
- `Settings`
Honor `WindowInsets.navigationBars` and `WindowInsets.statusBars` so content is never clipped by the punch hole or bottom gesture pill.

- [ ] **Step 2.3: Update `MainActivity.kt` with `enableEdgeToEdge()` and Compose content**

Set Compose theme and render `MainScreen`.

- [ ] **Step 2.4: Test build and verify compilation**

Run: `JAVA_HOME=/opt/android-studio/jbr ANDROID_HOME=/home/zoa/Android/Sdk ./gradlew compileDebugKotlin`
Expected: `BUILD SUCCESSFUL`

- [ ] **Step 2.5: Commit theme and navigation shell**

```bash
git add android/app/src/main/java/com/femboyisp/yip/ui/
git commit -m "feat(android): add OLED Compose theme and edge-to-edge navigation shell"
```

---

### Task 3: Android Tunnel & Peers Screens with StateFlow

**Files:**
- Create: `android/app/src/main/java/com/femboyisp/yip/data/Models.kt`
- Create: `android/app/src/main/java/com/femboyisp/yip/data/VpnRepository.kt`
- Create: `android/app/src/main/java/com/femboyisp/yip/ui/components/TactileConnectButton.kt`
- Create: `android/app/src/main/java/com/femboyisp/yip/ui/components/StatusBadge.kt`
- Create: `android/app/src/main/java/com/femboyisp/yip/ui/components/PeerCard.kt`
- Create: `android/app/src/main/java/com/femboyisp/yip/ui/screens/TunnelScreen.kt`
- Create: `android/app/src/main/java/com/femboyisp/yip/ui/screens/PeersScreen.kt`

**Interfaces:**
- Consumes: `YipVpnService`, `StateFlow<VpnState>`, `StateFlow<List<PeerInfo>>`
- Produces: Interactive Tunnel screen with tactile connect button and Peers list with live RTT

- [ ] **Step 3.1: Define data models and `VpnRepository.kt`**

Model `VpnState(connected: Boolean, overlayIp: String?, networkId: String?, rttMs: Double, downMbps: Double, upMbps: Double)` and `PeerInfo(id: String, endpoint: String, rttMs: Double, handshakeSecsAgo: Long, pqKyberState: String)`.

- [ ] **Step 3.2: Implement `TactileConnectButton.kt`**

Large round button with pulsing neon-orange border glow when connected, spring scale compression on touch down (`pointerInput` / `animateFloatAsState`), and `HapticFeedbackConstants.CONFIRM` trigger.

- [ ] **Step 3.3: Implement `TunnelScreen.kt`**

Render:
1. Status pill (`DISCONNECTED` in `#8E8E93` or `CONNECTED` in `#00FF88`).
2. Tactile Connect Button.
3. Active Profile card with modal bottom sheet for switching networks.
4. Assigned IPv6 pill (`fd00:7969:70...`).
5. Live throughput chips (Down/Up Mbps, Ping RTT).

- [ ] **Step 3.4: Implement `PeersScreen.kt` with `PeerCard.kt`**

LazyColumn displaying peer cards:
- Peer fingerprint / alias.
- Remote socket address (`198.51.100.24:51820`).
- Live RTT badge with colored ping latency indicator (<30ms green, <80ms yellow, >80ms orange).
- Handshake status ("ML-KEM-768 rekey 12s ago").

- [ ] **Step 3.5: Run unit test / build check**

Run: `JAVA_HOME=/opt/android-studio/jbr ANDROID_HOME=/home/zoa/Android/Sdk ./gradlew compileDebugKotlin`
Expected: `BUILD SUCCESSFUL`

- [ ] **Step 3.6: Commit Tunnel and Peers screens**

```bash
git add android/app/src/main/java/com/femboyisp/yip/
git commit -m "feat(android): implement native Tunnel and Peers Compose screens with live telemetry"
```

---

### Task 4: Android Stats & Settings Screens

**Files:**
- Create: `android/app/src/main/java/com/femboyisp/yip/ui/components/SparklineChart.kt`
- Create: `android/app/src/main/java/com/femboyisp/yip/ui/screens/StatsScreen.kt`
- Create: `android/app/src/main/java/com/femboyisp/yip/ui/screens/SettingsScreen.kt`

**Interfaces:**
- Consumes: Telemetry snapshots from `VpnRepository`, `KeystoreVault` status
- Produces: 120fps Canvas sparkline graphs, FEC recovery meters, and security settings

- [ ] **Step 4.1: Implement `SparklineChart.kt` using native Compose `Canvas`**

Render smooth quadratic bezier curves for throughput (down/up) and latency with gradient fills under the line on pure OLED black.

- [ ] **Step 4.2: Implement `StatsScreen.kt`**

Display:
- Real-time Throughput Sparkline.
- Latency Jitter graph.
- Reed-Solomon FEC recovery rate gauge (percentage recovered vs unrecoverable).
- NAT traversal probe card (STUN discovery type, public endpoint, hole-punching status).

- [ ] **Step 4.3: Implement `SettingsScreen.kt`**

Display:
- Hardware Keystore Card: Displays "StrongBox / TEE Hardware Protected".
- Split Tunneling Toggle: Option to bypass mesh for local LAN subnets.
- DAITA Traffic Shaping: Select between Off, Conservative, and Aggressive padding.
- Network Actions: "Scan QR Ticket", "Import .yipnet File", "Backup Mnemonic".

- [ ] **Step 4.4: Verify compilation**

Run: `JAVA_HOME=/opt/android-studio/jbr ANDROID_HOME=/home/zoa/Android/Sdk ./gradlew compileDebugKotlin`
Expected: `BUILD SUCCESSFUL`

- [ ] **Step 4.5: Commit Stats and Settings screens**

```bash
git add android/app/src/main/java/com/femboyisp/yip/
git commit -m "feat(android): implement native Stats and Settings Compose screens with Canvas sparklines"
```

---

### Task 5: Android CameraX & Google ML Kit QR Ticket Scanner

**Files:**
- Create: `android/app/src/main/java/com/femboyisp/yip/qr/QrScannerSheet.kt`
- Create: `android/app/src/main/java/com/femboyisp/yip/qr/QrParser.kt`
- Modify: `android/app/src/main/AndroidManifest.xml`

**Interfaces:**
- Consumes: CameraX `ImageAnalysis`, Google ML Kit `BarcodeScanning`
- Produces: Modal Bottom Sheet with live camera viewfinder that detects `yip://ticket?...` and enrolls profile

- [ ] **Step 5.1: Add `CAMERA` permission and hardware feature in `AndroidManifest.xml`**

```xml
<uses-permission android:name="android.permission.CAMERA" />
<uses-feature android:name="android.hardware.camera" android:required="false" />
```

- [ ] **Step 5.2: Implement `QrParser.kt`**

JNI bridge to `crates/yip-core` to decode base64url ticket payloads and validate cryptographic signatures.

- [ ] **Step 5.3: Implement `QrScannerSheet.kt` with CameraX preview**

- Create `AndroidView` hosting `PreviewView`.
- Bind `Preview` and `ImageAnalysis` to `ProcessCameraProvider`.
- Configure `BarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build()`.
- Process frames in background executor (`Executors.newSingleThreadExecutor()`).
- On barcode match:
  - Vibrate with `HapticFeedbackConstants.CONFIRM`.
  - Parse ticket via `QrParser.parseTicket()`.
  - Display "Enroll Network" confirmation dialog with Network ID, Route Mode, and Endpoint.

- [ ] **Step 5.4: Add gallery picker fallback in `QrScannerSheet.kt`**

Use `rememberLauncherForActivityResult(ActivityResultContracts.GetContent())` to allow selecting a screenshot from photos, running `InputImage.fromFilePath()`.

- [ ] **Step 5.5: Build APK and verify compilation**

Run: `JAVA_HOME=/opt/android-studio/jbr ANDROID_HOME=/home/zoa/Android/Sdk ./gradlew assembleDebug`
Expected: `BUILD SUCCESSFUL`

- [ ] **Step 5.6: Commit QR Scanner implementation**

```bash
git add android/app/src/main/java/com/femboyisp/yip/qr/
git commit -m "feat(android): add native CameraX and ML Kit QR ticket scanner sheet"
```

---

### Task 6: Android Galaxy S20 Physical Verification & Optimization

**Files:**
- Test target: Samsung Galaxy S20 FE 5G (`SM-G781V`, Android 13) via ADB

**Interfaces:**
- Consumes: Compiled `app-debug.apk`
- Produces: Verified physical installation, verified camera scan, and active VPN connection

- [ ] **Step 6.1: Build universal/arm64 debug APK**

Run: `JAVA_HOME=/opt/android-studio/jbr ANDROID_HOME=/home/zoa/Android/Sdk ./gradlew assembleDebug`

- [ ] **Step 6.2: Install to Samsung Galaxy S20**

Run: `adb -s RFCRB0TKFLN install -r android/app/build/outputs/apk/debug/app-debug.apk`
Expected: `Success`

- [ ] **Step 6.3: Launch app and verify edge-to-edge layout**

Run: `adb -s RFCRB0TKFLN shell am start -n com.femboyisp.yip/.MainActivity`
Capture screenshot: `adb -s RFCRB0TKFLN exec-out screencap -p > /tmp/s20_native_screen.png`
Verify top status bar and bottom gesture pill do not overlap UI controls.

- [ ] **Step 6.4: Test CameraX Scanner on Device**

Trigger QR scan sheet, grant runtime camera permission, point at a test QR code, and verify instant capture.

- [ ] **Step 6.5: Test Connect Toggle on Device**

Tap CONNECT button, verify `YipVpnService` starts, verify sticky notification appears, and verify sparkline animates.

- [ ] **Step 6.6: Commit verification evidence**

```bash
git commit --allow-empty -m "test(android): verify pure native Compose client on physical Samsung Galaxy S20"
```

---

### Task 7: iOS Native SwiftUI Scaffold & Navigation

**Files:**
- Create: `gen/apple/YipApp/Views/MainTabView.swift`
- Create: `gen/apple/YipApp/Views/TunnelView.swift`
- Create: `gen/apple/YipApp/Views/PeersView.swift`
- Create: `gen/apple/YipApp/Views/StatsView.swift`
- Create: `gen/apple/YipApp/Views/SettingsView.swift`
- Modify: `gen/apple/YipApp/ContentView.swift`

**Interfaces:**
- Consumes: SwiftUI `TabView`, `VpnManager.shared`
- Produces: 4-tab native iOS navigation shell matching Android design

- [ ] **Step 7.1: Implement `MainTabView.swift` with 4 native tabs**

Define `TabView` with `TunnelView`, `PeersView`, `StatsView`, `SettingsView` using SF Symbols (`network`, `person.2`, `chart.xyaxis.line`, `gearshape`).

- [ ] **Step 7.2: Implement `TunnelView.swift`**

Tactile circular power button with `UIImpactFeedbackGenerator(style: .medium)`, status badge, profile switcher, and live throughput chips.

- [ ] **Step 7.3: Implement `PeersView.swift` and `StatsView.swift`**

Peers list with RTT indicators and SwiftUI `Charts` for live latency/throughput curves.

- [ ] **Step 7.4: Test compile with SwiftPM / xtool**

Run: `cd /home/zoa/projects/femboy/yip-client && xtool build`
Expected: `Build complete!`

- [ ] **Step 7.5: Commit iOS SwiftUI views**

```bash
git add gen/apple/YipApp/Views/
git commit -m "feat(ios): implement native SwiftUI 4-tab views matching Android architecture"
```

---

### Task 8: iOS Native Camera / VisionKit QR Scanner Sheet

**Files:**
- Create: `gen/apple/YipApp/QR/DataScannerView.swift`
- Create: `gen/apple/YipApp/QR/QrScannerSheet.swift`
- Modify: `gen/apple/YipApp/Info.plist`

**Interfaces:**
- Consumes: VisionKit `DataScannerViewController`, `AVCaptureMetadataOutput`
- Produces: Native sheet for instant zero-latency QR ticket scanning

- [ ] **Step 8.1: Add `NSCameraUsageDescription` to `Info.plist`**

Add: *"YIP requires camera access to scan mesh network QR tickets."*

- [ ] **Step 8.2: Implement `DataScannerView.swift` (`UIViewControllerRepresentable`)**

Wrap `DataScannerViewController` with recognized items delegate parsing `yip://ticket?...` codes.

- [ ] **Step 8.3: Implement fallback `AVCaptureView.swift` for older devices**

`AVCaptureSession` with `AVCaptureMetadataOutput` parsing `.qr` types.

- [ ] **Step 8.4: Build and test compilation**

Run: `cd /home/zoa/projects/femboy/yip-client && xtool build`
Expected: `Build complete!`

- [ ] **Step 8.5: Commit iOS QR scanner**

```bash
git add gen/apple/YipApp/QR/ gen/apple/YipApp/Info.plist
git commit -m "feat(ios): add native VisionKit and AVCapture QR scanner sheet"
```

---

### Task 9: iOS NetworkExtension & CYipCore C-ABI Integration

**Files:**
- Modify: `gen/apple/YipApp/VpnManager.swift`
- Modify: `gen/apple/YipPacketTunnel/PacketTunnelProvider.swift`
- Modify: `crates/yip-core/src/mobile/ffi_c.rs`

**Interfaces:**
- Consumes: `CYipCore` C-ABI (`yip_mobile_tunnel_*`)
- Produces: Asynchronous packet pumping between `NEPacketTunnelFlow` and `MobileTunnelEngine`

- [ ] **Step 9.1: Connect `PacketTunnelProvider.swift` to `CYipCore` C-ABI**

Feed packets between `NEPacketTunnelFlow` and `yip_mobile_tunnel_feed_packet` / `yip_mobile_tunnel_poll_inbound`.

- [ ] **Step 9.2: Implement in-app user-space tunnel engine fallback**

Allow starting `yip_mobile_tunnel_create` directly inside `YipApp` on free developer accounts that lack `com.apple.developer.networking.networkextension`.

- [ ] **Step 9.3: Run full cross-compilation check**

Run: `cargo build --manifest-path crates/yip-core/Cargo.toml --target aarch64-apple-ios --release`
Expected: `Finished release [optimized] target(s)`

- [ ] **Step 9.4: Commit iOS tunnel integration**

```bash
git add gen/apple/ crates/yip-core/
git commit -m "feat(ios): bridge NetworkExtension and in-app fallback with CYipCore C-ABI"
```
