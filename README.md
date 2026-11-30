# yip-client

[![Core Protocol](https://img.shields.io/badge/yip%20protocol-v0.2.0-ff6600.svg)](https://github.com/femboyisp/yip)
[![Web](https://img.shields.io/badge/web-yipmesh.tech-00ff88.svg)](https://yipmesh.tech)
[![CI](https://github.com/femboyisp/yip-client/actions/workflows/ci.yml/badge.svg)](https://github.com/femboyisp/yip-client/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-2021%20%7C%201.89+-ff6600.svg)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)

Official **desktop and mobile client applications** for the **[yip](https://github.com/femboyisp/yip)** post-quantum mesh VPN (`yipd` daemon and [yipmesh.tech](https://yipmesh.tech) cloud control plane).

- **Desktop App (Linux, macOS, Windows)**: Built with Tauri v2, Svelte 5, and `yip-core`. Connects to the `yipd` background service over UNIX domain sockets (`/run/yipd/yip.sock`) or Windows Named Pipes (`\\.\pipe\yipd`) to manage profiles, peers, crypto workers, DNS, and live telemetry.
- **Mobile Apps (iOS & Android)**: Native SwiftUI (`NEPacketTunnelProvider`) and Kotlin/Jetpack Compose (`VpnService`) clients powered by `yip-core` over C-ABI and JNI, supporting QR enrollment from [yipmesh.tech/cloud](https://yipmesh.tech/cloud), `yip-rendezvous` peer discovery, `MeshOnly` / `SplitTunnel` / `ExitNode` routing, and configurable DNS.

For the underlying VPN daemon (`yipd`), FEC engine, AF_XDP datapath, and benchmarks, see **[femboyisp/yip](https://github.com/femboyisp/yip)**.

---

## Client Features

- **Desktop Control Plane UI**: Manage `yipd` connections, inspect peer RTT/endpoints/PQ handshake status, toggle DAITA traffic shaping and split tunneling, and view rolling throughput/latency sparklines.
- **Native iOS & Android VPN Clients**:
  - **iOS**: `YipApp` + `YipPacketTunnel` (`NEPacketTunnelProvider`) with `libyip_core.a` static FFI and App Group Keychain vault.
  - **Android**: Jetpack Compose app + `YipVpnService` with `libyip_core.so` JNI bridge and Android Keystore persistence.
- **QR Code & Manual Profile Management**: Scan `yip://join?ticket=...` QR tickets from `yipmesh.tech/cloud`, or add, edit, switch, and remove profiles directly in the app.
- **Tunneling Modes & Custom DNS**: Switch between `MeshOnly` (`fd00::/8`), `SplitTunnel`, and `ExitNode` (`0.0.0.0/0` + `::/0`), with configurable DNS servers.
- **Hardware-Backed Key Storage**: Stores identity material in the OS Keychain / Keystore / Keyring.
- **Strict OLED Design System**: Pitch black (`#000000`), elevated card surfaces (`#060606`), neon orange accents (`#ff6600`), monospace telemetry, and zero emojis.

---

## Quick Start

### 1. Desktop UI Preview (Browser Mode)
Preview the Svelte 5 desktop interface with simulated `yipd` peers and telemetry:

```bash
cd ui && npm install
npm run dev
```

Visit `http://localhost:5173`.

### 2. Native Desktop App (`yip-app`)

#### With Mock Daemon (No root or kernel TUN required)
```bash
# Terminal 1: Start mock yipd IPC fixture
cargo run -p yip-core --example mock_yipd

# Terminal 2: Launch Tauri desktop client
npm --prefix ui run tauri dev
```

#### With Live `yipd` (`femboyisp/yip` v0.2.0)
```bash
sudo systemctl start yipd
cargo run -p yip-app
```

### 3. Mobile Clients (iOS & Android)
- **Android**: Build `libyip_core.so` for `aarch64-linux-android` into `android/app/src/main/jniLibs/arm64-v8a/`, then run:
  ```bash
  cd android && ./gradlew testDebugUnitTest assembleDebug
  ```
- **iOS**: Build `libyip_core.a` for `aarch64-apple-ios` and deploy via `xtool` or Xcode:
  ```bash
  cargo rustc -p yip-core --release --target aarch64-apple-ios --crate-type staticlib
  xtool dev run
  ```

---

## Daemon IPC Protocol

The desktop client communicates with `yipd` over `/run/yipd/yip.sock` (Unix) or `\\.\pipe\yipd` (Windows) using JSON-Lines:

```bash
echo '{"cmd":"status"}' | nc -U /run/yipd/yip.sock
echo '{"cmd":"connect","profile":"prod-mesh"}' | nc -U /run/yipd/yip.sock
echo '{"cmd":"list_peers"}' | nc -U /run/yipd/yip.sock
echo '{"cmd":"set_crypto_workers","crypto_workers":8}' | nc -U /run/yipd/yip.sock
```

---

## Repository Structure

```text
yip-client/
├── crates/
│   └── yip-core/              # Shared Rust client core, IPC, crypto, mobile FFI/JNI, Windows Wintun/SCM
├── src-tauri/                 # Tauri v2 desktop backend & system tray
├── ui/                        # Desktop frontend (Svelte 5 + Tailwind CSS + Playwright E2E)
├── android/                   # Native Android Kotlin/Compose app + YipVpnService
├── gen/
│   └── apple/                 # Native iOS SwiftUI app (YipApp), YipPacketTunnel, and YipShared
└── docs/                      # Client guides, architecture specs, and validation docs
```

---

## Verification & Quality Gates

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
npm --prefix ui run check
npm --prefix ui run test:e2e
swift test --package-path gen/apple/YipShared
cd android && ./gradlew testDebugUnitTest
```

---

## Documentation & License

- [User & CLI Client Guide](docs/client-guide.md)
- [Architecture & Protocol Specification](docs/architecture.md)
- [Developer & Testing Guide](docs/development.md)
- [Official Web Platform & Control Plane](https://yipmesh.tech)

Licensed under the GNU Affero General Public License v3.0 or later ([LICENSE](LICENSE)).
