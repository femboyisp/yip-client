# yip-client

[![Core Protocol](https://img.shields.io/badge/mobile%20handshake-v3-ff6600.svg)](https://github.com/femboyisp/yip)
[![CI](https://github.com/femboyisp/yip-client/actions/workflows/ci.yml/badge.svg)](https://github.com/femboyisp/yip-client/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-2021%20%7C%201.89+-ff6600.svg)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)

Official **desktop and mobile client applications** for the **[yip](https://github.com/femboyisp/yip)** post-quantum mesh VPN 

- **Desktop App (Linux, macOS, Windows)**: Built with Tauri v2, Svelte 5, and `yip-core`. Talks to the local `yipd` service over its versioned control socket (`/run/yipd/yip.sock`, or `\\.\pipe\yipd` on Windows), using yip's own crates. yipd runs the tunnel; the app shows its state, peers, and live telemetry. yipd 0.3.0 runs only on Linux, so the macOS and Windows apps can't connect to anything yet.
- **Mobile Apps (iOS & Android)**: Native SwiftUI (`NEPacketTunnelProvider`) and Kotlin/Jetpack Compose (`VpnService`) clients powered by `yip-core` over C-ABI and JNI, supporting QR enrollment, `yip-rendezvous` peer discovery, mesh-only routing, and configurable DNS.

**Mobile compatibility** — This branch uses [handshake v3](https://github.com/femboyisp/yip/issues/620).
The phone and its mesh peers need matching v3 builds. A phone running this
branch cannot establish a tunnel with a v0.3.0 peer. Coordinate the upgrade
across each mesh. The desktop app uses the handshake of its local daemon.
See the [interoperability checks](docs/development.md#26-mobile-handshake-v3-with-a-matching-yip-checkout).

For the underlying VPN daemon (`yipd`), FEC engine, AF_XDP datapath, and benchmarks, see **[femboyisp/yip](https://github.com/femboyisp/yip)**.

---

## Client Features

- **Desktop Control Plane UI**: Manage `yipd` connections, inspect peer RTT/endpoints/PQ handshake status, set yipd's DAITA traffic shaping and split rules, and view rolling throughput/latency sparklines.
- **Native iOS & Android VPN Clients**:
  - **iOS**: `YipApp` + `YipPacketTunnel` (`NEPacketTunnelProvider`) with `libyip_core.a` static FFI and App Group Keychain vault.
  - **Android**: Jetpack Compose app + `YipVpnService` with `libyip_core.so` JNI bridge and Android Keystore persistence.
- **QR Code & Manual Profile Management**: Scan `yip://join?ticket=...` QR tickets from `yipmesh.tech/cloud`, or add, edit, switch, and remove profiles directly in the app.
- **Routing & Custom DNS**: mesh-only routing (`MeshOnly`), with configurable DNS servers. `SplitTunnel` on a phone routes the same as `MeshOnly` for now. The apps can't set up a full tunnel yet: phones hide `ExitNode` and connect mesh-only, and on the desktop exit routes are set in yipd's own configuration. See [routing modes](docs/client-guide.md#routing-modes).
- **Key Storage**: phones keep keys in the iOS Keychain or under an Android Keystore key. The desktop app keeps the keys of imported tickets in `~/.config/yip/profiles.json`, readable only by you (mode 0600 on Linux and macOS) and not encrypted; it does not use the system keyring yet. yipd keeps its own keys in its own configuration.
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
YIP_SOCKET=~/.yip/yipd.sock cargo run -p yip-core --example mock_yipd

# Terminal 2: Launch Tauri desktop client. The app only trusts a socket
# served by root, so name the mock and your own uid explicitly.
YIP_SOCKET=~/.yip/yipd.sock YIP_DAEMON_UID=$(id -u) npm --prefix ui run tauri dev
```

#### With Live `yipd` (0.3.0)
```bash
sudo systemctl start yipd
sudo usermod -aG yip $USER   # read access to the control socket; log out and back in
npm --prefix ui run tauri dev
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

## Desktop and `yipd`

`yipd` owns the tunnel (TUN device, handshakes, FEC). The desktop app runs no data plane: it talks to `yipd` over its local control socket with `yip_core::control`, which uses yipd's own typed request and response types (`yip_proto::control`, control protocol v1, femboyisp/yip#369).

- **Socket:** `/run/yipd/yip.sock` (yipd's root-owned runtime directory), or `\\.\pipe\yipd` on Windows. You can override it with `YIP_SOCKET`. There is no `/tmp` or home-directory fallback.
- **Who serves it:** before the first byte, the client checks that the server is yipd.
  - On Unix, the socket and its directory must be owned by root (or `YIP_DAEMON_UID`) and not world-writable, and the server's uid (`SO_PEERCRED`) must be root (or `YIP_DAEMON_UID`).
  - On Windows, the pipe's owner must be LocalSystem, `NT SERVICE\yipd`, `YIP_DAEMON_SID` or Administrators, and the server process must run as LocalSystem, `NT SERVICE\yipd` or `YIP_DAEMON_SID`. The server PID is re-checked while its process is open.

  Anything else is refused as possibly impersonating yipd.
- **Wire:** one JSON object per line. The first request is `hello` with the version range. Then come typed commands (`status`, `list_peers`, `subscribe`, ...), and `subscribe` streams telemetry frames.
- **Roles:** yipd grants each caller a role from its uid and groups.

  | role | held by (default) | covers |
  |---|---|---|
  | read | group `yip` | `status`, `list_peers`, `subscribe`, `cert_status`, `get_*` |
  | operate | group `yip-operators` | `set_split_tunnel`, `set_fec_config`, `set_daita_config`, `get_crypto_status`, `ping_peer`, `trace_path` |
  | admin | root, yipd's own user | `add_peer`, `remove_peer`, `cert_renew`, `trigger_rekey`, `reload`, `create_ticket` |

  The socket is `0660 root:yip`. A user outside `yip` gets **"Permission denied ... Add your user to the `yip` group (`sudo usermod -aG yip $USER`), then log out and back in."** A command above your role names the role it needs.
- **Tunnel state:** the app shows one state machine (`yip_core::tunnel`), driven by `control::DaemonLink`.
  - **Connecting:** socket, `hello`, `status`.
  - **Connected:** the telemetry stream is up.
  - **Reconnecting:** yipd restarted; the app retries with backoff.
  - **Error:** with the reason and the fix.
  - **Disconnected:** detached.

  yipd has no connect or disconnect command, so **Connect** attaches the app to yipd and **Disconnect** detaches it. The tunnel keeps running under the yipd service (`sudo systemctl stop yipd` stops it).

```bash
# What the app sends, by hand (as a member of `yip`):
printf '%s\n' '{"cmd":"hello","min_version":1,"max_version":1}' '{"cmd":"status"}' | nc -U /run/yipd/yip.sock
```

---

## Repository Structure

```text
yip-client/
├── crates/
│   ├── yip-conf/              # yipd configuration file parser
│   ├── yip-netguard/          # Linux helper: kill switch and mesh DNS
│   ├── yip-ops/               # yipc: safe yipd upgrades and the doctor bundle
│   └── yip-core/              # Shared core: yipd control client (desktop), tunnel state machine, devices, mobile engine and FFI/JNI
├── src-tauri/                 # Tauri v2 desktop backend & system tray
├── ui/                        # Desktop frontend (Svelte 5 + Tailwind CSS + Playwright E2E)
├── android/                   # Native Android Kotlin/Compose app + YipVpnService
├── gen/
│   └── apple/                 # Native iOS SwiftUI app (YipApp), YipPacketTunnel, and YipShared
├── packaging/                 # Linux and macOS packages
├── scripts/                   # Build and test scripts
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
YIPD_BIN=~/.cache/yipd-e2e/bin/yipd scripts/netns-yipd-e2e.sh   # desktop vs a stock yipd (sudo)
swift test --package-path gen/apple/YipShared
cd android && ./gradlew testDebugUnitTest
```

---

## Documentation & License

- [User & CLI Client Guide](docs/client-guide.md)
- [Architecture & Protocol Specification](docs/architecture.md)
- [Developer & Testing Guide](docs/development.md)
- [Changelog](CHANGELOG.md)

Licensed under the GNU Affero General Public License v3.0 or later ([LICENSE](LICENSE)).
