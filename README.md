# yip

[![CI](https://github.com/femboyisp/yip-client/actions/workflows/ci.yml/badge.svg)](https://github.com/femboyisp/yip-client/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/badge/coverage-97.09%25-00ff88.svg)](https://github.com/femboyisp/yip-client)
[![Rust](https://img.shields.io/badge/rust-2021%20%7C%201.89+-ff6600.svg)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](LICENSE)

A sleek, ultra-dense, post-quantum mesh VPN application. Built with Tauri v2, Svelte 5, and Rust, featuring hybrid ML-KEM-768 (with ML-KEM-1024 and ML-KEM-512 support) + Ed25519 cryptography, BLAKE3 self-certifying IPv6 overlay addressing, and high-precision telemetry.

---

## Features

- **Post-Quantum Hybrid Cryptography**: Implements FIPS 203 **ML-KEM-768** key encapsulation by default (with ML-KEM-1024 Level 5 and ML-KEM-512 Level 1 options) combined with **Ed25519** digital signatures, immune to "harvest-now, decrypt-later" quantum adversary attacks.
- **Self-Certifying IPv6 Addressing**: Computes cryptographically verified overlay addresses using **BLAKE3** hash digests over the combined public keys with the standard `fd00:7969:70...` (`yip`) prefix.
- **Foxy Sleek Visual System**: OLED pitch black (`#000000`), deep card surfaces (`#060606`), glowing neon orange accents (`#ff6600`), optimal green indicators (`#00ff88`), monospace telemetry, and strictly zero emojis.
- **Live Peer Matrix**: Monospace telemetry board visualizing direct P2P connections vs relayed paths, round-trip latency, and cumulative bandwidth.
- **Rolling Equalizer Sparklines**: Real-time throughput sampling buffer rendering download/upload bitrates and forward error correction (FEC) loss rates.
- **Multi-Network Profile Switching**: Seamlessly manage networks across `MeshOnly`, `FullExitNode`, and `SplitTunnel` modes with atomic configuration writes.
- **Hardware-Backed Credential Storage**: Securely stores private identity keys inside the operating system keychain / hardware keyring.
- **Rigorous Verification**: 97% unit test coverage gate enforced by `cargo llvm-cov` alongside automated **Playwright E2E testing**.

---

## Quick Start

### 1. In-Browser Interactive Preview
Preview the UI, animations, and telemetry directly in your browser with zero daemon setup:

```bash
# Install UI dependencies
cd ui && npm install

# Start Vite preview server
npm run dev
```

Visit `http://localhost:5173`. In browser mode, `yip` automatically activates simulated live peers and rolling telemetry.

---

### 2. Run the Native Desktop App

#### Using the Mock Daemon (Recommended for local testing)
Test full UNIX socket IPC and daemon control without requiring root permissions or a running kernel network driver:

```bash
# Terminal 1: Start mock network daemon
cargo run -p yip-core --example mock_yipd

# Terminal 2: Run desktop application
./target/release/yip-app
# Or run with live hot reloading:
npm run tauri dev
```

#### Production Standalone Binary & Packages
To compile the self-contained native desktop executable or Linux bundles:

```bash
# Standalone binary with embedded webview assets:
npm --prefix ui run build
cargo build --release --package yip-app
./target/release/yip-app

# Build Debian (.deb) package:
npm run package:deb

# Build AppImage package:
npm run package:appimage
```

---

## Repository Structure

```
yip-client/
├── crates/
│   └── yip-core/              # Core protocol library (#![forbid(unsafe_code)])
│       ├── src/
│       │   ├── crypto.rs      # ML-KEM-768/1024/512 + Ed25519 + BLAKE3 IPv6
│       │   ├── errors.rs      # Error handling definitions
│       │   ├── ipc.rs         # UNIX socket IPC client
│       │   ├── mock.rs        # In-process mock daemon fixture
│       │   ├── profile.rs     # Multi-network profile persistence
│       │   ├── storage.rs     # OS Keyring & in-memory secret stores
│       │   └── telemetry.rs   # Rolling sparkline telemetry buffer
│       └── examples/
│           └── mock_yipd.rs   # Standalone mock daemon runner
├── src-tauri/                 # Tauri v2 desktop application backend
│   ├── src/
│   │   ├── commands.rs        # Tauri IPC command dispatchers
│   │   ├── tray.rs            # Desktop system tray integration
│   │   └── main.rs            # Application entrypoint & state wiring
│   └── tauri.conf.json        # Window specs, tray configuration, strict CSP
├── ui/                        # Frontend UI (Svelte 5 + Tailwind CSS)
│   ├── src/
│   │   ├── lib/
│   │   │   ├── api.ts         # Tauri IPC wrapper & mock fallbacks
│   │   │   └── components/    # HeroCard, EqualizerSparkline, PeerMatrix, Sidebar
│   │   └── App.svelte         # Primary dashboard shell
│   └── tests/
│       └── e2e.spec.ts        # Automated Playwright E2E test suite
└── docs/                      # Architectural specs and developer guides
    ├── architecture.md        # Technical architecture and IPC specification
    ├── development.md         # Local setup, testing, and contribution guide
    └── superpowers/           # Design specifications and implementation plans
```

---

## Verification & Quality Gates

Run the automated test suites locally:

```bash
# 1. Run unit tests across workspace
cargo test --workspace

# 2. Check test coverage gate (>= 90% required)
cargo llvm-cov --package yip-core

# 3. Linter & formatting checks
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
npm --prefix ui run check

# 4. Playwright automated E2E tests
npm --prefix ui run test:e2e
```

---

## Documentation

- [Architecture & Protocol Specification](docs/architecture.md)
- [Developer & Testing Guide](docs/development.md)
- [Design Specification](docs/superpowers/specs/2026-10-27-yip-app-design.md)

---

## License

Licensed under either of:
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
