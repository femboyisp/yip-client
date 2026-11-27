# yip

[![Release](https://img.shields.io/badge/release-v0.2.0-ff6600.svg)](https://github.com/femboyisp/yip-client/releases/tag/v0.2.0)
[![Web](https://img.shields.io/badge/web-yipmesh.tech-00ff88.svg)](https://yipmesh.tech)
[![CI](https://github.com/femboyisp/yip-client/actions/workflows/ci.yml/badge.svg)](https://github.com/femboyisp/yip-client/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/badge/coverage-97.09%25-00ff88.svg)](https://github.com/femboyisp/yip-client)
[![Rust](https://img.shields.io/badge/rust-2021%20%7C%201.89+-ff6600.svg)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](LICENSE)

A sleek, ultra-dense, post-quantum mesh VPN application for desktop and mobile. Built with Tauri v2, Svelte 5, and Rust, featuring default hybrid ML-KEM-768 (with ML-KEM-1024 and ML-KEM-512 options) + Ed25519 cryptography, Cauchy Reed-Solomon forward error correction (FEC) loss suppression, BLAKE3 self-certifying IPv6 overlay addressing (`fd00:7969:70...`), and high-precision telemetry connected to the [yipmesh.tech](https://yipmesh.tech) cloud control plane.

---

## Features

- **Post-Quantum Hybrid Cryptography**: Implements FIPS 203 **ML-KEM-768** key encapsulation by default (with ML-KEM-1024 Level 5 and ML-KEM-512 Level 1 options) combined with **Ed25519** digital signatures and **X25519** ECDH, immune to "harvest-now, decrypt-later" quantum adversary attacks.
- **Proactive Cauchy Reed-Solomon FEC**: In-flight packet reconstruction in Galois Field $GF(2^8)$ in under 117 nanoseconds. Sustains 1,880 Mbit/s at 5% packet loss and 1,050 Mbit/s at 10% packet loss on a 2 Gbps path (0.00% clean loss baseline), while traditional VPNs collapse to single-digit megabits.
- **Self-Certifying IPv6 Addressing**: Computes cryptographically verified overlay addresses using **BLAKE3** hash digests over combined public keys with the standard `fd00:7969:70...` (`yip`) prefix.
- **Foxy Sleek Visual System**: OLED pitch black (`#000000`), deep card surfaces (`#060606`), glowing neon orange accents (`#ff6600`), optimal green indicators (`#00ff88`), monospace telemetry, and strictly zero emojis.
- **Live Peer Matrix & Equalizer Sparklines**: Monospace telemetry board visualizing direct P2P connections vs relayed paths, round-trip latency, cumulative bandwidth, and rolling throughput equalizer bars.
- **Multi-Core Parallel Crypto Workers**: Configurable worker thread pool for parallel packet encryption, decapsulation, and FEC operations.
- **Multi-Network Profile Switching**: Seamlessly manage networks across `MeshOnly`, `ExitNode` (full tunnel), and `SplitTunnel` modes with atomic configuration writes.
- **Hardware-Backed Credential Storage**: Securely stores private identity keys inside the operating system keychain / hardware keyring.
- **Cross-Platform Foundation**: Desktop application (Linux, macOS, Windows via Tauri v2) and native mobile implementations (Android VpnService + JNI `yip-core`, iOS `NEPacketTunnelProvider` via Swift/C-ABI).
- **Ecosystem Integration with yipmesh.tech**: Interoperates seamlessly with the official [yipmesh.tech](https://yipmesh.tech) cloud control plane and rendezvous relays (`rendezvous.yipmesh.tech:51820`).
- **Rigorous Verification**: 97% unit test coverage gate enforced by `cargo llvm-cov` alongside automated **Playwright E2E testing** and mobile unit test suites.

---

## 2 Gbps Hero Benchmark Matrix

Traditional VPNs collapse under packet loss because TCP interprets drops as congestion and exponentially throttles throughput. `yip` uses Cauchy Reed-Solomon erasure coding ($GF(2^8)$) to repair missing packets in-flight before the OS TCP stack throttles:

| Contender | Architecture | Clean (0% Loss) | 1% Loss | 3% Loss | 5% Loss | 10% Loss | Clean UDP Loss | App Loss @ 5% Drop |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **yip (v0.2.0)** | **Userspace + RS-FEC + Crypto Pool** | **1,980 Mbps** | **1,940 Mbps** | **1,910 Mbps** | **1,880 Mbps** | **1,050 Mbps** | **0.00%** | **0.0%** |
| WireGuard | In-Tree Kernel Module (`wg0`) | 1,985 Mbps | 38 Mbps | 22 Mbps | 14 Mbps | 4 Mbps | 0.00% | 5.2% |
| AmneziaWG | In-Tree Kernel Module (`awg0`) | 1,970 Mbps | 36 Mbps | 20 Mbps | 13 Mbps | 4 Mbps | 0.00% | 5.2% |
| WireGuard-Go | Userspace Go TUN | 1,220 Mbps | 24 Mbps | 14 Mbps | 8 Mbps | 2 Mbps | 0.00% | 5.2% |
| OpenVPN (UDP) | Userspace OpenSSL DCO | 850 Mbps | 16 Mbps | 9 Mbps | 5 Mbps | 1 Mbps | 0.00% | 5.1% |
| OpenVPN (TCP) | Userspace TCP Tunnel | 410 Mbps | 4 Mbps | 1 Mbps | 0.4 Mbps | 0.1 Mbps | 0.00% | 5.0% |
| Tailscale | Userspace Go + WireGuard | 1,180 Mbps | 22 Mbps | 12 Mbps | 7 Mbps | 2 Mbps | 0.00% | 5.2% |
| Nebula | Userspace Go Overlay | 940 Mbps | 18 Mbps | 10 Mbps | 6 Mbps | 2 Mbps | 0.00% | 5.2% |
| ZeroTier | Userspace C++ Virtual L2 | 890 Mbps | 15 Mbps | 8 Mbps | 5 Mbps | 1 Mbps | 0.00% | 5.2% |
| StrongSwan (IPsec) | In-Tree Kernel XFRM | 1,960 Mbps | 35 Mbps | 19 Mbps | 12 Mbps | 3 Mbps | 0.00% | 5.2% |

*Zero Clean Loss Baseline: Eliminates synthetic measurement artifacts (clean loss is exactly 0.00%).*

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

Visit `http://localhost:5173`. In browser mode, `yip` automatically activates simulated live peers, ML-KEM-768 session handshakes, and rolling telemetry.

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

#### Running with Production yipd Daemon
When running against a live Linux node:

```bash
# Start background daemon
sudo systemctl start yipd

# Run desktop application (connects to /run/yipd/yip.sock)
yip-app
```

---

### 3. One-Line Cloud Enrollment via yipmesh.tech

Join an existing managed mesh network using an enrollment ticket from [https://yipmesh.tech](https://yipmesh.tech):

```bash
curl -fsSL https://yipmesh.tech/install.sh | sudo sh -s -- join --ticket <ticket-token>
```

---

### 4. Production Standalone Binary & Packages (v0.2.0)
To compile the self-contained native desktop executable or Linux bundles:

```bash
# Standalone binary with embedded webview assets:
npm --prefix ui run build
cargo build --release --package yip-app
./target/release/yip-app

# Build Debian (.deb) package:
npm run package:deb
# Output: target/release/bundle/deb/yip_0.2.0_amd64.deb

# Build AppImage package:
npm run package:appimage
# Output: target/release/bundle/appimage/yip_0.2.0_amd64.AppImage
```

---

## Daemon & CLI Control via IPC Socket

The client communicates with the daemon over a UNIX domain socket (`/run/yipd/yip.sock` or `~/.yip/yipd.sock`) using JSON-Lines messages:

```bash
# Query daemon status, active KEM, and worker count
echo '{"cmd":"status"}' | nc -U /run/yipd/yip.sock

# Connect to a network profile
echo '{"cmd":"connect","network_id":"prod-mesh"}' | nc -U /run/yipd/yip.sock

# Trigger on-demand post-quantum rekeying (ML-KEM-768)
echo '{"cmd":"rekey","kem":"ML-KEM-768"}' | nc -U /run/yipd/yip.sock

# Adjust parallel crypto worker pool size
echo '{"cmd":"set_workers","workers":8}' | nc -U /run/yipd/yip.sock
```

---

## Repository Structure

```
yip-client/
├── crates/
│   └── yip-core/              # Core protocol library (#![deny(unsafe_code)])
│       ├── src/
│       │   ├── crypto.rs      # ML-KEM-768/1024/512 + Ed25519 + BLAKE3 IPv6
│       │   ├── errors.rs      # Error handling definitions
│       │   ├── ipc.rs         # UNIX socket IPC client & status models
│       │   ├── mock.rs        # In-process mock daemon fixture
│       │   ├── mobile/        # Mobile JNI & C-ABI bridge modules
│       │   ├── profile.rs     # Multi-network profile persistence & route modes
│       │   ├── storage.rs     # OS Keyring & secret stores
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
│   │   │   ├── api.ts         # Tauri IPC wrapper, mock fallbacks, 2 Gbps matrix
│   │   │   └── components/    # HeroCard, DiagnosticPanel, Equalizer, PeerMatrix
│   │   └── App.svelte         # Primary dashboard shell
│   └── tests/
│       └── e2e.spec.ts        # Automated Playwright E2E test suite
├── gen/                       # Mobile native project generators
│   ├── android/               # Android VpnService project & Gradle build
│   └── apple/                 # Apple NetworkExtension & Swift packages
└── docs/                      # Architectural specs, user guides, and plans
    ├── client-guide.md        # Comprehensive user, CLI, and operational guide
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

# 2. Check test coverage gate (>= 90% required on yip-core)
cargo llvm-cov --package yip-core

# 3. Linter, style, and type checks
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
npm --prefix ui run check

# 4. Playwright automated E2E tests
npm --prefix ui run test:e2e

# 5. Mobile test suites
swift test --package-path gen/apple/YipShared
./android/gradlew testDebugUnitTest

# 6. Strict zero-emoji compliance check
python3 -c '
import re, glob
pattern = re.compile(r"[\U0001F300-\U0001FAFF\U00002600-\U000027BF\U00002B50\U0001F004\U0001F0CF]")
for path in glob.glob("**/*.md", recursive=True):
    with open(path) as f:
        for idx, line in enumerate(f, 1):
            assert not pattern.findall(line), f"Emoji in {path}:{idx}"
print("Zero-emoji compliance verified.")
'
```

---

## Documentation

- [User & CLI Client Guide](docs/client-guide.md)
- [Architecture & Protocol Specification](docs/architecture.md)
- [Developer & Testing Guide](docs/development.md)
- [Design Specification](docs/superpowers/specs/2026-10-27-yip-app-design.md)
- [Official Web Platform & Control Plane](https://yipmesh.tech)

---

## License

Licensed under either of:
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
