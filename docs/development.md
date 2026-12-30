# Development & Verification Guide: yip (v0.3.0)

This guide covers building, running, and verifying the `yip` desktop, mobile, and core components locally.

---

## 1. Prerequisites

- **Rust**: 1.89+ (`rustup toolchain install stable`)
- **Node.js**: 20+ (`npm install`)
- **System Dependencies (Linux)**:
  ```bash
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget \
    file libssl-dev libayatana-appindicator3-dev librsvg2-dev
  ```
- **Optional Mobile SDKs**:
  - Android SDK (API 34+) and NDK for Android VpnService builds.
  - Xcode 15+ and Swift 6 for Apple NetworkExtension builds.

---

## 2. Running yip

There are three primary ways to run and test `yip`:

### 2.1 In-Browser Interactive Preview (Zero daemon required)
Fastest way to test and inspect the UI layout, responsive breakpoints, animations, and sparklines. In browser mode, `yip` automatically uses an interactive in-memory mock engine with simulated real-time peer telemetry, ML-KEM-768 session handshakes, and network switches:

```bash
cd ui
npm install
npm run dev
```

Open `http://localhost:5173` in any browser.

---

### 2.2 Standalone Desktop Binary (Release)
Runs the production desktop application with embedded HTML/CSS/JS frontend assets (no node process required):

```bash
# Build frontend assets and release binary
npm --prefix ui run build
cargo build --release --package yip-app --features tauri/custom-protocol

# Run desktop app
./target/release/yip-app
```

---

### 2.3 Desktop Development Mode (Hot Reloading)
Runs Tauri in dev mode with live frontend Vite hot module replacement (HMR) and Rust rebuild triggers:

```bash
npm run tauri dev
```

---

### 2.4 Running with the Mock Daemon
To try the desktop app's control-socket commands without root or a kernel TUN, run the mock daemon. The app only trusts a socket that root serves, so name the mock's socket and trust your own uid explicitly:

**Terminal 1 (Mock Daemon):**
```bash
YIP_SOCKET=~/.yip/yipd.sock cargo run -p yip-core --example mock_yipd
```

**Terminal 2 (Desktop App):**
```bash
YIP_SOCKET=~/.yip/yipd.sock YIP_DAEMON_UID=$(id -u) npm run tauri dev
```

### 2.5 Against a stock `yipd` (end to end)
`scripts/netns-yipd-e2e.sh` runs two released yipd in their own network namespaces. It checks that traffic crosses the tunnel, then runs `src-tauri/tests/yipd_e2e.rs` as you, with your group given the read role:
- the app attaches, sees the node and its peer's traffic, and streams telemetry
- it rides out a yipd restart
- it gets typed refusals for operate and admin commands
- it detaches
- with the socket closed to you, it reports the `yip` group fix

```bash
cargo install --locked yipd --version 0.3.0 --root ~/.cache/yipd-e2e
YIPD_BIN=~/.cache/yipd-e2e/bin/yipd scripts/netns-yipd-e2e.sh   # asks for sudo
```

### 2.6 Mobile handshake v3 with a matching yip checkout

The phone and daemon must agree on the handshake revision. The v0.3.0
release cannot join a v3 mesh. For [yip issue 620](https://github.com/femboyisp/yip/issues/620),
use a trusted yip checkout containing the v3 handshake and its padded
membership frames. On Linux with Rust 1.100, Clippy, Python 3, iproute2
and unprivileged user and network namespaces enabled, run

```bash
scripts/e2e/handshake-v3.sh /path/to/yip
```

The script creates a temporary Cargo workspace, uses the local yip crates
and imports the daemon handshake code. It leaves both lockfiles unchanged.
Set `CARGO_NET_OFFLINE=true` if dependencies are cached. With a memory-backed
`/tmp`, set `TMPDIR` to a writable directory on disk if space is tight.

The checks cover both initiator roles, ML-KEM-512/768/1024, fragmented
flights in reverse order, padded root retries, cookie retries, delayed replies,
encrypted control frames and replay rejection. The mobile engine tests run over
private loopback and include signed membership, relay delivery and idle rekeys
on obfuscated connections. The padded root cases exercise framing only.
A signed mobile mesh still requires a valid peer certificate. The script
also compiles the Linux TUN tests. To run them, install jq and nftables,
check that `/dev/net/tun` is available and set `YIP_BIN_DIR` to the absolute
path containing matching `yipd`, `yip-rendezvous`, `yip-ca` and `yip-ctrl`
binaries. Each test gets its own network and mount namespaces.

```bash
YIP_BIN_DIR=/path/to/yip/target/release scripts/e2e/handshake-v3.sh /path/to/yip
```

The temporary git pins and the phone CI binaries must use the same
revision. When v3 ships, update the yip dependencies and the phone test
binaries together and remove the git allowlist entry from `deny.toml`.
Desktop package and upgrade tests continue to use released packages.

---

## 3. Testing & Quality Gates

All contributions must pass the complete verification pipeline before merging.

### 3.1 Unit & Workspace Tests
Run the entire Rust workspace test suite:
```bash
cargo test --workspace
```

### 3.2 Coverage Gate (Enforcing >= 90%)
Measure line test coverage on `crates/yip-core`:
```bash
cargo llvm-cov --package yip-core
```
CI fails below 90% (`--fail-under-lines 90`).

### 3.3 Formatting & Linting
Enforce strict formatting, clippy rules with zero warnings, and Svelte type-checking:
```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
npm --prefix ui run check
```

### 3.4 Automated Playwright E2E Tests
Run headless browser E2E tests validating the full interface:
```bash
npm --prefix ui run test:e2e
```

### 3.5 Mobile Verification Suites
Run native mobile test suites:

```bash
# iOS Swift tests (Package.swift / CYipCore / YipShared)
swift test --package-path gen/apple/YipShared

# Android unit tests (VpnService & JNI layer)
./android/gradlew testDebugUnitTest
```

### 3.6 Strict Zero-Emoji Verification Gate
Ensure zero Unicode emojis exist across code, comments, logs, and documentation:

```bash
python3 -c '
import re, glob
pattern = re.compile(r"[\U0001F300-\U0001FAFF\U00002600-\U000027BF\U00002B50\U0001F004\U0001F0CF]")
for path in glob.glob("**/*.md", recursive=True):
    with open(path) as f:
        for idx, line in enumerate(f, 1):
            assert not pattern.findall(line), f"Emoji detected in {path}:{idx}"
print("Zero-emoji compliance verified.")
'
```

---

## 4. Desktop Packaging & Bundling (v0.3.0)

Build official Linux desktop packages directly from the repository:

### 4.1 Debian / Ubuntu (`.deb`)
```bash
./packaging/linux/stage-helper.sh   # builds the yip-netguard helper the package contains
npm run package:deb
```
Writes the `yip-client` package to `target/release/bundle/deb/`, with automatic desktop launcher entry (`/usr/share/applications/yip-client.desktop`) and hicolor icon sets.

### 4.2 Portable AppImage (`.AppImage`)
```bash
npm run package:appimage
```
Writes a single-file binary to `target/release/bundle/appimage/`.

### 4.3 Automated GitHub Releases
Cutting a version tag (e.g., `git tag v0.3.0 && git push origin v0.3.0`) automatically triggers `.github/workflows/release.yml`, which runs the Rust checks, tests and coverage gate and the frontend tests, then publishes `.deb`, `.rpm`, `.AppImage` and `.tar.gz` files with SHA-256 checksums, and a macOS `.dmg`, to GitHub Releases. It does not run the network, Android, iOS or Windows jobs of the normal CI: check that those passed on the commit before tagging.

---

## 5. Ecosystem & Infrastructure References

- **Canonical Domain**: [https://yipmesh.tech](https://yipmesh.tech) (NOT `yip.network`)
- **Default Rendezvous Endpoint**: `rendezvous.yipmesh.tech:4444`
- **yipd Installer (Linux servers)**: `curl -fsSL https://yipmesh.tech/install.sh | sudo sh`. The desktop app needs the `yip` package instead.
- **User & CLI Guide**: See [`docs/client-guide.md`](client-guide.md)
- **Architecture Specification**: See [`docs/architecture.md`](architecture.md)
