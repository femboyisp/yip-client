# Development & Verification Guide: yip (v0.2.0)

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
cargo build --release --package yip-app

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
For testing the actual UNIX domain socket IPC commands (`status`, `connect`, `disconnect`, `peers`, `rekey`, `set_workers`) without needing root or a running kernel network driver:

**Terminal 1 (Mock Daemon):**
```bash
cargo run -p yip-core --example mock_yipd
```
*Output: `[yip mock-daemon] Binding to UNIX domain socket: ~/.yip/yipd.sock`*

**Terminal 2 (Desktop App):**
```bash
./target/release/yip-app
# or
npm run tauri dev
```

The desktop app will immediately connect to `~/.yip/yipd.sock`, query live daemon state, toggle connections, report ML-KEM-768 session state, and update the UI accordingly.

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
*(Currently maintains **97.09%** line coverage across crypto, IPC, profile, and telemetry modules).*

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

## 4. Desktop Packaging & Bundling (v0.2.0)

Build official Linux desktop packages directly from the repository:

### 4.1 Debian / Ubuntu (`.deb`)
```bash
npm run package:deb
```
Outputs installable `.deb` bundle at:
`target/release/bundle/deb/yip_0.2.0_amd64.deb` with automatic desktop launcher entry (`/usr/share/applications/yip.desktop`) and hicolor icon sets.

### 4.2 Portable AppImage (`.AppImage`)
```bash
npm run package:appimage
```
Outputs standalone single-file binary at:
`target/release/bundle/appimage/yip_0.2.0_amd64.AppImage`.

### 4.3 Automated GitHub Releases
Cutting a version tag (e.g., `git tag v0.2.0 && git push origin v0.2.0`) automatically triggers `.github/workflows/release.yml`, executing full test and coverage gates before building and publishing `.deb`, `.AppImage`, and `.tar.gz` release artifacts with automated SHA-256 checksums to GitHub Releases.

---

## 5. Ecosystem & Infrastructure References

- **Canonical Domain**: [https://yipmesh.tech](https://yipmesh.tech) (NOT `yip.network`)
- **Default Rendezvous Endpoint**: `rendezvous.yipmesh.tech:51820`
- **One-Line Join Script**: `curl -fsSL https://yipmesh.tech/install.sh | sudo sh -s -- join --ticket <token>`
- **User & CLI Guide**: See [`docs/client-guide.md`](client-guide.md)
- **Architecture Specification**: See [`docs/architecture.md`](architecture.md)
