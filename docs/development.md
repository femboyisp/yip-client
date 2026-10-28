# Development Guide: yip

This guide covers building, running, and testing `yip` locally.

---

## Prerequisites

- **Rust**: 1.89+ (`rustup toolchain install stable`)
- **Node.js**: 20+ (`npm install`)
- **System Dependencies (Linux)**:
  ```bash
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget file libssl-dev libayatana-appindicator3-dev librsvg2-dev
  ```

---

## Running yip

There are three primary ways to run and test `yip`:

### 1. In-Browser Interactive Preview (Zero daemon required)
Fastest way to test and inspect the UI layout, responsive breakpoints, animations, and sparklines. In browser mode, `yip` automatically uses an interactive in-memory mock engine with simulated real-time peer telemetry and network switches:

```bash
cd ui
npm install
npm run dev
```

Open `http://localhost:5173` in any browser.

---

### 2. Standalone Desktop Binary (Release)
Runs the production desktop application with embedded HTML/CSS/JS frontend assets (no node process required):

```bash
# Build frontend assets and release binary
npm --prefix ui run build
cargo build --release --package yip-app

# Run desktop app
./target/release/yip-app
```

---

### 3. Desktop Development Mode (Hot Reloading)
Runs Tauri in dev mode with live frontend Vite hot module replacement (HMR) and Rust rebuild triggers:

```bash
npm run tauri dev
```

---

### 4. Running with the Mock Daemon
For testing the actual UNIX domain socket IPC commands (`status`, `connect`, `disconnect`, `peers`) without needing root or a running kernel WireGuard driver:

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

The desktop app will immediately connect to `~/.yip/yipd.sock`, query live daemon state, toggle connections, and update the UI accordingly.

---

## Testing & Quality Gates

### Unit Tests
Run the entire workspace test suite:
```bash
cargo test --workspace
```

### Coverage Gate (Enforcing >= 90%)
Measure line test coverage on `crates/yip-core`:
```bash
cargo llvm-cov --package yip-core
```
*(Currently maintains **97.09%** line coverage).*

### Formatting & Linting
Enforce strict formatting and clippy rules without warnings:
```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
npm --prefix ui run check
```

### Automated Playwright E2E Tests
Run headless browser E2E tests validating the full interface:
```bash
npm --prefix ui run test:e2e
```

---

## Desktop Packaging & Bundling

Build official Linux desktop packages directly from the repository:

### Debian / Ubuntu (`.deb`)
```bash
npm run package:deb
```
Outputs installable `.deb` bundle at:
`target/release/bundle/deb/yip_0.1.0_amd64.deb` with automatic desktop launcher entry (`/usr/share/applications/yip.desktop`) and hicolor icon sets.

### Portable AppImage (`.AppImage`)
```bash
npm run package:appimage
```
Outputs standalone single-file binary at:
`target/release/bundle/appimage/yip_0.1.0_amd64.AppImage`.

### Automated GitHub Releases
Cutting a version tag (e.g., `git tag v0.1.0 && git push origin v0.1.0`) automatically triggers `.github/workflows/release.yml`, executing full test and coverage gates before building and publishing `.deb`, `.AppImage`, and `.tar.gz` release artifacts with automated SHA-256 checksums to GitHub Releases.
