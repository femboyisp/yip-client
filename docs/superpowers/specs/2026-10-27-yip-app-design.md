# Yip Client Application Design Specification

**Date**: 2026-10-27  
**Status**: Approved (Brainstorming Phase)  
**Target Repository**: `git@github.com:femboyisp/yip-client.git`  
**Primary Target Platforms**: Desktop (Linux, macOS, Windows) and Mobile (Android, iOS)

---

## 1. Executive Summary & Goals

`yip` is a multiplatform GUI client for the Yip userspace overlay network. It provides zero-friction mesh connectivity, real-time telemetry observation, network profile management, and post-quantum hybrid cryptographic security.

### Core Goals:
- **Foxy Sleek Aesthetic**: Deep OLED pitch-black (`#000000`) background, glowing neon orange (`#ff6600`) interactive elements, clean monospace typography, high-density telemetry, and strictly zero emojis.
- **Cross-Platform Foundation**: Built with **Tauri v2** + **Svelte 5** + **Tailwind CSS**, delivering sub-20MB binaries, instantaneous startup, and native system tray integration.
- **Architectural Decoupling**: All protocol IPC, profile management, and credential operations reside in a standalone, framework-agnostic Rust crate (`crates/yip-core`).
- **Post-Quantum Security**: Full integration with ML-KEM-512 (FIPS 203) hybrid key encapsulation, hardware-backed OS Keyring storage, and RFC 9591 FROST threshold CA enrollment.
- **Rigorous Quality & Reliability**: Enforced **90%+ unit test coverage** and automated headless **E2E tests** against an in-process mock daemon (`MockYipd`).

---

## 2. Visual & Interaction Design (Foxy Sleek)

Inspired by modern minimalist cyber aesthetics (`socks.cat`), the interface prioritizes high-density data, visual hierarchy, and telemetry feedback.

### 2.1 Design Tokens
- **Background**: OLED `#000000` (cards: `#060606`, borders: `#141414`).
- **Primary Accent**: Neon Orange `#ff6600` (hover: `#ff7b1a`, active glow: `box-shadow: 0 0 16px rgba(255, 102, 0, 0.35)`).
- **Secondary Status Indicators**:
  - Connected / Optimal: Emerald Green `#00ff88` (with glowing status dot `●`).
  - Warning / Jitter: Amber `#ffaa00`.
  - Disconnected / Offline: Muted Slate `#555555` (`○`).
- **Typography**: System font stack (`-apple-system`, `Segoe UI`) paired with `JetBrains Mono` / monospace for all IPs, latencies, public keys, and cryptographic hashes.
- **Iconography**: Minimalist vector SVGs and geometric indicators; zero Unicode emojis.

### 2.2 Layout Topologies
1. **Desktop View (2-Column)**:
   - **Left Sidebar (180px)**: Saved network profiles list with active indicators, connection counts, and `+ Join Network` trigger.
   - **Main Content**:
     - *Hero Card*: Large overlay IPv6 display (`fd00:yip:4f9a::2a`) with a rectangular glowing neon-orange `CONNECTED` toggle button.
     - *Telemetry Strip*: Real-time uplink/downlink throughput with glowing vertical equalizer sparkline bars, Reed-Solomon 10/4 FEC recovery counter (`100% / 0 loss`), and DAITA traffic-analysis defense status.
     - *Active Mesh Peers Matrix*: Dense monospace table showing peer aliases, direct P2P vs Relay transport mode, round-trip latencies, and transfer rates.
2. **Mobile View (Single Column / Responsive Drawer)**:
   - Top status header with network pill selector (`femboy-mesh ▼`) that opens a sleek slide-up bottom sheet for profile switching and QR code scanning.
   - Preserves the exact same high-tech rectangular glowing button, equalizer sparkline, and monospace peer list as desktop.

---

## 3. System Architecture & Crate Boundaries

```
yip-client/
├── Cargo.toml                    # Workspace root
├── crates/
│   └── yip-core/                 # Framework-agnostic client engine
│       ├── Cargo.toml
│       └── src/
│           ├── lib.rs
│           ├── ipc.rs            # UNIX socket IPC client for yipd
│           ├── mock.rs           # MockYipd test harness fixture
│           ├── profile.rs        # Profile models & JSON storage
│           ├── storage.rs        # Hardware OS Keyring integration
│           ├── telemetry.rs      # Polling, rolling averages & sparklines
│           ├── ca.rs             # Client-side FROST CA enrollment
│           └── errors.rs         # Structured error types (thiserror)
├── src-tauri/                    # Tauri v2 Desktop & Mobile Backend
│   ├── Cargo.toml
│   ├── tauri.conf.json           # Window dimensions, tray & capabilities
│   └── src/
│       ├── main.rs
│       ├── commands.rs           # Strongly typed Tauri command dispatch
│       └── tray.rs               # Native system tray menu & icon state
└── ui/                           # Svelte 5 + Tailwind CSS Frontend
    ├── package.json
    ├── src/
    │   ├── App.svelte            # Main reactive app component
    │   ├── lib/
    │   │   ├── components/       # Hero dial, sparkline, peer matrix, drawer
    │   │   ├── stores/           # Svelte 5 $state telemetry stores
    │   │   └── api.ts            # Typed invoke wrappers for Tauri
    │   └── app.css               # Foxy sleek Tailwind styling
```

### Component Contracts
1. **`crates/yip-core`**:
   - `IpcClient`: Asynchronously queries the `yipd` control socket. Serializes commands via JSON/bincode, reads structured responses, and handles reconnect backoff.
   - `ProfileManager`: Manages profile configurations in `~/.config/yip/profiles.json`.
   - `KeyringStore`: Wraps the `keyring` crate to store node private keys and CA tokens in OS vaults (Linux Secret Service, Apple Keychain, Windows Credential Manager).
   - `TelemetryEngine`: Periodically queries `yipd status` and `yipd peers`, maintaining a 30-sample rolling window of throughput and RTT for sparkline rendering.
2. **`src-tauri`**:
   - Manages window lifecycle, auto-start on login, minimize-to-system-tray, and deep links (`yip://join?...`).
   - Dispatches incoming UI commands to `yip-core` and streams `yip://telemetry-update` events to the webview at 1Hz.
3. **`ui`**:
   - Implements Svelte 5 fine-grained reactivity (`$state`, `$derived`) to update charts and peer tables with zero unnecessary re-renders.

---

## 4. IPC Protocol & `yipd` Integration

The desktop app interacts with the local `yipd` instance over its UNIX domain control socket (default: `/run/yip/yipd.sock` or `~/.yip/yipd.sock`):

```
UI (Svelte 5)
   │
   │ Tauri Command: connect("profile-123")
   ▼
src-tauri (Rust)
   │
   │ yip_core::ipc::connect(&socket_path, &profile)
   ▼
yipd Control Socket
   ├── ControlCmd::SetTransport { ... }
   ├── ControlCmd::PeerAdd { ... }
   └── ControlResponse::Ack { message: "Connected" }
```

### Commands Exposed to UI:
| Tauri Command | Arguments | Return Type | Description |
|:---|:---|:---|:---|
| `get_status` | None | `MeshStatus` | Current connection state & active overlay IP |
| `connect_profile` | `profile_id: String` | `Result<(), YipError>` | Activates network profile and connects |
| `disconnect` | None | `Result<(), YipError>` | Tears down active session |
| `list_profiles` | None | `Vec<Profile>` | Returns all saved networks |
| `save_profile` | `profile: Profile` | `Result<String, YipError>`| Creates or updates a profile |
| `delete_profile` | `profile_id: String` | `Result<(), YipError>` | Removes profile and clears keyring entry |
| `enroll_ca` | `ca_url, net_id, token`| `Result<Profile, YipError>`| Enrolls with threshold CA |
| `get_telemetry` | None | `TelemetrySnapshot` | Current speed, loss, and peer RTTs |

---

## 5. Security & Post-Quantum Cryptography

1. **Hybrid Key Exchange**:
   - Handshakes combine classical elliptic curve Diffie-Hellman (**X25519**) with quantum-resistant key encapsulation (**ML-KEM-512 / FIPS 203**).
2. **Node Identity & Threshold Enrollment**:
   - Nodes authenticate using **Ed25519** signing keys certified by an **RFC 9591 FROST (*t*-of-*n*)** decentralized CA.
   - Single-round enrollment allows the client to submit its public keys and receive a signed certificate without interactive multi-round overhead.
3. **Hardware-Backed Credential Security**:
   - Private keys are stored in native platform secure stores:
     - Linux: Secret Service API via DBus.
     - macOS / iOS: Apple Keychain Services.
     - Windows: Windows Credential Manager (DPAPI).
     - Android: Android Keystore.
   - An encrypted local vault (Argon2id + AES-256-GCM) serves as a fallback for headless or non-keyring environments.

---

## 6. Testing Strategy & Quality Gates

### 6.1 90%+ Unit Test Coverage Gate
All crates in `yip-client` must maintain at least 90% test coverage enforced via `cargo-llvm-cov` or `cargo-tarpaulin`:
- **Profile Validation & Migration**: Round-trip serialization, legacy format handling, schema validation.
- **Keyring Storage Mock**: In-memory credential store asserting no plaintext leaks.
- **Telemetry Math**: Calculation of rolling averages, loss percentages, FEC recovery ratios, and sparkline normalization.

### 6.2 In-Process `MockYipd` Test Harness
To enable comprehensive integration and E2E testing in CI without root privileges:
- `MockYipd` binds a temporary UNIX socket in a test directory.
- Implements full request/response state machine simulating:
  - Immediate and delayed handshakes.
  - Periodic simulated throughput and jitter fluctuations.
  - Sudden link drop and reconnect scenarios.
  - Invalid token / expired certificate error states.

### 6.3 Automated E2E Testing
- Driven via **Playwright** / **Tauri WebDriver**:
  - Verifies cold startup and initial state rendering.
  - Verifies connect/disconnect toggle interactions and visual state changes.
  - Verifies profile creation, switching, and deletion.
  - Verifies deep link navigation (`yip://join?...`).
  - Verifies system tray minimize/restore actions.

---

## 7. Implementation Roadmap & Milestones

1. **Milestone 1: Repository Setup & `yip-core` (Target: 90%+ Coverage)**
   - Initialize git repo, set origin to `git@github.com:femboyisp/yip-client.git`.
   - Setup Rust workspace with `crates/yip-core`.
   - Implement `ProfileManager`, `KeyringStore`, `IpcClient`, and `MockYipd`.
   - Implement complete unit test suite achieving >= 90% line coverage.
2. **Milestone 2: Desktop Presentation Layer (Tauri v2 + Svelte 5)**
   - Scaffold Tauri v2 and Svelte 5 application.
   - Implement Foxy Sleek OLED black and neon orange design system.
   - Wire up live telemetry streaming, sparkline bars, and peer table.
   - Implement native system tray menu and background minimize logic.
3. **Milestone 3: Automated E2E Suite & CI Automation**
   - Implement Playwright / WebDriver test suite driving the UI against `MockYipd`.
   - Setup GitHub Actions CI running `cargo clippy`, `cargo fmt`, `cargo-llvm-cov` (90% gate), and E2E tests.
4. **Milestone 4: Mobile Adaptation (Android & iOS)**
   - Responsive mobile view drawer and touch interactions.
   - Android `VpnService` plugin integration.
   - iOS `NEPacketTunnelProvider` extension wrapper.
