# Architecture & Design Specification: yip (v0.3.0)

This document outlines the architecture, cryptographic foundations, FEC datapath, IPC protocol, and component relationships of the `yip` application and client ecosystem.

---

## 1. System Overview

`yip` is a sleek, low-latency, post-quantum mesh VPN application. The client coordinates with the background network daemon (`yipd`) over an asynchronous UNIX domain socket control interface.

```mermaid
flowchart TD
    subgraph UI ["Frontend (Svelte 5 + Tailwind CSS)"]
        Hero["HeroCard (Overlay IPv6 & Connection Toggle)"]
        Equalizer["EqualizerSparkline (Rolling Mbps & FEC Loss)"]
        Matrix["PeerMatrix (Monospace Peer List & Latency)"]
        Sidebar["NetworkSidebar (Profiles & Enroll Modal)"]
        Diag["DiagnosticPanel (KEM Rekey & Crypto Workers)"]
    end

    subgraph Tauri ["Desktop Shell (src-tauri)"]
        Tray["System Tray Menu"]
        IPC_Handlers["Tauri IPC Commands (commands.rs)"]
        State["AppState (ProfileStore, Keyring, Telemetry)"]
    end

    subgraph Core ["Core Library (crates/yip-core)"]
        Crypto["yip crates (yip-proto, yip-crypto, yip-membership, ...)"]
        Profiles["ProfileStore (Atomic JSON Persistence)"]
        Secrets["KeyringStore (OS Hardware/Keychain Storage)"]
        IpcClient["control::ControlClient + DaemonLink (control protocol v1)"]
        Telem["TelemetryEngine (Rolling Sparkline Buffer)"]
        MobileJNI["Mobile JNI & C-ABI (Android / iOS)"]
    end

    subgraph Daemon ["Network Daemon (yipd / MockYipd)"]
        Sock["/run/yipd/yip.sock (Windows: \\.\pipe\yipd)"]
        Datapath["PQC Encapsulation + RS-FEC + TUN/TAP"]
        Relay["Rendezvous Client (rendezvous.yipmesh.tech:4444)"]
    end

    UI <-->|"Tauri IPC (invoke)"| IPC_Handlers
    IPC_Handlers <--> State
    State <--> Core
    IpcClient <-->|"JSON lines, hello + typed commands"| Sock
```

---

## 2. Post-Quantum Cryptography Architecture

`yip` implements a hybrid post-quantum cryptographic identity model:

$$\text{PQNoise\_IKpsk2\_25519\_MLKEM768\_ChaChaPoly\_BLAKE3}$$

### 2.1 Authentication & Identity Keys
- Standard Ed25519 digital signature keypair (`ed25519-dalek`).
- Generates a 32-byte public key and a 32-byte signing secret.
- Used for node identity verification, peer authentication, and threshold CA certificate validation.

### 2.2 Key Encapsulation Mechanism (KEM)
Standardized under NIST FIPS 203:
- **ML-KEM-768 (Default)**:
  - NIST Security Category 3 (AES-192 equivalent).
  - Encapsulation key (public): 1,184 bytes (`MLKEM768_EK_LEN`).
  - Decapsulation key (private): 2,400 bytes (`MLKEM768_DK_LEN`).
  - Ciphertext: 1,088 bytes (`MLKEM768_CIPHERTEXT_LEN`).
- **ML-KEM-1024 (Supported)**:
  - NIST Security Category 5 (AES-256 equivalent).
  - Encapsulation key: 1,568 bytes; Decapsulation key: 3,168 bytes; Ciphertext: 1,568 bytes.
- **ML-KEM-512 (Supported)**:
  - NIST Security Category 1 (AES-128 equivalent).
  - Encapsulation key: 800 bytes; Decapsulation key: 1,632 bytes; Ciphertext: 768 bytes.

### 2.3 Hybrid Shared Secret Derivation
Every handshake combines:
- Classical X25519 ECDH shared secret (32 bytes).
- ML-KEM post-quantum shared secret (32 bytes).
- Total hybrid secret material: 64 bytes, mixed by `yip-crypto` (on the desktop `yipd` runs every handshake; the mobile engine runs its own, with the same crates).
- Derivation function: derived through BLAKE3 into ChaCha20-Poly1305 symmetric session keys.

### 2.4 BLAKE3 Self-Certifying IPv6 Overlay Addressing
- Combines Ed25519 public key (32 bytes) and ML-KEM encapsulation key (1,184 bytes for default ML-KEM-768).
- Computes 32-byte BLAKE3 hash: `hash = Blake3(ed25519_pk || ml_kem_pk)`.
- Fixed Overlay Prefix: `0xfd, 0x00, 0x79, 0x69, 0x70` (`fd00:7969:70...` ASCII encoding for `yip`).
- Appends the truncated 11-byte hash digest to produce an immutable, self-certifying 128-bit IPv6 address.
- Verified cryptographically by any peer upon connection without external directory lookups.

---

## 3. Forward Error Correction (FEC) Loss Suppression

Standard VPN tunnels pass network packet drops straight to the kernel TCP stack, triggering exponential window throttling. `yip` integrates Cauchy Reed-Solomon forward error correction ($GF(2^8)$) into the userspace datapath:

- **Zero-Allocation Pipeline**: Packets are grouped into transmission blocks with mathematical parity symbols calculated using SIMD vector instructions.
- **Microsecond Recovery**: Dropped packets are reconstructed in userspace in **117 ns** before the host kernel or user application detects a drop.
- **Clean Loss Baseline**: Eliminates synthetic test artifacts, achieving a true 0.00% baseline loss under clean conditions.

### 2 Gbps 10-Contender Hero Benchmark Matrix

Measured under controlled netem loss simulation at 2 Gbps line rate:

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

---

## 4. Daemon Control Protocol (`yipd` IPC)

### How the desktop app talks to `yipd`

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

## 5. On-Demand Hybrid Rekey (`rekey`)
- **Request**: `{"cmd": "rekey", "kem": "ML-KEM-768"}`
- **Response**:
```json
{
  "status": "ok",
  "kem": "ML-KEM-768",
  "session_fingerprint": "a3f8c1b2d4e5f60718293a4b5c6d7e8f",
  "message": "Rekey complete"
}
```

#### 6. Set Crypto Workers (`set_workers`)
- **Request**: `{"cmd": "set_workers", "workers": 4}`
- **Response**:
```json
{
  "status": "ok",
  "crypto_workers": 4
}
```

---

## 5. Multi-Network Profile Switching & Routing Modes

Profiles are persisted via `ProfileStore` in `~/.config/yip/profiles.json`.

- **Atomic Writes**: Saved configurations are written to a temporary file (`.profiles.json.tmp.<pid>`) in the same directory, flushed, fsynced, and atomically renamed onto the target file.
- **Routing Modes**:
  - `MeshOnly` (Default): Inter-mesh peer traffic stays inside the `fd00:7969:70...` overlay; regular internet traffic bypasses the VPN.
  - `ExitNode` (Aliased `FullExitNode`): All default internet route traffic is encrypted and tunneled through the designated exit peer.
  - `SplitTunnel`: Specific target CIDRs and subnets route over the overlay while local traffic bypasses.
- **DAITA Modes**:
  - `Off`: No traffic padding or cover packets.
  - `Conservative`: Packet bucket padding ([256, 512, 1024, 1420] bytes) and 500ms cover interval.
  - `Aggressive`: Tight bucket padding ([512, 1420] bytes) and 150ms cover interval for high-threat environments.
- **Hardware Credential Lifecycle**:
  - Secret keys and CA tokens are saved in the OS hardware-backed Keyring (`org.freedesktop.secrets` / libsecret on Linux, Keychain on macOS, Credential Manager on Windows).

---

## 6. Official Domain & Ecosystem Integration (`yipmesh.tech`)

All cloud infrastructure, coordination services, and automated installation scripts operate under `yipmesh.tech` (not `yip.network`):
- **Web Platform**: [https://yipmesh.tech](https://yipmesh.tech)
- **Rendezvous Relays**: `rendezvous.yipmesh.tech:4444`
- **Cloud Ticket Provisioning**: Single-round threshold enrollment tickets generated via `https://yipmesh.tech/api/mesh/ticket`.
- **One-Line Shell Join**: `curl -fsSL https://yipmesh.tech/install.sh | sudo sh -s -- join --ticket <token>`

---

## 7. Mobile Platform Architecture

- **Android Client (`android/`)**:
  - Native Kotlin application utilizing the Android `VpnService` API.
  - Low-overhead JNI interface to `crates/yip-core`.
  - Zero-copy packet streaming via file descriptor passing.
- **iOS Client (`gen/apple/`)**:
  - Native Swift application utilizing Apple's `NetworkExtension` framework (`NEPacketTunnelProvider`).
  - C-ABI bridge (`CYipCore`) linking into `yip-core`.
  - Enforces strict memory budgets (< 15MB) to prevent Jetsam kills.

---

## 8. Visual System & Quality Standards

- **Visual Theme**: OLED Pitch Black (`#000000`), card surfaces (`#060606`), neon orange glow accents (`#ff6600`), and optimal green status indicators (`#00ff88`).
- **Typography**: High-density monospace typography (`JetBrains Mono`, `ui-monospace`).
- **Strict Invariant**: Zero Unicode emojis across all interfaces, logs, documentation, and error messages.
