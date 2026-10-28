# Architecture & Design Specification: yip

This document outlines the architecture, cryptographic foundations, IPC protocol, and component relationships of the `yip` application.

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
    end

    subgraph Tauri ["Desktop Shell (src-tauri)"]
        Tray["System Tray Menu"]
        IPC_Handlers["Tauri IPC Commands (commands.rs)"]
        State["AppState (ProfileStore, Keyring, Telemetry)"]
    end

    subgraph Core ["Core Library (crates/yip-core)"]
        Crypto["HybridKeyPair (ML-KEM-512 + Ed25519)"]
        Profiles["ProfileStore (Atomic JSON Persistence)"]
        Secrets["KeyringStore (OS Hardware/Keychain Storage)"]
        IpcClient["IpcClient (UNIX Domain Socket)"]
        Telem["TelemetryEngine (Rolling Sparkline Buffer)"]
    end

    subgraph Daemon ["Network Daemon (yipd / MockYipd)"]
        Sock["/run/yip/yipd.sock or ~/.yip/yipd.sock"]
        WireGuard["PQC Encapsulation + TUN/TAP"]
    end

    UI <-->|"Tauri IPC (invoke)"| IPC_Handlers
    IPC_Handlers <--> State
    State <--> Core
    IpcClient <-->|"JSON-Lines IPC Protocol"| Sock
```

---

## 2. Post-Quantum Cryptography Architecture

`yip` implements a hybrid post-quantum cryptographic identity model:

1. **Authentication & Identity**:
   - Standard Ed25519 digital signature keypair (`ed25519-dalek` v2/v3).
   - Generates 32-byte public key and 32-byte signing secret.

2. **Key Encapsulation Mechanism (KEM)**:
   - ML-KEM-512 (FIPS 203 standardized post-quantum lattice-based key encapsulation via `ml-kem`).
   - Generates 800-byte public encapsulation key and 64-byte private decapsulation seed.

3. **BLAKE3 Self-Certifying IPv6 Overlay Address**:
   - Combines Ed25519 public key (32 bytes) and ML-KEM-512 encapsulation key (800 bytes).
   - Computes 32-byte BLAKE3 hash: `hash = Blake3(ed25519_pk || ml_kem_pk)`.
   - Prefix: `0xfd, 0x00, 0x79, 0x69, 0x70` (`fd00:7969:70...` ASCII representation for `yip`).
   - Appends truncated 11-byte hash suffix to form an immutable, self-certifying 128-bit IPv6 address.

---

## 3. Daemon Control Protocol (`yipd` IPC)

The desktop shell communicates with `yipd` over a UNIX domain socket using newline-delimited JSON messages (`\n` terminated).

### Commands & Responses

#### 1. Status Query
- **Request**: `{"cmd": "status"}`
- **Response**:
```json
{
  "status": "ok",
  "connected": true,
  "overlay_ip": "fd00:7969:70e4:f892:a0b1:c2d3:e4f5:6789",
  "network_id": "e4f892a0b1c2d3e4"
}
```

#### 2. Connect Network Profile
- **Request**: `{"cmd": "connect", "network_id": "femboy-mesh-primary"}`
- **Response**:
```json
{
  "status": "ok",
  "message": "Connected"
}
```

#### 3. Disconnect
- **Request**: `{"cmd": "disconnect"}`
- **Response**:
```json
{
  "status": "ok",
  "message": "Disconnected"
}
```

#### 4. List Active Mesh Peers
- **Request**: `{"cmd": "peers"}`
- **Response**:
```json
{
  "status": "ok",
  "peers": [
    {
      "name": "core-relay-us-east",
      "ip": "fd00:yip:4f9a::1",
      "rtt_ms": 12.4,
      "rx_bytes": 14205800,
      "tx_bytes": 8430200,
      "direct": false
    }
  ]
}
```

---

## 4. Multi-Network Profile Switching

Profiles are persisted via `ProfileStore` in `~/.config/yip/profiles.json`.

- **Atomic Writes**: Written to a temporary file (`.profiles.json.tmp.<pid>`) in the same directory, flushed, synced, and atomically renamed onto the target file.
- **Routing Modes**:
  - `MeshOnly`: Inter-mesh peer traffic stays inside overlay; regular internet bypasses VPN.
  - `FullExitNode` (aliased `ExitNode`): All default internet route traffic is encrypted and tunneled through the designated exit peer.
  - `SplitTunnel`: Specific target CIDRs and subnets route over the overlay while local traffic bypasses.
- **Hardware Credential Lifecycle**:
  - Profile authentication credentials are saved into the OS hardware-backed Keyring (`org.freedesktop.secrets` / libsecret on Linux, Keychain on macOS, Credential Manager on Windows).
  - Explicit deletion lifecycle removes the secret key upon profile removal.

---

## 5. User Interface & Presentation System

The user interface follows the **Foxy Sleek** design language inspired by `socks.cat`:

- **Palette**:
  - Background: OLED Pitch Black (`#000000`)
  - Elevated Cards: `#060606`
  - Subtle Borders: `#141414`
  - Primary Accent: Neon Glow Orange (`#ff6600`) with `0 0 20px rgba(255,102,0,0.3)` glow filters
  - Health & Signal: Optimal Green (`#00ff88`)
- **Typography**: Clean monospace (`JetBrains Mono`, `Fira Code`, `ui-monospace`) with high-density data readouts.
- **Rules**: Strictly zero emojis; clean SVG icons and high-contrast telemetry indicators only.
