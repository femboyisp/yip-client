# Architecture & Design Specification: yip (v0.3.0)

This document outlines the architecture, cryptographic foundations, IPC protocol, and component relationships of the `yip` application and client ecosystem.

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
        Diag["DiagnosticPanel"]
    end

    subgraph Tauri ["Desktop Shell (src-tauri)"]
        Tray["System Tray Menu"]
        IPC_Handlers["Tauri IPC Commands (commands.rs)"]
        State["AppState (ProfileStore, Telemetry)"]
    end

    subgraph Core ["Core Library (crates/yip-core)"]
        Crypto["yip crates (yip-proto, yip-crypto, yip-membership, ...)"]
        Profiles["ProfileStore (Atomic JSON Persistence)"]
        Secrets["SecretStore (OS keyring; not used for keys yet)"]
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

The phone engine uses handshake v3. Its default protocol name is
`PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3_v3`.

Upgrade phones and mesh peers together. A phone on this branch cannot
connect to a peer running yipd 0.3.0. The desktop app uses the handshake
of its local daemon. See the [interoperability checks](development.md#26-mobile-handshake-v3-with-a-matching-yip-checkout).

### 2.1 Authentication & Identity Keys
- **Node identity:** a static X25519 key pair. The handshake authenticates it, and the node's mesh address is derived from it.
- **Membership:** Ed25519 signatures, for the certificate the mesh's CA issues and the member's own signing key.

### 2.2 Key Encapsulation Mechanism (KEM)
Standardized under NIST FIPS 203:
- **ML-KEM-768 (Default)**:
  - NIST Security Category 3 (AES-192 equivalent).
  - Encapsulation key (public): 1,184 bytes (`MLKEM768_EK_LEN`).
  - Decapsulation key (private): 2,400 bytes (`MLKEM768_DK_LEN`).
  - Ciphertext: 1,088 bytes (`MLKEM768_CIPHERTEXT_LEN`).
- **ML-KEM-1024 (supported by yipd, `kem = mlkem1024`)**:
  - NIST Security Category 5 (AES-256 equivalent).
  - Encapsulation key: 1,568 bytes; Decapsulation key: 3,168 bytes; Ciphertext: 1,568 bytes.
- **ML-KEM-512 (supported by yipd, `kem = mlkem512`)**:
  - NIST Security Category 1 (AES-128 equivalent).
  - Encapsulation key: 800 bytes; Decapsulation key: 1,632 bytes; Ciphertext: 768 bytes.

### 2.3 Hybrid Handshake
Every handshake mixes X25519 and ML-KEM shared secrets into ChaCha20-Poly1305 session keys, so both would have to be broken. On the desktop `yipd` runs every handshake; the mobile engine runs its own, with the same `yip-crypto` crate. The protocol is described in [yip's architecture guide](https://github.com/femboyisp/yip/blob/main/docs/03-architecture.md).

### 2.4 Self-Certifying IPv6 Overlay Addresses
A node's mesh address is `0xfd` followed by the first 15 bytes of a BLAKE3 hash of its X25519 public key (`yip_proto::addr`). A peer checks the address against the key, without asking a directory.

---

## 3. Forward Error Correction (FEC)

yipd adds Cauchy Reed-Solomon parity to its traffic, so the receiver can rebuild many lost packets without waiting for them to be sent again. How much it helps depends on the link: see [yip's benchmarks](https://github.com/femboyisp/yip/blob/main/README.md#performance--benchmark-highlights) for measured throughput, how it was measured, and the raw results.

- **Desktop:** yipd does all of it. The app shows and changes yipd's settings (`set_fec_config`).
- **Phones:** the engine reads packets that yipd protected with FEC, but sends its own packets without parity. What a phone sends is not repaired yet.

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

## 5. Multi-Network Profile Switching & Routing Modes

Profiles are persisted via `ProfileStore` in `~/.config/yip/profiles.json`.

- **Atomic Writes**: Saved configurations are written to a temporary file (`.profiles.json.tmp.<pid>`) in the same directory, flushed, fsynced, and atomically renamed onto the target file.
- **Routing Modes**:
  - `MeshOnly` (default): only mesh traffic goes through the tunnel.
  - `ExitNode` (alias `FullExitNode`) and `SplitTunnel`: see [what they do today](client-guide.md#routing-modes).
- **DAITA (desktop, through yipd's `set_daita_config`; needs `obf_psk` and plain UDP)**:
  - `off`: no padding or cover packets.
  - `low`, `balanced`: pads to 256, 512, 1024 or 1420 bytes; cover packets every 500 ms.
  - `max`, `paranoid`: pads to 512 or 1420 bytes; cover packets every 150 ms.
- **Keys at rest**:
  - Desktop: an imported ticket's keys are stored in `profiles.json`, mode 0600 on Linux and macOS, not encrypted. The system keyring is not used yet.
  - iOS: the Keychain. Android: encrypted with a key held in the Android Keystore.

---

## 6. Official Domain & Ecosystem Integration (`yipmesh.tech`)

All cloud infrastructure, coordination services, and automated installation scripts operate under `yipmesh.tech` (not `yip.network`):
- **Web Platform**: [https://yipmesh.tech](https://yipmesh.tech)
- **Rendezvous Relays**: `rendezvous.yipmesh.tech:4444`
- **Setting up yipd**: see [Enrolling in Networks](client-guide.md#9-enrolling-in-networks-via-yipmeshtech).

---

## 7. Mobile Platform Architecture

- **Android Client (`android/`)**:
  - Native Kotlin application utilizing the Android `VpnService` API.
  - Low-overhead JNI interface to `crates/yip-core`.
  - The engine reads and writes the VPN interface through its file descriptor.
- **iOS Client (`gen/apple/`)**:
  - Native Swift application utilizing Apple's `NetworkExtension` framework (`NEPacketTunnelProvider`).
  - C-ABI bridge (`CYipCore`) linking into `yip-core`.
  - Staying within the extension memory limit is open work (#56).

---

## 8. Visual System & Quality Standards

- **Visual Theme**: OLED Pitch Black (`#000000`), card surfaces (`#060606`), neon orange glow accents (`#ff6600`), and optimal green status indicators (`#00ff88`).
- **Typography**: High-density monospace typography (`JetBrains Mono`, `ui-monospace`).
- **Strict Invariant**: Zero Unicode emojis across all interfaces, logs, documentation, and error messages.
