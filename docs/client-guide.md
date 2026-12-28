# yip Client User & CLI Guide (v0.3.0)

A comprehensive guide for configuring, running, and managing the `yip-client` desktop application, mobile clients, and command-line interfaces within the [yipmesh.tech](https://yipmesh.tech) ecosystem.

---

## 1. Overview & Architecture

`yip` is a high-performance, post-quantum mesh VPN client. Designed as a modern, direct successor to traditional VPN protocols like WireGuard, `yip` solves the critical flaw of packet loss over real-world internet connections using proactive forward error correction (FEC), while protecting all communications against future quantum adversaries using NIST FIPS 203 post-quantum cryptography.

The client application operates across desktop (Linux, macOS, Windows via Tauri v2 and Svelte 5) and mobile (Android VpnService, iOS NetworkExtension via `CYipCore` and JNI bindings) platforms, communicating with the local `yipd` network daemon over an asynchronous UNIX domain socket IPC interface.

### Key Capabilities in v0.3.0

- **Post-Quantum Hybrid Key Exchange**: Default **ML-KEM-768** (FIPS 203 Level 3, AES-192 equivalent) key encapsulation combined with classical **X25519** ECDH and **Ed25519** authentication. Also supports **ML-KEM-1024** (Level 5, AES-256 equivalent) and **ML-KEM-512** (Level 1, AES-128 equivalent).
- **Proactive Cauchy Reed-Solomon FEC**: In-flight packet reconstruction in Galois Field $GF(2^8)$ in under 117 nanoseconds. Eliminates TCP window collapse on lossy links, sustaining multi-gigabit throughput where traditional VPNs stall.
- **Self-Certifying IPv6 Addressing**: Deterministic `fd00:7969:70...` overlay addresses generated via BLAKE3 hashes over cryptographic public keys.
- **Ecosystem Integration**: Native interoperability with the [yipmesh.tech](https://yipmesh.tech) cloud control plane, automated one-line join scripts, and rendezvous discovery relays (`rendezvous.yipmesh.tech:4444`).
- **Parallel Crypto Worker Pool**: Multi-core worker scaling for parallel packet encryption, decapsulation, and FEC operations.
- **Strict Zero-Emoji UI**: High-density monospace telemetry, OLED black (`#000000`), deep card surfaces (`#060606`), and glowing neon orange (`#ff6600`) visual design with zero Unicode emojis.

---

## 2. The Official Domain: yipmesh.tech

All official cloud services, automated installers, web dashboards, documentation, and coordination relays are hosted under the **`yipmesh.tech`** domain.

> [!IMPORTANT]
> The canonical domain is `yipmesh.tech` (and subdomains such as `rendezvous.yipmesh.tech`). Do not use the legacy `yip.network` domain for any endpoints, configuration parameters, or coordination services.

- **Official Web Platform**: [https://yipmesh.tech](https://yipmesh.tech)
- **Automated Linux Installer**: `curl -fsSL https://yipmesh.tech/install.sh | sudo sh`
- **Default Public Rendezvous Relay**: `rendezvous.yipmesh.tech:4444`
- **Cloud Ticket Join Command**: `curl -fsSL https://yipmesh.tech/install.sh | sudo sh -s -- join --ticket <token>`

---

## 3. Post-Quantum Cryptography & ML-KEM-768

`yip` implements the hybrid post-quantum noise protocol:

$$\text{PQNoise\_IKpsk2\_25519\_MLKEM768\_ChaChaPoly\_BLAKE3}$$

Every session handshake combines:
1. **Classical Ephemeral Diffie-Hellman**: X25519 ECDH (32-byte shared secret) providing immediate, battle-tested classical security.
2. **Post-Quantum Key Encapsulation**: NIST FIPS 203 standardized ML-KEM (Module-Lattice Key Encapsulation Mechanism) providing quantum-resistance against store-now-decrypt-later attacks.
3. **Hybrid Combination**: The classical and post-quantum shared secrets are concatenated (64 bytes) and derived through a BLAKE3 key derivation function (KDF) into symmetric ChaCha20-Poly1305 session keys.

### Supported KEM Parameter Sets

| Parameter Set | Security Category | Encapsulation Key | Decapsulation Key | Ciphertext Size | Default in v0.3.0 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ML-KEM-768** | NIST Level 3 (AES-192) | 1,184 bytes | 2,400 bytes | 1,088 bytes | **Yes (Recommended)** |
| **ML-KEM-1024** | NIST Level 5 (AES-256) | 1,568 bytes | 3,168 bytes | 1,568 bytes | No (Maximum security) |
| **ML-KEM-512** | NIST Level 1 (AES-128) | 800 bytes | 1,632 bytes | 768 bytes | No (Constrained devices) |

### On-Demand Rekeying

yipd runs every handshake and rekey. An admin (root or yipd's own user) can ask it to rekey a peer now with the `trigger_rekey` control command (`yipctl` in femboyisp/yip). The desktop app has no handshake of its own; the mobile engine runs its own.

---

## 4. Proactive FEC Loss Suppression & 2 Gbps Hero Matrix

Traditional VPN protocols (WireGuard, OpenVPN, IPsec) do not perform forward error correction. When an underlying network drops packets, TCP congestion control interprets the drop as congestion, drops its congestion window exponentially, and throughput plummets according to Mathis' formula:

$$T \le \frac{MSS}{RTT} \times \frac{C}{\sqrt{p}}$$

At just 3% to 5% packet loss, standard WireGuard throughput collapses by more than 98%.

### Proactive Cauchy Reed-Solomon Recovery

`yip` bakes Cauchy Reed-Solomon erasure coding ($GF(2^8)$) directly into the userspace datapath. For each block of data packets, mathematical parity symbols are calculated in-flight. Missing or dropped packets are reconstructed in userspace in **117 nanoseconds** before the operating system TCP stack ever registers a dropped packet.

### 2 Gbps 10-Contender Hero Benchmark Matrix

The following real-world benchmark matrix measures effective throughput across 10 VPN contenders on a 2 Gbps link subjected to varying physical loss conditions (0.00% clean loss baseline):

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

*Notice: At 5% packet loss, `yip` delivers 1,880 Mbps (95% of line rate) while standard WireGuard delivers 14 Mbps (a 134x performance advantage).*

---

## 5. Client Installation & Setup

### 5.1 Desktop Packages (Linux)

Pre-built Debian packages and AppImages are compiled for each release:

```bash
# Debian / Ubuntu (.deb)
sudo dpkg -i target/release/bundle/deb/yip_0.3.0_amd64.deb
# Or install via apt:
sudo apt-get install ./target/release/bundle/deb/yip_0.3.0_amd64.deb

# Standalone Portable AppImage
chmod +x target/release/bundle/appimage/yip_0.3.0_amd64.AppImage
./target/release/bundle/appimage/yip_0.3.0_amd64.AppImage
```

### 5.2 Building from Source

To build the native desktop client from source:

```bash
# 1. Install prerequisites
sudo apt-get update
sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget \
  file libssl-dev libayatana-appindicator3-dev librsvg2-dev

# 2. Build webview assets and standalone release binary
npm --prefix ui run build
cargo build --release --package yip-app

# 3. Launch application
./target/release/yip-app
```

---

## 6. Running with Mock Daemon vs. Production Daemon

`yip-client` is designed to run seamlessly in development, preview, and production modes:

### Mode A: In-Browser Web Preview (Zero Daemon Required)
Run the Vite development server to test the responsive UI, animations, and telemetry simulator directly in your browser:

```bash
cd ui
npm install
npm run dev
# Open http://localhost:5173
```

### Mode B: Native Desktop with Mock Daemon (`MockYipd`)
Test full UNIX socket IPC and desktop application controls without needing root privileges or a running Linux kernel network interface:

```bash
# Terminal 1: Launch mock network daemon
YIP_SOCKET=~/.yip/yipd.sock cargo run -p yip-core --example mock_yipd

# Terminal 2: Run desktop client, trusting your own uid for the mock
YIP_SOCKET=~/.yip/yipd.sock YIP_DAEMON_UID=$(id -u) ./target/release/yip-app
# Or run with live hot-reloading:
YIP_SOCKET=~/.yip/yipd.sock YIP_DAEMON_UID=$(id -u) npm run tauri dev
```

### Mode C: Production with Live `yipd` Daemon
When connecting to real mesh nodes or the [yipmesh.tech](https://yipmesh.tech) cloud:

```bash
# Start background daemon
sudo systemctl start yipd

# Read access to the control socket (log out and back in afterwards)
sudo usermod -aG yip $USER

# Launch desktop app (connects to /run/yipd/yip.sock)
yip-app
```

---

## 7. Daemon Control Protocol & CLI Interaction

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

## 8. Network Profiles & Routing Modes

Network profiles are persisted atomically to `~/.config/yip/profiles.json`.

### Routing Modes

1. **`MeshOnly` (Default)**:
   Only traffic addressed to the overlay IPv6 range (`fd00:7969:70...`) traverses the mesh. Regular internet traffic bypasses the VPN tunnel entirely.
2. **`ExitNode` (Full Tunnel)**:
   All default internet traffic (`0.0.0.0/0` and `::/0`) is encrypted and routed through the designated exit node peer.
3. **`SplitTunnel`**:
   Selected CIDR destination ranges are routed through the mesh while all other traffic exits through the local gateway. Supports both `Include` and `Exclude` rules.

### DAITA Traffic Analysis Defense

`yip` includes DAITA (Defense Against AI-guided Traffic Analysis) to defeat advanced traffic fingerprinting:
- **`Off`**: Standard framing with zero padding overhead.
- **`Conservative`**: Packet bucket padding to [256, 512, 1024, 1420] bytes with low cover traffic interval (500ms).
- **`Aggressive`**: High-frequency cover traffic (150ms) and tight bucket padding for maximum metadata defense against active network observers.

---

### 8.1 Linux Kill Switch

On Linux the desktop app can arm a kill switch through the `yip-netguard`
helper (installed by the yip-client system package). While it is armed,
nothing leaves this computer outside the yip tunnel, even if `yipd` stops or
restarts. Only traffic to yipd's peers, relays and controller, DHCP and IPv6
neighbour discovery still go out.

**Before you arm it:** the internet stops working. Websites and anything
else outside the mesh are blocked, and names outside the mesh do not
resolve, because DNS to your router or provider is blocked too. Only mesh
peers are reachable, through the tunnel.

**Not with an exit node yet.** Arming is refused while the active profile
sends all traffic through an exit node: that needs yipd to mark its own
traffic, which no yip release does yet (femboyisp/yip#573). Use the exit node
without the kill switch, or arm the kill switch with a profile that is not
an exit node. A kill switch an earlier test build armed for an exit node is
re-armed without the exit node: it keeps blocking everything outside the
tunnel, and the service log says so.

- **Arm and disarm** it on the kill switch card. Members of the `yip` group
  can arm it without a password, but only while yipd's tunnel is up. Without
  the tunnel, arming would take the computer offline, so the card offers
  **Arm with administrator password** instead. Disarming never needs a
  password.
- **It stays armed** across reboots and firewall reloads until you disarm
  it. The `yip-netguard` systemd service restores it at boot and re-arms it
  when it disappears: at once when nftables reports the change, otherwise
  at the next check a few seconds later. A firewall reload that flushes the
  whole ruleset still lets traffic out for a moment, until the re-arm
  (about a tenth of a second in the tests):
  internet traffic too, not only the LAN. On Void Linux the package's runit
  service `yip-netguard` does the same, but runit starts services in
  parallel, so at boot an interface brought up by another service (dhcpcd,
  wpa_supplicant) can send traffic for a moment before the kill switch is
  back. To close that gap, also run `yip-netguard killswitch restore` from
  `/etc/rc.local`, which runs before any service starts. Without systemd or
  that runit service, nothing restores it at boot.
- **The card refreshes** every few seconds while it is open, from a summary
  the service keeps in `/run/yip-netguard/status.json`; looking never asks
  for a password. If the summary is missing, unreadable, old or dated in
  the future, the card shows UNKNOWN, never ARMED. If the kill switch is
  meant to be on but its table is missing (restoring it failed), the card
  shows NOT IN FORCE in red.
- **Allow local network** (off by default): this computer may reach private
  and link-local unicast addresses outside the tunnel (`10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fc00::/7`,
  `fe80::/10`), for printers, file shares and the replies to connections
  from the LAN, such as SSH into this computer. Still blocked: DNS and DNS
  over TLS (ports 53 and 853), so your router's resolver does not see your
  lookups; mDNS, LLMNR and NetBIOS names (ports 5353, 5355, 137 and 138,
  both lookups to them and answers from them), which would announce this
  computer's name; and multicast. A DNS server running on this computer
  can still answer the LAN. DHCP and IPv6
  neighbour discovery work either way. While this is off, replies to
  incoming connections from the LAN are blocked too.
- **Mesh addresses never leave outside the tunnel**, whatever the
  settings: yip's own `fd00::/8` space and every prefix routed into the
  tunnel. The one exception is a peer, relay or controller address written
  in yipd's configuration (a peer on a `fd..` address of the LAN, say), on
  its port. The list of blocked prefixes only grows: a prefix the tunnel
  starts routing is added within seconds, and one it stops routing stays
  blocked until you disarm (arming again keeps the list; arming for another
  tunnel starts a new one). A LAN that numbers itself in `fd00::/8` (many
  home routers' ULA prefixes do) is therefore not reachable through the
  local-network exception; use its IPv4 or link-local addresses.
- **The local-network exceptions wait for the tunnel, per IP version.**
  After you arm, the IPv6 exception opens once the helper has seen an IPv6
  mesh route on the tunnel, and the IPv4 exception once it has seen an IPv4
  one (an IPv4 mesh address, subnet or controller route). Until then that
  part of the LAN stays blocked and the card says so; once open, it stays
  open until you arm again or disarm. yipd does not yet report whether a
  mesh uses IPv4 at all, so on an IPv6-only mesh the IPv4 exception stays
  closed: disarm the kill switch to reach IPv4 devices on the local network.
- **What counts as the LAN** is decided by address, not by interface: the
  exception does not check that a private address is on a directly
  connected network. A private address behind your default gateway (another
  site's `10.x` network, or a provider's) is let out too.
- **Allow forwarded traffic to the local network** (off by default):
  containers and virtual machines on this computer may reach the same
  addresses, again without DNS. Everything else they send that passes
  through this computer's firewall goes through the tunnel or nowhere;
  guests on a bridge or macvlan interface are not covered (below).

**What it does not cover.**

- Any program on this computer, not only yipd, may reach the peer, relay
  and controller addresses written in yipd's configuration, on their ports.
- Traffic this computer forwards from the mesh to elsewhere (when it routes
  for other mesh members) leaves outside the tunnel.
- Virtual machines on a bridge or a macvlan interface, and yipd's AF_XDP
  driver (`driver=xdp`), send past the firewall the kill switch lives in.
  For yipd that is only its own tunnel traffic; for a bridged guest it is
  everything.

**What the kill switch can't let through yet.** The helper recognises
yipd's own traffic by yipd's service cgroup and its listen ports, or by the
addresses written in yipd's configuration: peer endpoints, the rendezvous
servers (`rendezvous=`, `rendezvous_secondary=`) and the controller
(`control_url=`, port 443 for `https://` and 80 for `http://` unless the URL
names one). Until a yip release marks yipd's connections itself, this means
that with the kill switch on:

- a peer reached over TLS that has no fixed address in the configuration
  (one learned through NAT traversal or roaming) can't be reached;
- a relay given by name can't be reached;
- a controller given by name can't be reached.

Give relays, the controller and TLS peers as IP addresses to keep them
working. Names are never looked up into the allowed list, because any
program may reach what is on it.

**Status and errors.** The card shows what the kernel has installed. If
arming new settings fails, the kill switch keeps its previous rules, the
card says the new settings are pending, and the watch service keeps trying
them. If the
helper's saved state (`/var/lib/yip-netguard/killswitch.json`) cannot be
read, the card says so as an error. The kill switch is then kept armed with
yipd's default tunnel settings, because that file only exists while it is
meant to be on. Arming or disarming moves the unreadable file aside
(`killswitch.json.corrupt-...`) and says where.

**Mesh DNS through resolv.conf** (systems without systemd-resolved or
NetworkManager): the helper adds a marked block to `/etc/resolv.conf`. It
removes the block whenever the tunnel is gone, including at boot, and puts it
back when the tunnel returns. Your own nameservers are never removed.

From a shell, the same is `yip-netguard killswitch arm --tunnel yip0
[--allow-lan] [--allow-forward]`, `yip-netguard killswitch disarm` and
`yip-netguard killswitch status` (`--exit-node` is refused for now).

## 9. Enrolling in Networks via yipmesh.tech

### One-Line Cloud Enrollment

Users enrolling in a managed mesh can join instantly using an enrollment ticket token:

```bash
curl -fsSL https://yipmesh.tech/install.sh | sudo sh -s -- join --ticket <ticket-token>
```

### Joining via Desktop UI

1. Open the `yip` desktop application.
2. In the left sidebar, click `+ Join Network`.
3. In the enrollment dialog:
   - Enter your network name (e.g., `prod-mesh`).
   - Enter the Network ID or paste your enrollment ticket.
   - Specify the rendezvous endpoint (default: `rendezvous.yipmesh.tech:4444`).
   - Select routing mode (`MeshOnly`, `ExitNode`, or `SplitTunnel`).
   - Select default KEM algorithm (`ML-KEM-768`).
4. Click `Save Network` to atomically persist the profile and store secrets in the OS keyring.

---

## 10. Mobile Clients (Android & iOS)

`yip` provides native mobile client support powered by the same shared Rust engine:

### Android (`android/`)
- Native Kotlin application utilizing the Android `VpnService` API.
- Direct JNI bindings to `crates/yip-core` for post-quantum packet encapsulation and FEC.
- Zero-copy packet streaming via file descriptor passing.
- Run unit tests: `./android/gradlew testDebugUnitTest`.

### iOS (`gen/apple/`)
- Native Swift application utilizing Apple's `NetworkExtension` framework (`NEPacketTunnelProvider`).
- Low-overhead C-ABI binding (`CYipCore`) linking into `yip-core`.
- Strict memory adherence (< 15MB) to comply with iOS Jetsam limits.
- Run unit tests: `swift test` in `gen/apple/YipShared`.

---

## 11. Verification & Quality Gates

Ensure all verification checks pass before deploying or submitting contributions:

```bash
# 1. Rust workspace unit & integration tests
cargo test --workspace

# 2. Coverage gate enforcement (>= 90% required on yip-core)
cargo llvm-cov --package yip-core

# 3. Linter, style, and type checks
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
npm --prefix ui run check

# 4. Playwright headless browser E2E tests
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
print("Zero-emoji gate passed.")
'
```

---

## 12. Troubleshooting & FAQ

#### Q: The app says it cannot reach yipd.
**A**: The banner says why and what to do:
- **"yipd is not running"**: `sudo systemctl start yipd`.
- **"Permission denied ... `yip` group"**: `sudo usermod -aG yip $USER`, then log out and back in.
- **"needs yipd's operate/admin role"**: join `yip-operators` for operate. Admin is root or yipd's own user.
- **"Refusing the control socket ... impersonating yipd"**: the socket is not owned and served by root. If yipd runs as a service user, set `YIP_DAEMON_UID` (or `YIP_DAEMON_SID` on Windows).

To develop without root, run the mock daemon as in Mode B.

#### Q: How do I verify post-quantum hybrid negotiation?
**A**: Open the Diagnostic Panel in the desktop client and inspect the `Active KEM` readout, or check the CLI status command:
```bash
echo '{"cmd":"status"}' | nc -U /run/yipd/yip.sock
```
Verify that `active_kem` reports `ML-KEM-768 (FIPS 203)`.

#### Q: Where do rendezvous queries connect?
**A**: All rendezvous and discovery requests route through `rendezvous.yipmesh.tech:4444` (never `yip.network`).

---

*Strict Zero Emojis Compliance: Verified for all headers, code snippets, logs, and text.*
