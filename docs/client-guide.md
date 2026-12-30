# yip Client User & CLI Guide (v0.3.0)

A comprehensive guide for configuring, running, and managing the `yip-client` desktop application, mobile clients, and command-line interfaces within the [yipmesh.tech](https://yipmesh.tech) ecosystem.

---

## 1. Overview & Architecture

`yip` is a high-performance, post-quantum mesh VPN client. Designed as a modern, direct successor to traditional VPN protocols like WireGuard, `yip` repairs much of the packet loss on real internet connections with forward error correction (FEC), and adds NIST FIPS 203 post-quantum cryptography to every handshake.

The desktop app (Tauri v2 and Svelte 5) shows and controls the `yipd` service on the same computer, over its control socket. yipd 0.3.0 runs only on Linux, so the macOS and Windows desktop apps have no yipd to talk to yet. The phone apps (Android `VpnService`, iOS `NetworkExtension`) don't use yipd: they run their own engine, built from `yip-core`.

### Key Capabilities in v0.3.0

- **Post-Quantum Hybrid Key Exchange**: ML-KEM-768 (FIPS 203) combined with X25519, with Ed25519-signed membership certificates. yipd can also use ML-KEM-1024 or ML-KEM-512 (`kem` in its configuration).
- **Forward Error Correction**: yipd sends Reed-Solomon parity, so many lost packets are rebuilt without being sent again. Phones read it, but don't send it yet.
- **Self-Certifying IPv6 Addressing**: each node's `fd..` mesh address is derived from its public key.
- **yipmesh.tech**: networks from [yipmesh.tech](https://yipmesh.tech), a Linux installer for yipd, and a public rendezvous relay (`rendezvous.yipmesh.tech:4444`).
- **Strict Zero-Emoji UI**: High-density monospace telemetry, OLED black (`#000000`), deep card surfaces (`#060606`), and glowing neon orange (`#ff6600`) visual design with zero Unicode emojis.

---

## 2. The Official Domain: yipmesh.tech

All official cloud services, automated installers, web dashboards, documentation, and coordination relays are hosted under the **`yipmesh.tech`** domain.

> [!IMPORTANT]
> The canonical domain is `yipmesh.tech` (and subdomains such as `rendezvous.yipmesh.tech`). Do not use the legacy `yip.network` domain for any endpoints, configuration parameters, or coordination services.

- **Official Web Platform**: [https://yipmesh.tech](https://yipmesh.tech)
- **yipd Installer (Linux servers)**: `curl -fsSL https://yipmesh.tech/install.sh | sudo sh`. For a computer that runs the desktop app, install the `yip` package instead ([5.1](#51-desktop-packages-linux)): it also sets up the `yip` group and `yipctl`.
- **Default Public Rendezvous Relay**: `rendezvous.yipmesh.tech:4444`

---

## 3. Post-Quantum Cryptography & ML-KEM-768

The phone engine uses handshake v3. Its default protocol name is
`PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3_v3`.

Upgrade phones and mesh peers together. A phone on this branch cannot
connect to a peer running yipd 0.3.0. The desktop app uses the handshake
of its local daemon. See the [interoperability checks](development.md#26-mobile-handshake-v3-with-a-matching-yip-checkout).

Every session handshake combines:
1. **X25519** Diffie-Hellman, the classical part.
2. **ML-KEM** (NIST FIPS 203), against traffic recorded now and decrypted later with a quantum computer.
3. **Both together**: the shared secrets are mixed through a BLAKE3 key derivation into ChaCha20-Poly1305 session keys.

### Supported KEM Parameter Sets

Set with `kem` in yipd's configuration; the app has no setting for it.

| Parameter Set | Security Category | Encapsulation Key | Decapsulation Key | Ciphertext Size | Default in v0.3.0 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ML-KEM-768** | NIST Level 3 (AES-192) | 1,184 bytes | 2,400 bytes | 1,088 bytes | **Yes (Recommended)** |
| **ML-KEM-1024** | NIST Level 5 (AES-256) | 1,568 bytes | 3,168 bytes | 1,568 bytes | No (Maximum security) |
| **ML-KEM-512** | NIST Level 1 (AES-128) | 800 bytes | 1,632 bytes | 768 bytes | No (Constrained devices) |

### On-Demand Rekeying

yipd runs every handshake and rekey. An admin (root or yipd's own user) can ask it to rekey a peer now with `yipctl crypto rekey <peer>`. The desktop app has no handshake of its own; the mobile engine runs its own.

---

## 4. Packet Loss and FEC

When a network drops packets, TCP takes it for congestion and slows down. A VPN without error correction passes every loss on to TCP, so a few percent of loss can cost most of the speed.

yipd sends Reed-Solomon parity with its data and rebuilds many lost packets before TCP notices. That costs extra bandwidth. For measured results against other tunnels, with the method and raw data, see [yip's benchmarks](https://github.com/femboyisp/yip/blob/main/README.md#performance--benchmark-highlights). They are for yipd: the phone apps have not been benchmarked, and what a phone sends has no parity yet.

---

## 5. Client Installation & Setup

### 5.1 Desktop Packages (Linux)

No version of the app has been released yet, so build the packages yourself, after installing the prerequisites from 5.2. They need yipd 0.3.0: install its `yip` package first, from [the yip release](https://github.com/femboyisp/yip/releases).

```bash
npm --prefix ui ci
./packaging/linux/stage-helper.sh     # builds the kill switch helper the package contains
npm run package:deb                   # or: npm run package:appimage

sudo apt-get install ./target/release/bundle/deb/*.deb
```

The AppImage is written to `target/release/bundle/appimage/`. It does not install the kill switch helper.

### 5.2 Building from Source

To build the native desktop client from source:

```bash
# 1. Install prerequisites
sudo apt-get update
sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget \
  file libssl-dev libayatana-appindicator3-dev librsvg2-dev

# 2. Build webview assets and the release binary. Without the feature the
#    binary looks for a development server instead of the built-in pages.
npm --prefix ui ci
npm --prefix ui run build
cargo build --release --package yip-app --features tauri/custom-protocol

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

### Mode C: Production with Live `yipd` Daemon (Linux)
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
   Only mesh traffic goes through the tunnel. Other internet traffic does not.
2. **`ExitNode` (Full Tunnel)**: the apps can't set this up yet.
   - Desktop: yipd does the routing, and choosing this mode changes nothing in yipd. For a full tunnel, give the exit peer both default routes in yipd's configuration: see [exit routes](https://github.com/femboyisp/yip/blob/main/docs/02-configuration.md#exit-routes-full-tunnel).
   - Phones: the mode is hidden, and a saved profile that asks for it connects mesh-only.
3. **`SplitTunnel`**:
   - Desktop: the split tunnel card sends its rules to yipd, which **blocks** traffic; it does not send it around the tunnel (femboyisp/yip#559). yipd only sees traffic that is routed into the tunnel. Of that, `Exclude` blocks what goes to the listed CIDRs, and `Include` blocks everything outside them except the peers' own mesh addresses. Other internet traffic is not affected, so this is not a kill switch. Domain and app rules are saved but not applied.
   - Phones: same routes as `MeshOnly` for now.

### DAITA Traffic Analysis Defense

DAITA (Defense Against AI-guided Traffic Analysis) makes traffic patterns harder to recognise, at the cost of extra data. It is a yipd setting, shown on the desktop app's DAITA card. yipd needs `obf_psk` and the plain UDP transport for it, and refuses it otherwise. Phones show a DAITA card too, but their engine does not have it, so it has no effect there.
- **`off`**: no padding.
- **`low`, `balanced`**: pads packets to 256, 512, 1024 or 1420 bytes, with cover packets every 500 ms and up to 2 ms of added delay.
- **`max`, `paranoid`**: pads to 512 or 1420 bytes, with cover packets every 150 ms and up to 4 ms of added delay.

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
is set to an exit node. The app only looks at its own profile: if yipd's own
configuration has exit routes, don't arm the kill switch, because the two
don't work together yet. yipd 0.3.0 marks its own traffic, which is what
this needs, but the helper does not use the mark yet. A kill switch an
earlier test build armed for an exit node is re-armed without the exit node:
it keeps blocking everything outside the tunnel, and the service log says so.

- **Arm and disarm** it on the kill switch card. Members of the `yip` group
  logged in at this computer can arm it without a password, but only while
  yipd's tunnel is up. Without
  the tunnel, arming would take the computer offline, so the card offers
  **Arm with administrator password** instead. They can disarm it without a password
  at any time; anyone else needs an administrator password.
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
names one). It does not use the mark yipd 0.3.0 puts on its connections yet,
so with the kill switch on:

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

### Setting up a Linux computer

yipd reads its whole configuration, including the network certificate, from `/etc/yip/yipd.conf`. There is no command that joins with a ticket.

1. Install the `yip` 0.3.0 package from [the yip release](https://github.com/femboyisp/yip/releases). It also creates the `yip` group and the `yipctl` command, which the app and this guide use.
2. Generate a `yipd.conf` on [yipmesh.tech/cloud](https://yipmesh.tech/cloud) and install it:

   ```bash
   sudo install -m 0600 yipd.conf /etc/yip/yipd.conf
   ```
3. Start yipd: `sudo systemctl enable --now yipd` (with systemd; on Void, enable its runit service)

### Adding a network in the desktop app

yipd joins the network its own configuration names. Adding a network to the app does not configure yipd (#115): set up yipd as above, then add the network to the app to follow it.

- **`+ Join Network`**: enter a name and the network ID. The endpoint and overlay address are optional.
- **Import a ticket**: paste a `yip://join?ticket=...` link. The app shows what the ticket holds before it adds it as a new network, with its keys, in `profiles.json`.

If yipd runs a different network than the one selected in the app, a banner says so.

---

## 10. Mobile Clients (Android & iOS)

`yip` provides native mobile client support powered by the same shared Rust engine:

### Android (`android/`)
- Native Kotlin application utilizing the Android `VpnService` API.
- Direct JNI bindings to `crates/yip-core` for the handshake and packet encryption.
- Run unit tests: `./android/gradlew testDebugUnitTest`.

### iOS (`gen/apple/`)
- Native Swift application utilizing Apple's `NetworkExtension` framework (`NEPacketTunnelProvider`).
- Low-overhead C-ABI binding (`CYipCore`) linking into `yip-core`.
- Staying within the extension memory limit is open work (#56).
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
**A**: Ask yipd, as a member of `yip-operators` or root:
```bash
yipctl crypto status --json
```
`cipher_suite` names each session's key exchange. The app shows `unknown` when yipd does not report it.

#### Q: Where do rendezvous queries connect?
**A**: All rendezvous and discovery requests route through `rendezvous.yipmesh.tech:4444` (never `yip.network`).

---

*Strict Zero Emojis Compliance: Verified for all headers, code snippets, logs, and text.*
