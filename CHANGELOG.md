# Changelog

## Unreleased (for yip 0.3.0)

### Changed
- **yip-core links the real yip crates, and the desktop path uses only them.** Those crates are `yip-proto`, `yip-wire`, `yip-crypto`, `yip-transport`, `yip-rendezvous`, `yip-membership` and `yip-device`, pinned to a yip main commit until 0.3.0 is on crates.io (`TODO(0.3.0)` in `crates/yip-core/Cargo.toml`). The mobile engine still has its own payload cipher and key derivations; replacing them is open on #52. (#52)
- **The desktop talks to the local `yipd` over its versioned control socket** (control protocol v1, femboyisp/yip#369) and runs no tunnel itself. Connect attaches the app to yipd; Disconnect detaches it, and the tunnel keeps running under the yipd service. (#52)
- **One tunnel state machine** (Disconnected, Connecting, Connected, Reconnecting, Error) with an explicit transition table drives the desktop UI. The mobile engine also uses it. (#52)
- Each yipd link moves the state machine only through a lease on its own connection attempt, so a detached link that is still winding down can no longer reset a newer attempt to Disconnected. (#52)
- Certificates are encoded and verified with `yip-membership`, not a copy of its wire layout. (#52)

### Added
- `yip_core::control`: a typed control client (`ControlClient`, `ControlConnection`, `TelemetryStream`, `DaemonLink`) with typed errors that tell the user what to do:
  - yipd not running
  - not in the `yip` group
  - the role a command needs (read, operate, admin)
  - version mismatch
  - busy or shutting down
- `device::LinuxTun` and `device::WintunDevice` implement `TunnelDevice`. (#52)
- The UI shows the yipd link state and the reason it failed. (#52)
- `scripts/netns-yipd-e2e.sh`: the desktop app against a stock yipd in network namespaces, with traffic. (#52)

### Removed
- On the desktop, the in-app "hybrid handshake" (`negotiate_hybrid_handshake`, the TEST HYBRID REKEY button). It ran both ends in-process with a zero PSK. (#52)

### Security
- **The client no longer falls back to `/tmp/yipd.sock` or `~/.yip/yipd.sock`**, which any local user could bind to pose as yipd. It also verifies the server before sending anything:
  - **Unix:** socket and directory ownership, plus the server's uid via `SO_PEERCRED` / `getpeereid`.
  - **Windows:** the pipe's owner SID and the server process's user SID, with the server PID re-checked.
  - **Overrides:** `YIP_DAEMON_UID` / `YIP_DAEMON_SID` name a non-default service account. (#52)
- `wintun.dll` is loaded only from an absolute path. (#52)
