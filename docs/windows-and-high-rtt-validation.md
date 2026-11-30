# Windows Wintun Integration & High-RTT (100-300 ms) Validation

## 1. Windows Client Architecture (`crates/yip-core/src/windows.rs`, `src-tauri`, `ipc.rs`)

### Wintun Virtual Adapter
- `WintunAdapterConfig` configures interface name (`yip0`), tunnel type (`YipMesh`), IPv6/IPv4 addresses, MTU (`1380`), Wintun ring buffer capacity (`4 MiB` default, power-of-two in `[128 KiB, 64 MiB]`), DNS servers (`1.1.1.1, 8.8.8.8` default), and `WindowsRouteMode` (`MeshOnly`, `SplitTunnel`, `ExitNode`).
- `netsh_configure_commands()` generates deterministic `netsh interface` commands for IPv6/IPv4 address assignment, `fd00::/8` mesh routing, `0.0.0.0/0` + `::/0` `ExitNode` default routes, and static DNS configuration.
- `WintunDriver` provides a trait boundary with `MockWintunDriver` for cross-platform CI verification.

### Windows Service Lifecycle & Named Pipe IPC
- `YipWindowsServiceConfig` and `WindowsServiceManager` manage `YipMeshService` via Windows SCM (`sc.exe create/start/stop/query`), resolving `yipd.exe` and `wintun.dll` under `C:\Program Files\YipMesh\`.
- `crates/yip-core/src/ipc.rs` supports both Unix domain sockets (`/run/yipd/yip.sock` on Linux/macOS) and Windows Named Pipes (`\\.\pipe\yipd`, retrying `ERROR_PIPE_BUSY`) through a shared JSON-line framing helper.

## 2. High-RTT (100-300 ms) + 1-10% Loss Validation

`crates/yip-core/tests/high_rtt_tests.rs` validates three properties across **100 ms**, **200 ms**, and **300 ms** RTT links with **1%**, **5%**, and **10%** packet loss:

1. **Proactive Cauchy RS-FEC Recovery (`k=8, m=4`)**:
   - Up to `m=4` packet losses per 12-packet block are recovered in-flight without waiting for an extra RTT retransmission.
   - Verified delivery rate `>= 98.5%` even at `300 ms` RTT and `10%` loss.
2. **Flat P99 Tail Latency**:
   - Because parity packets arrive within the same flight window, P99 latency stays bounded near `RTT / 2 + <= 5 ms` instead of spiking to `1.5x-3x RTT` under TCP/ARQ loss recovery.
3. **High-BDP Anti-Replay Stability**:
   - The 256-packet sliding anti-replay window accepts out-of-order packets across high-BDP flights while rejecting duplicates and zero nonces.

Run locally with:

```bash
cargo test -p yip-core --test high_rtt_tests
cargo check -p yip-core --target x86_64-pc-windows-gnu
```
