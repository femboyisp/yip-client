# Windows support and reordering tests: what exists today

No version of the app has been released for Windows, and nothing here has been measured on a real network.

## Windows (`crates/yip-core/src`)

- **Desktop app and yipd:** the app talks to yipd over the named pipe `\\.\pipe\yipd`, after checking who owns the pipe and which account serves it (`control/`).
- **Wintun (`device.rs`, `wintun_dll.rs`):** loads `wintun.dll` only from a checked, administrator-owned path.
- **`windows.rs`:** builds the adapter settings, `netsh` commands and service commands. The app does not use it yet. Its tests use a mock driver (`MockWintunDriver`), so they don't show that an adapter or route works on Windows.

## Tests (`crates/yip-core/tests/high_rtt_tests.rs`)

- **Reordering:** the anti-replay window of `MobilePeer` accepts packets that arrive up to 189 places late, and their contents still decrypt.
- **Delayed channel:** a packet crosses the in-memory test channel after a 50 ms wait, with the mock Windows driver running.

Neither test sends packets over a lossy link. For measurements of yipd under loss and delay, see [yip's benchmarks](https://github.com/femboyisp/yip/blob/main/README.md#performance--benchmark-highlights).

```bash
cargo test -p yip-core --test high_rtt_tests
cargo check -p yip-core --target x86_64-pc-windows-gnu
```
