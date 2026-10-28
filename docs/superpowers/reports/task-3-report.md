### Task 3 Completion Report: Hardware-Backed Keyring Storage & Local Vault Fallback

**Status**: DONE

#### Files Created / Modified
- Created: `crates/yip-core/src/storage.rs` (implements `SecretStore` trait, `KeyringStore` utilizing OS keyring via `keyring::Entry`, and thread-safe `InMemoryStore` test double)
- Created: `crates/yip-core/tests/storage_tests.rs` (tests CRUD for `InMemoryStore`, poison lock handling, and `KeyringStore` with a custom mock builder)
- Modified: `crates/yip-core/Cargo.toml` (added `keyring = "3.6"`)
- Modified: `crates/yip-core/src/lib.rs` (exposed `pub mod storage;`)

#### Verification
- Tests: 16 passed across `yip-core`.
- Coverage: 95.35% on `storage.rs`, 97.47% overall `yip-core`.
- Clippy & fmt: clean, 0 warnings.
- Commit: `57ced98`
