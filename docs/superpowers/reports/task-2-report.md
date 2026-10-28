### Task 2 Completion Report: Profile Models & Persistence

**Status**: DONE

#### Files Created / Modified
- Created: `crates/yip-core/src/profile.rs` (Models `Profile`, `RouteMode`, and atomic JSON persistence `ProfileStore`)
- Created: `crates/yip-core/tests/profile_tests.rs` (9 unit and integration tests covering CRUD, active profile management, serialization, atomic writes, corrupted JSON, missing file fallbacks)
- Modified: `crates/yip-core/src/lib.rs` (exposed `pub mod profile;`)

#### Verification
- Tests: 13 passed in `yip-core` (9 in `profile_tests.rs`, 2 in `errors.rs`, 2 in `crypto_tests.rs`).
- Coverage: 98.68% overall, 97.87% on `profile.rs`.
- Clippy & fmt: clean, 0 warnings.
- Commit: `57985e8`
