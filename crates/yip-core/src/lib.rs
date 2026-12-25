#![deny(unsafe_code)]

pub mod audit;
pub mod certificate;
pub mod clock;
pub mod control;
pub mod crypto;
pub mod device;
pub mod dns;
pub mod doctor;
pub mod errors;
pub mod ipc;
pub mod key_backup;
pub mod mnemonic;
pub mod mobile;
pub mod mock;
pub mod nat;
pub mod profile;
pub mod redact;
pub mod securefs;
pub mod storage;
pub mod sysrun;
pub mod telemetry;
pub mod tunnel;
pub mod upgrade;
pub mod windows;
pub mod wintun_dll;

pub use crypto::{derive_overlay_ipv6, node_addr, verify_addr};
/// The shared yipd config reader (also used by the `yip-netguard` helper).
pub use yip_conf as yipd_conf;
