//! Linux network guards for the yip desktop client (#54).
//!
//! * [`killswitch`]: an nftables kill switch in its own `inet yip_killswitch`
//!   table that keeps blocking non-tunnel egress after `yipd` exits. It
//!   leaves the routing table alone. Exit-node mode is refused until yipd
//!   marks its own sockets (femboyisp/yip#573).
//! * [`nftwatch`]: wakes the watcher on nftables events, so a firewall
//!   reload is re-armed at once instead of at the next poll.
//! * [`public`]: the world-readable summary the desktop app shows.
//! * [`dns`]: split DNS for the mesh. It uses systemd-resolved over D-Bus
//!   (`SetLinkDNS[Ex]` and `SetLinkDomains` with `~domain` routing domains,
//!   then `RevertLink`), else NetworkManager, else a managed block in
//!   `/etc/resolv.conf` that is removed again on disconnect.
//! * [`discovery`]: works out the DNS server to use from yipd's `dns status`
//!   control reply (femboyisp/yip#375, yip PR #510) or an explicit address.
//!
//! Everything that changes the system goes through [`runner::CommandRunner`]
//! (`nft`, `ip`, `nmcli`) or a zbus connection, so the rule and message
//! builders are pure and unit tested. The `yip-netguard` binary is the
//! privileged helper that the GUI runs through `pkexec`.

#![deny(unsafe_code)]

pub mod cli;
pub mod discovery;
pub mod dns;
pub mod errors;
pub mod fsutil;
pub mod killswitch;
pub mod nft;
pub mod nftwatch;
pub mod ops;
pub mod policy;
pub mod public;
pub mod routing;
pub mod runner;
pub mod state;
pub mod validate;
pub mod watchloop;

pub use errors::NetguardError;

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, NetguardError>;
