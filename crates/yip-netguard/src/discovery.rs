//! Finding the mesh DNS server.
//!
//! The server is yipd's DNS stub resolver. That stub is still in review
//! (femboyisp/yip#375, yip PR #510), so this module does not depend on it.
//! It parses the reply to yipd's `dns status` control command (yip-proto
//! `ControlResponse::DnsStatus`, serialised untagged):
//!
//! ```json
//! {"ok":true,"enabled":true,"listen_addr":"[fd00::1]:53",
//!  "os_backend":"none","mesh_domain":"home.yip"}
//! ```
//!
//! The control-socket client that fetches it belongs to the GUI's yipd
//! client (yip-client #52); it hands the reply to [`DnsStatus::parse`].
//! Until then, or with an older yipd, the server is configured explicitly.

use crate::{NetguardError, Result};
use serde::Deserialize;
use std::net::SocketAddr;

/// The parts of yipd's `dns status` reply that the client needs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DnsStatus {
    /// yipd accepted the command.
    #[serde(default)]
    pub ok: bool,
    /// The stub resolver is running.
    #[serde(default)]
    pub enabled: bool,
    /// Where the stub listens (`ip:port`).
    #[serde(default)]
    pub listen_addr: Option<String>,
    /// The OS DNS backend yipd manages itself (`none` when it leaves OS DNS
    /// to the client).
    #[serde(default)]
    pub os_backend: String,
    /// The mesh domain the stub answers for.
    #[serde(default)]
    pub mesh_domain: String,
}

impl DnsStatus {
    /// Parses a `dns status` reply.
    pub fn parse(json: &str) -> Result<Self> {
        serde_json::from_str(json)
            .map_err(|e| NetguardError::invalid("yipd dns status", e.to_string()))
    }

    /// The stub's address, if it is running and reports one.
    pub fn stub_addr(&self) -> Option<SocketAddr> {
        if !(self.ok && self.enabled) {
            return None;
        }
        self.listen_addr.as_deref()?.parse().ok()
    }

    /// Whether yipd already configures OS DNS itself (`dns_mode=auto`). The
    /// client must then leave DNS alone, or the two would overwrite each other.
    pub fn yipd_manages_os_dns(&self) -> bool {
        let b = self.os_backend.trim();
        !(b.is_empty() || b.eq_ignore_ascii_case("none") || b.eq_ignore_ascii_case("off"))
    }
}

/// Where the client should send mesh DNS queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Configure the OS resolver to use this server.
    Use(SocketAddr),
    /// yipd configures OS DNS itself; do nothing.
    YipdManaged,
}

/// Picks the mesh DNS server: an explicit address wins, then yipd's stub.
/// With neither there is nothing to point mesh names at, which is an error
/// the caller should show instead of silently leaving names unresolved.
pub fn resolve_server(
    explicit: Option<SocketAddr>,
    status: Option<&DnsStatus>,
) -> Result<Resolution> {
    if let Some(st) = status {
        if st.yipd_manages_os_dns() {
            return Ok(Resolution::YipdManaged);
        }
    }
    if let Some(addr) = explicit {
        return Ok(Resolution::Use(addr));
    }
    status
        .and_then(DnsStatus::stub_addr)
        .map(Resolution::Use)
        .ok_or_else(|| {
            NetguardError::Unsupported(
                "no mesh DNS server: yipd's DNS stub is not running (needs femboyisp/yip#375) and none is configured"
                    .into(),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUNNING: &str = r#"{"ok":true,"enabled":true,"listen_addr":"[fd00:7969::1]:53","os_backend":"none","mesh_domain":"home.yip","fallback_upstreams":["1.1.1.1:53"],"split_rules":[]}"#;

    #[test]
    fn parses_running_stub() {
        let st = DnsStatus::parse(RUNNING).unwrap();
        assert_eq!(st.stub_addr(), Some("[fd00:7969::1]:53".parse().unwrap()));
        assert!(!st.yipd_manages_os_dns());
        assert_eq!(st.mesh_domain, "home.yip");
        assert_eq!(
            resolve_server(None, Some(&st)).unwrap(),
            Resolution::Use("[fd00:7969::1]:53".parse().unwrap())
        );
    }

    #[test]
    fn explicit_server_wins_over_stub() {
        let st = DnsStatus::parse(RUNNING).unwrap();
        let explicit: SocketAddr = "10.7.0.1:53".parse().unwrap();
        assert_eq!(
            resolve_server(Some(explicit), Some(&st)).unwrap(),
            Resolution::Use(explicit)
        );
        assert_eq!(
            resolve_server(Some(explicit), None).unwrap(),
            Resolution::Use(explicit)
        );
    }

    #[test]
    fn yipd_managed_dns_is_left_alone() {
        let st = DnsStatus::parse(
            r#"{"ok":true,"enabled":true,"listen_addr":"127.0.0.1:53","os_backend":"resolved","mesh_domain":"x.yip"}"#,
        )
        .unwrap();
        assert!(st.yipd_manages_os_dns());
        assert_eq!(
            resolve_server(Some("10.0.0.1:53".parse().unwrap()), Some(&st)).unwrap(),
            Resolution::YipdManaged
        );
    }

    #[test]
    fn disabled_or_missing_stub_is_an_error() {
        let st =
            DnsStatus::parse(r#"{"ok":true,"enabled":false,"os_backend":"none","mesh_domain":""}"#)
                .unwrap();
        assert_eq!(st.stub_addr(), None);
        assert!(resolve_server(None, Some(&st)).is_err());
        assert!(resolve_server(None, None).is_err());
        let bad = DnsStatus::parse(r#"{"ok":true,"enabled":true,"listen_addr":"nope"}"#).unwrap();
        assert_eq!(bad.stub_addr(), None);
        assert!(!bad.yipd_manages_os_dns());
        assert!(DnsStatus::parse("[").is_err());
    }
}
