#![deny(unsafe_code)]

//! Multi-relay tracking, dual registration, shared-relay selection, and
//! liveness failover following `yip` relay sharding (#89, femboyisp/yip#452).

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use yip_proto::ctrl::RelayEndpoint;

/// Maximum number of relays accepted per mesh (matches upstream `yipd`: primary + secondary).
pub const MAX_RELAYS: usize = 2;
/// Failover deadline while carrying traffic (matches `yipd`: ~11 s).
pub const ACTIVE_FAILOVER_DURATION: Duration = Duration::from_secs(11);
/// Failover deadline while idle (matches `yipd`: ~30 s).
pub const IDLE_FAILOVER_DURATION: Duration = Duration::from_secs(30);

/// One assigned relay slot (ordered primary, secondary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySlot {
    pub id: Option<String>,
    pub uri: String,
    pub addr: SocketAddr,
    pub last_reply: Option<Instant>,
    pub first_unanswered_probe: Option<Instant>,
}

impl RelaySlot {
    pub fn new(id: Option<String>, uri: String, addr: SocketAddr) -> Self {
        Self {
            id,
            uri,
            addr,
            last_reply: None,
            first_unanswered_probe: None,
        }
    }

    /// Returns `true` if this relay has not exceeded the active/idle failover window.
    pub fn is_healthy(&self, carrying_traffic: bool, now: Instant) -> bool {
        let Some(since) = self.first_unanswered_probe else {
            return true;
        };
        let limit = if carrying_traffic {
            ACTIVE_FAILOVER_DURATION
        } else {
            IDLE_FAILOVER_DURATION
        };
        now.saturating_duration_since(since) < limit
    }
}

/// Ordered set of relays assigned to the mesh (from `NetmapDelta.relays` or config).
#[derive(Debug, Clone, Default)]
pub struct RelaySet {
    slots: Vec<RelaySlot>,
}

/// Returns `true` if `addr` is a valid unicast relay socket address (not port 0,
/// unspecified, multicast, broadcast, or `self_addr`).
pub fn is_valid_relay_addr(addr: SocketAddr, self_addr: Option<SocketAddr>) -> bool {
    if addr.port() == 0 {
        return false;
    }
    if self_addr.is_some_and(|s| s == addr) {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
    }
}

/// Resolves a relay URI (`ip:port` or `host:port`, stripping optional `udp://`).
pub fn resolve_relay_uri(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw
        .trim()
        .strip_prefix("udp://")
        .unwrap_or_else(|| raw.trim());
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return is_valid_relay_addr(addr, None).then_some(addr);
    }
    trimmed.to_socket_addrs().ok().and_then(|mut addrs| {
        let all: Vec<SocketAddr> = addrs
            .by_ref()
            .filter(|a| is_valid_relay_addr(*a, None))
            .collect();
        all.iter()
            .copied()
            .find(|a| a.is_ipv4())
            .or_else(|| all.into_iter().next())
    })
}

/// Async non-blocking relay URI resolver for use inside Tokio tasks.
pub async fn resolve_relay_uri_async(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw
        .trim()
        .strip_prefix("udp://")
        .unwrap_or_else(|| raw.trim());
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return is_valid_relay_addr(addr, None).then_some(addr);
    }
    let addrs = tokio::net::lookup_host(trimmed).await.ok()?;
    let valid: Vec<SocketAddr> = addrs.filter(|a| is_valid_relay_addr(*a, None)).collect();
    valid
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .or_else(|| valid.into_iter().next())
}

impl RelaySet {
    /// Builds a `RelaySet` from an ordered list of relay URI strings, falling
    /// back to `fallback_endpoint` when `uris` is empty.
    pub fn from_config(uris: &[String], fallback_endpoint: &str) -> Self {
        let mut set = Self::default();
        for u in uris {
            if set.slots.len() >= MAX_RELAYS {
                break;
            }
            if let Some(addr) = resolve_relay_uri(u) {
                if !set.slots.iter().any(|s| s.addr == addr) {
                    set.slots
                        .push(RelaySlot::new(None, u.trim().to_string(), addr));
                }
            }
        }
        if set.slots.is_empty() {
            if let Some(addr) = resolve_relay_uri(fallback_endpoint) {
                set.slots.push(RelaySlot::new(
                    None,
                    fallback_endpoint.trim().to_string(),
                    addr,
                ));
            }
        }
        set
    }

    /// Applies an updated relay list from `NetmapDelta.relays` (synchronous resolution).
    ///
    /// Preserves the last good relay set if `relays` is empty or yields no valid
    /// unicast addresses, caps at [`MAX_RELAYS`], and returns `true` iff the ordered
    /// address list changed.
    pub fn apply_netmap_relays(&mut self, relays: &[RelayEndpoint]) -> bool {
        let resolved: Vec<(String, String, SocketAddr)> = relays
            .iter()
            .filter_map(|r| {
                resolve_relay_uri(&r.uri).map(|addr| (r.id.clone(), r.uri.clone(), addr))
            })
            .collect();
        self.apply_resolved_relays(resolved, None)
    }

    /// Applies pre-resolved relay endpoints (from async DNS resolution), rejecting
    /// empty/invalid/self addresses and capping at [`MAX_RELAYS`].
    pub fn apply_resolved_relays(
        &mut self,
        resolved: Vec<(String, String, SocketAddr)>,
        self_addr: Option<SocketAddr>,
    ) -> bool {
        let mut next = Vec::with_capacity(MAX_RELAYS);
        for (id, uri, addr) in resolved {
            if next.len() >= MAX_RELAYS {
                break;
            }
            if !is_valid_relay_addr(addr, self_addr) {
                continue;
            }
            if next.iter().any(|s: &RelaySlot| s.addr == addr) {
                continue;
            }
            if let Some(existing) = self.slots.iter().find(|s| s.addr == addr) {
                let mut kept = existing.clone();
                kept.id = Some(id);
                kept.uri = uri;
                next.push(kept);
            } else {
                next.push(RelaySlot::new(Some(id), uri, addr));
            }
        }
        // Never wipe a working relay set on an empty or unresolvable update.
        if next.is_empty() {
            return false;
        }
        let old_addrs: Vec<SocketAddr> = self.slots.iter().map(|s| s.addr).collect();
        let new_addrs: Vec<SocketAddr> = next.iter().map(|s| s.addr).collect();
        if old_addrs == new_addrs {
            self.slots = next;
            return false;
        }
        self.slots = next;
        true
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn slots(&self) -> &[RelaySlot] {
        &self.slots
    }

    /// All assigned relay socket addresses in preference order (primary first).
    pub fn all_addrs(&self) -> Vec<SocketAddr> {
        self.slots.iter().map(|s| s.addr).collect()
    }

    /// Primary relay address, if any.
    pub fn primary_addr(&self) -> Option<SocketAddr> {
        self.slots.first().map(|s| s.addr)
    }

    /// Returns `true` if `addr` is one of the currently assigned relays.
    pub fn contains_addr(&self, addr: SocketAddr) -> bool {
        self.slots.iter().any(|s| s.addr == addr)
    }

    /// Marks that we sent a self-lookup probe to `addr` at `now`.
    pub fn mark_probe_sent(&mut self, addr: SocketAddr, now: Instant) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.addr == addr) {
            if slot.first_unanswered_probe.is_none() {
                slot.first_unanswered_probe = Some(now);
            }
        }
    }

    /// Marks that `addr` answered at `now`, resetting its failover timer.
    pub fn record_reply(&mut self, addr: SocketAddr, now: Instant) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.addr == addr) {
            slot.last_reply = Some(now);
            slot.first_unanswered_probe = None;
        }
    }

    /// Selects the best relay to reach a peer:
    /// 1. First healthy relay that **both** this node and the peer share (primary-ordered).
    /// 2. Any shared relay (even if degraded) when all shared relays are unhealthy.
    /// 3. First healthy relay in this node's set (when peer's relays aren't known yet).
    /// 4. Primary relay as final fallback.
    pub fn select_relay_for_peer(
        &self,
        peer_relays: &[SocketAddr],
        carrying_traffic: bool,
        now: Instant,
    ) -> Option<SocketAddr> {
        if !peer_relays.is_empty() {
            if let Some(slot) = self
                .slots
                .iter()
                .find(|s| peer_relays.contains(&s.addr) && s.is_healthy(carrying_traffic, now))
            {
                return Some(slot.addr);
            }
            if let Some(slot) = self.slots.iter().find(|s| peer_relays.contains(&s.addr)) {
                return Some(slot.addr);
            }
        }
        self.slots
            .iter()
            .find(|s| s.is_healthy(carrying_traffic, now))
            .or_else(|| self.slots.first())
            .map(|s| s.addr)
    }
}
