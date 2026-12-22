//! systemd-resolved backend over D-Bus (`org.freedesktop.resolve1.Manager`).
//!
//! Apply sends, for the tunnel's ifindex:
//! * `SetLinkDNS(i a(iay))` with the mesh server(s), or `SetLinkDNSEx(i a(iayqs))`
//!   when a server is not on port 53 (systemd 246 or later);
//! * `SetLinkDomains(i a(sb))` with each mesh domain as a routing-only domain
//!   (`~home.yip`), plus `.` in `route_all` mode (`~.`);
//! * `SetLinkDefaultRoute(i b)`: false for split DNS, so names outside the
//!   routing domains never go to the mesh server; true for `route_all`;
//! * `SetLinkDNSSEC(i s)` and `SetLinkDNSOverTLS(i s)` set to `"no"` on this
//!   link only: the `.yip` zone is unsigned and the stub speaks plain DNS,
//!   so a global DNSSEC or DoT policy would otherwise break mesh names.
//!
//! Revert is a single `RevertLink(i)`. resolved also drops link settings
//! by itself when the interface disappears.
//!
//! The calls need root or the polkit action
//! `org.freedesktop.resolve1.set-dns-servers` (and friends).

use super::SplitDnsConfig;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// resolved's bus name.
pub const DESTINATION: &str = "org.freedesktop.resolve1";
/// resolved's manager object.
pub const PATH: &str = "/org/freedesktop/resolve1";
/// resolved's manager interface.
pub const INTERFACE: &str = "org.freedesktop.resolve1.Manager";

/// `AF_INET`.
pub const AF_INET: i32 = 2;
/// `AF_INET6`.
pub const AF_INET6: i32 = 10;

/// One resolved method call, with its arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Call {
    /// `SetLinkDNS(ifindex, [(family, address)])`.
    SetLinkDns {
        /// Interface index.
        ifindex: i32,
        /// `(family, address bytes)` pairs.
        servers: Vec<(i32, Vec<u8>)>,
    },
    /// `SetLinkDNSEx(ifindex, [(family, address, port, server_name)])`.
    SetLinkDnsEx {
        /// Interface index.
        ifindex: i32,
        /// `(family, address bytes, port, TLS server name)` tuples.
        servers: Vec<(i32, Vec<u8>, u16, String)>,
    },
    /// `SetLinkDomains(ifindex, [(domain, routing_only)])`.
    SetLinkDomains {
        /// Interface index.
        ifindex: i32,
        /// `(domain, routing_only)` pairs; `"."` is the root.
        domains: Vec<(String, bool)>,
    },
    /// `SetLinkDefaultRoute(ifindex, enable)`.
    SetLinkDefaultRoute {
        /// Interface index.
        ifindex: i32,
        /// Whether this link's servers take names outside its routing domains.
        enable: bool,
    },
    /// `SetLinkDNSSEC(ifindex, mode)`.
    SetLinkDnssec {
        /// Interface index.
        ifindex: i32,
        /// `yes`, `no`, `allow-downgrade` or empty for the global default.
        mode: String,
    },
    /// `SetLinkDNSOverTLS(ifindex, mode)`.
    SetLinkDnsOverTls {
        /// Interface index.
        ifindex: i32,
        /// `yes`, `no`, `opportunistic` or empty for the global default.
        mode: String,
    },
    /// `RevertLink(ifindex)`.
    RevertLink {
        /// Interface index.
        ifindex: i32,
    },
}

impl Call {
    /// The D-Bus member name.
    pub fn method(&self) -> &'static str {
        match self {
            Self::SetLinkDns { .. } => "SetLinkDNS",
            Self::SetLinkDnsEx { .. } => "SetLinkDNSEx",
            Self::SetLinkDomains { .. } => "SetLinkDomains",
            Self::SetLinkDefaultRoute { .. } => "SetLinkDefaultRoute",
            Self::SetLinkDnssec { .. } => "SetLinkDNSSEC",
            Self::SetLinkDnsOverTls { .. } => "SetLinkDNSOverTLS",
            Self::RevertLink { .. } => "RevertLink",
        }
    }

    /// The D-Bus body signature.
    pub fn signature(&self) -> &'static str {
        match self {
            Self::SetLinkDns { .. } => "ia(iay)",
            Self::SetLinkDnsEx { .. } => "ia(iayqs)",
            Self::SetLinkDomains { .. } => "ia(sb)",
            Self::SetLinkDefaultRoute { .. } => "ib",
            Self::SetLinkDnssec { .. } | Self::SetLinkDnsOverTls { .. } => "is",
            Self::RevertLink { .. } => "i",
        }
    }

    /// The interface index the call changes.
    pub fn ifindex(&self) -> Option<i32> {
        match self {
            Self::SetLinkDns { ifindex, .. }
            | Self::SetLinkDnsEx { ifindex, .. }
            | Self::SetLinkDomains { ifindex, .. }
            | Self::SetLinkDefaultRoute { ifindex, .. }
            | Self::SetLinkDnssec { ifindex, .. }
            | Self::SetLinkDnsOverTls { ifindex, .. } => Some(*ifindex),
            Self::RevertLink { .. } => None,
        }
    }

    /// Whether a failure of this call must fail the whole apply. The
    /// optional calls are missing on older systemd versions.
    pub fn required(&self) -> bool {
        matches!(
            self,
            Self::SetLinkDns { .. }
                | Self::SetLinkDnsEx { .. }
                | Self::SetLinkDomains { .. }
                | Self::RevertLink { .. }
        )
    }
}

fn family_and_bytes(ip: IpAddr) -> (i32, Vec<u8>) {
    match ip {
        IpAddr::V4(v4) => (AF_INET, v4.octets().to_vec()),
        IpAddr::V6(v6) => (AF_INET6, v6.octets().to_vec()),
    }
}

/// The calls that apply `cfg` (validated) to the link with `ifindex`.
pub fn plan_apply(ifindex: i32, cfg: &SplitDnsConfig) -> Vec<Call> {
    let needs_ex = cfg.servers.iter().any(|s| s.port() != super::DNS_PORT);
    let dns = if needs_ex {
        Call::SetLinkDnsEx {
            ifindex,
            servers: cfg
                .servers
                .iter()
                .map(|s| {
                    let (fam, bytes) = family_and_bytes(s.ip());
                    (fam, bytes, s.port(), String::new())
                })
                .collect(),
        }
    } else {
        Call::SetLinkDns {
            ifindex,
            servers: cfg
                .servers
                .iter()
                .map(|s| family_and_bytes(s.ip()))
                .collect(),
        }
    };
    let mut domains: Vec<(String, bool)> = cfg.domains.iter().map(|d| (d.clone(), true)).collect();
    if cfg.route_all {
        domains.push((".".into(), true));
    }
    vec![
        dns,
        Call::SetLinkDomains { ifindex, domains },
        Call::SetLinkDefaultRoute {
            ifindex,
            enable: cfg.route_all,
        },
        Call::SetLinkDnssec {
            ifindex,
            mode: "no".into(),
        },
        Call::SetLinkDnsOverTls {
            ifindex,
            mode: "no".into(),
        },
    ]
}

/// The calls that undo [`plan_apply`].
pub fn plan_revert(ifindex: i32) -> Vec<Call> {
    vec![Call::RevertLink { ifindex }]
}

#[cfg(target_os = "linux")]
pub use bus::*;

#[cfg(target_os = "linux")]
mod bus {
    use super::*;
    use crate::{NetguardError, Result};
    use zbus::message::Message;
    use zbus::Connection;

    /// Runs `$body` with `$m` bound to the method name and `$b` to a
    /// reference to the typed message body of `$call`.
    macro_rules! with_body {
        ($call:expr, |$m:ident, $b:ident| $body:expr) => {{
            let $m = $call.method();
            match $call {
                Call::SetLinkDns { ifindex, servers } => {
                    let $b = &(*ifindex, servers.clone());
                    $body
                }
                Call::SetLinkDnsEx { ifindex, servers } => {
                    let $b = &(*ifindex, servers.clone());
                    $body
                }
                Call::SetLinkDomains { ifindex, domains } => {
                    let $b = &(*ifindex, domains.clone());
                    $body
                }
                Call::SetLinkDefaultRoute { ifindex, enable } => {
                    let $b = &(*ifindex, *enable);
                    $body
                }
                Call::SetLinkDnssec { ifindex, mode }
                | Call::SetLinkDnsOverTls { ifindex, mode } => {
                    let $b = &(*ifindex, mode.clone());
                    $body
                }
                Call::RevertLink { ifindex } => {
                    let $b = &(*ifindex,);
                    $body
                }
            }
        }};
    }

    fn dbus_err(e: zbus::Error) -> NetguardError {
        NetguardError::DBus(e.to_string())
    }

    /// Builds the D-Bus method-call message for `call`.
    pub fn to_message(call: &Call) -> Result<Message> {
        with_body!(call, |m, b| {
            Message::method_call(PATH, m)
                .destination(DESTINATION)
                .interface(INTERFACE)
                .build(b)
                .map_err(dbus_err)
        })
    }

    /// How long to wait for resolved to answer one call.
    pub const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    /// Sends `call` on `conn` and waits (at most [`CALL_TIMEOUT`]) for the reply.
    pub async fn invoke(conn: &Connection, call: &Call) -> Result<()> {
        with_body!(call, |m, b| {
            let reply = tokio::time::timeout(
                CALL_TIMEOUT,
                conn.call_method(Some(DESTINATION), PATH, Some(INTERFACE), m, b),
            )
            .await
            .map_err(|_| NetguardError::DBus(format!("{m}: no reply within {CALL_TIMEOUT:?}")))?;
            reply.map(|_| ()).map_err(dbus_err)
        })
    }

    /// Runs `calls` in order. A failed required call stops and fails; a
    /// failed optional call is reported in the returned warnings.
    pub async fn run_plan(conn: &Connection, calls: &[Call]) -> Result<Vec<String>> {
        run_plan_with(conn, calls, false).await
    }

    /// Like [`run_plan`]. With `strict` (restricted callers),
    /// `SetLinkDefaultRoute` is required too: without it the mesh server
    /// could take every name. If any required call fails after the link was
    /// changed, the link is reverted so nothing is left half-applied.
    pub async fn run_plan_with(
        conn: &Connection,
        calls: &[Call],
        strict: bool,
    ) -> Result<Vec<String>> {
        let mut warnings = Vec::new();
        let mut touched: Option<i32> = None;
        for call in calls {
            let required =
                call.required() || (strict && matches!(call, Call::SetLinkDefaultRoute { .. }));
            match invoke(conn, call).await {
                Ok(()) => {
                    if let Some(idx) = call.ifindex() {
                        touched = Some(idx);
                    }
                }
                Err(e) if required => {
                    if let Some(idx) = touched {
                        if !matches!(call, Call::RevertLink { .. }) {
                            let _ = invoke(conn, &Call::RevertLink { ifindex: idx }).await;
                        }
                    }
                    return Err(e);
                }
                Err(e) => warnings.push(format!("{}: {e}", call.method())),
            }
        }
        Ok(warnings)
    }

    /// Whether resolved currently owns its bus name on `conn`.
    pub async fn available(conn: &Connection) -> bool {
        let reply = tokio::time::timeout(
            CALL_TIMEOUT,
            conn.call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "NameHasOwner",
                &(DESTINATION,),
            ),
        )
        .await;
        match reply {
            Ok(Ok(msg)) => msg.body().deserialize::<bool>().unwrap_or(false),
            _ => false,
        }
    }

    /// Connects to the system bus.
    pub async fn system_bus() -> Result<Connection> {
        Connection::system().await.map_err(dbus_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(servers: &[&str], route_all: bool) -> SplitDnsConfig {
        SplitDnsConfig {
            link: "yip0".into(),
            servers: servers.iter().map(|s| s.parse().unwrap()).collect(),
            domains: vec!["home.yip".into(), "lab.yip".into()],
            route_all,
        }
    }

    #[test]
    fn plan_split_dns_port_53() {
        let plan = plan_apply(7, &cfg(&["[fd00::53]:53", "10.7.0.1:53"], false));
        let mut v6 = vec![0u8; 16];
        v6[0] = 0xfd;
        v6[15] = 0x53;
        assert_eq!(
            plan[0],
            Call::SetLinkDns {
                ifindex: 7,
                servers: vec![(AF_INET6, v6), (AF_INET, vec![10, 7, 0, 1])],
            }
        );
        assert_eq!(
            plan[1],
            Call::SetLinkDomains {
                ifindex: 7,
                domains: vec![("home.yip".into(), true), ("lab.yip".into(), true)],
            }
        );
        assert_eq!(
            plan[2],
            Call::SetLinkDefaultRoute {
                ifindex: 7,
                enable: false
            }
        );
        let methods: Vec<&str> = plan.iter().map(Call::method).collect();
        assert_eq!(
            methods,
            vec![
                "SetLinkDNS",
                "SetLinkDomains",
                "SetLinkDefaultRoute",
                "SetLinkDNSSEC",
                "SetLinkDNSOverTLS"
            ]
        );
        assert!(plan[0].required() && plan[1].required());
        assert!(!plan[2].required() && !plan[3].required() && !plan[4].required());
    }

    #[test]
    fn plan_uses_dns_ex_for_other_ports_and_route_all() {
        let plan = plan_apply(3, &cfg(&["[::1]:5353"], true));
        let mut lo = vec![0u8; 16];
        lo[15] = 1;
        assert_eq!(
            plan[0],
            Call::SetLinkDnsEx {
                ifindex: 3,
                servers: vec![(AF_INET6, lo, 5353, String::new())],
            }
        );
        assert_eq!(plan[0].signature(), "ia(iayqs)");
        match &plan[1] {
            Call::SetLinkDomains { domains, .. } => {
                assert_eq!(domains.last().unwrap(), &(".".to_string(), true));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            plan[2],
            Call::SetLinkDefaultRoute {
                ifindex: 3,
                enable: true
            }
        );
    }

    #[test]
    fn revert_plan() {
        let plan = plan_revert(9);
        assert_eq!(plan, vec![Call::RevertLink { ifindex: 9 }]);
        assert_eq!(plan[0].method(), "RevertLink");
        assert_eq!(plan[0].signature(), "i");
        assert!(plan[0].required());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn messages_have_resolved_headers_and_signatures() {
        let mut calls = plan_apply(5, &cfg(&["10.7.0.1:53"], false));
        calls.extend(plan_apply(5, &cfg(&["10.7.0.1:5300"], true)));
        calls.extend(plan_revert(5));
        for call in &calls {
            let msg = to_message(call).unwrap();
            let h = msg.header();
            assert_eq!(h.path().unwrap().as_str(), PATH);
            assert_eq!(h.interface().unwrap().as_str(), INTERFACE);
            assert_eq!(h.destination().unwrap().as_str(), DESTINATION);
            assert_eq!(h.member().unwrap().as_str(), call.method());
            // The header carries the wire signature: the body's top-level
            // struct flattened into its fields.
            assert_eq!(
                h.signature().to_string_no_parens(),
                call.signature(),
                "{}",
                call.method()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn message_bodies_deserialize_back() {
        let call = &plan_apply(5, &cfg(&["10.7.0.1:53"], false))[0];
        let msg = to_message(call).unwrap();
        let (idx, servers): (i32, Vec<(i32, Vec<u8>)>) = msg.body().deserialize().unwrap();
        assert_eq!(idx, 5);
        assert_eq!(servers, vec![(AF_INET, vec![10, 7, 0, 1])]);

        let call = &plan_apply(5, &cfg(&["10.7.0.1:53"], true))[1];
        let msg = to_message(call).unwrap();
        let (_, domains): (i32, Vec<(String, bool)>) = msg.body().deserialize().unwrap();
        assert_eq!(
            domains,
            vec![
                ("home.yip".to_string(), true),
                ("lab.yip".to_string(), true),
                (".".to_string(), true)
            ]
        );
    }
}
