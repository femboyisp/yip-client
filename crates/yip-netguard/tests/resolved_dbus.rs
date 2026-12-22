//! Drives the systemd-resolved backend against an in-process fake
//! `org.freedesktop.resolve1.Manager` over a peer-to-peer D-Bus connection,
//! so the real zbus calls are checked without a bus daemon or resolved.

#![cfg(target_os = "linux")]

use std::sync::{Arc, Mutex};
use yip_netguard::dns::resolved::{self, plan_apply, plan_revert, AF_INET, AF_INET6};
use yip_netguard::dns::SplitDnsConfig;
use zbus::connection::Builder;
use zbus::{Connection, Guid};

#[derive(Clone, Default)]
struct FakeResolved {
    calls: Arc<Mutex<Vec<String>>>,
    old_systemd: bool,
}

impl FakeResolved {
    fn record(&self, s: String) {
        self.calls.lock().unwrap().push(s);
    }

    fn optional(&self, s: String) -> zbus::fdo::Result<()> {
        if self.old_systemd {
            return Err(zbus::fdo::Error::UnknownMethod(s));
        }
        self.record(s);
        Ok(())
    }
}

#[zbus::interface(name = "org.freedesktop.resolve1.Manager")]
impl FakeResolved {
    #[zbus(name = "SetLinkDNS")]
    fn set_link_dns(&self, ifindex: i32, addrs: Vec<(i32, Vec<u8>)>) {
        self.record(format!("SetLinkDNS {ifindex} {addrs:?}"));
    }

    #[zbus(name = "SetLinkDNSEx")]
    fn set_link_dns_ex(&self, ifindex: i32, addrs: Vec<(i32, Vec<u8>, u16, String)>) {
        self.record(format!("SetLinkDNSEx {ifindex} {addrs:?}"));
    }

    #[zbus(name = "SetLinkDomains")]
    fn set_link_domains(&self, ifindex: i32, domains: Vec<(String, bool)>) {
        self.record(format!("SetLinkDomains {ifindex} {domains:?}"));
    }

    #[zbus(name = "SetLinkDefaultRoute")]
    fn set_link_default_route(&self, ifindex: i32, enable: bool) -> zbus::fdo::Result<()> {
        self.optional(format!("SetLinkDefaultRoute {ifindex} {enable}"))
    }

    #[zbus(name = "SetLinkDNSSEC")]
    fn set_link_dnssec(&self, ifindex: i32, mode: String) -> zbus::fdo::Result<()> {
        self.optional(format!("SetLinkDNSSEC {ifindex} {mode}"))
    }

    #[zbus(name = "SetLinkDNSOverTLS")]
    fn set_link_dns_over_tls(&self, ifindex: i32, mode: String) -> zbus::fdo::Result<()> {
        self.optional(format!("SetLinkDNSOverTLS {ifindex} {mode}"))
    }

    #[zbus(name = "RevertLink")]
    fn revert_link(&self, ifindex: i32) {
        self.record(format!("RevertLink {ifindex}"));
    }
}

async fn connect(fake: FakeResolved, path: &str) -> (Connection, Connection) {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let server = Builder::unix_stream(a)
        .server(Guid::generate())
        .p2p()
        .serve_at(path, fake)
        .build();
    let client = Builder::unix_stream(b).p2p().build();
    tokio::try_join!(server, client).unwrap()
}

fn cfg(server: &str, route_all: bool) -> SplitDnsConfig {
    SplitDnsConfig {
        link: "yip0".into(),
        servers: vec![server.parse().unwrap()],
        domains: vec!["home.yip".into()],
        route_all,
    }
    .validated()
    .unwrap()
}

#[tokio::test]
async fn apply_and_revert_reach_resolved() {
    let fake = FakeResolved::default();
    let calls = fake.calls.clone();
    let (_server, client) = connect(fake, resolved::PATH).await;

    let warnings = resolved::run_plan(&client, &plan_apply(4, &cfg("10.7.0.53:53", false)))
        .await
        .unwrap();
    assert!(warnings.is_empty());
    resolved::run_plan(&client, &plan_revert(4)).await.unwrap();

    let got = calls.lock().unwrap().clone();
    assert_eq!(
        got,
        vec![
            format!("SetLinkDNS 4 [({AF_INET}, [10, 7, 0, 53])]"),
            "SetLinkDomains 4 [(\"home.yip\", true)]".to_string(),
            "SetLinkDefaultRoute 4 false".to_string(),
            "SetLinkDNSSEC 4 no".to_string(),
            "SetLinkDNSOverTLS 4 no".to_string(),
            "RevertLink 4".to_string(),
        ]
    );
}

#[tokio::test]
async fn non_53_port_uses_dns_ex_and_route_all_sets_root_domain() {
    let fake = FakeResolved::default();
    let calls = fake.calls.clone();
    let (_server, client) = connect(fake, resolved::PATH).await;

    resolved::run_plan(&client, &plan_apply(2, &cfg("[::1]:5353", true)))
        .await
        .unwrap();
    let got = calls.lock().unwrap().clone();
    assert_eq!(
        got[0],
        format!(
            "SetLinkDNSEx 2 [({AF_INET6}, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 5353, \"\")]"
        )
    );
    assert_eq!(
        got[1],
        "SetLinkDomains 2 [(\"home.yip\", true), (\".\", true)]"
    );
    assert_eq!(got[2], "SetLinkDefaultRoute 2 true");
}

#[tokio::test]
async fn old_systemd_without_optional_methods_still_applies() {
    let fake = FakeResolved {
        old_systemd: true,
        ..Default::default()
    };
    let calls = fake.calls.clone();
    let (_server, client) = connect(fake, resolved::PATH).await;

    let warnings = resolved::run_plan(&client, &plan_apply(4, &cfg("10.7.0.53:53", false)))
        .await
        .unwrap();
    assert_eq!(warnings.len(), 3, "{warnings:?}");
    assert!(warnings[0].starts_with("SetLinkDefaultRoute"));
    assert_eq!(calls.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn required_call_failure_is_an_error() {
    // Nothing is served at resolved's path, so every call fails with
    // UnknownObject.
    let (_server, client) = connect(FakeResolved::default(), "/elsewhere").await;
    let err = resolved::run_plan(&client, &plan_revert(1))
        .await
        .unwrap_err();
    assert!(err.to_string().starts_with("D-Bus:"), "{err}");
    // Without a bus, NameHasOwner fails too, which reads as "not available".
    assert!(!resolved::available(&client).await);
}

#[tokio::test]
async fn strict_mode_requires_default_route_and_reverts_on_failure() {
    let fake = FakeResolved {
        old_systemd: true,
        ..Default::default()
    };
    let calls = fake.calls.clone();
    let (_server, client) = connect(fake, resolved::PATH).await;

    let err = resolved::run_plan_with(&client, &plan_apply(4, &cfg("10.7.0.53:53", false)), true)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("SetLinkDefaultRoute") || err.to_string().contains("D-Bus"),
        "{err}"
    );
    let got = calls.lock().unwrap().clone();
    assert_eq!(
        got.last().map(String::as_str),
        Some("RevertLink 4"),
        "half-applied link is reverted: {got:?}"
    );
}
