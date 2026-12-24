use yip_core::dns::{DnsProtocol, DnsRecord, DohProvider, MagicDnsConfig};
use yip_core::ipc::PeerInfo;
use yip_core::profile::{Profile, ProfileStore, RouteMode};

#[test]
fn test_dns_protocol_and_doh_provider_attributes() {
    assert_eq!(DnsProtocol::DoH.default_port(), 443);
    assert_eq!(DnsProtocol::DoT.default_port(), 853);
    assert_eq!(DnsProtocol::PlainUdp.default_port(), 53);

    assert_eq!(DnsProtocol::DoH.as_str(), "DNS-over-HTTPS (DoH)");
    assert_eq!(DnsProtocol::DoT.as_str(), "DNS-over-TLS (DoT)");
    assert_eq!(DnsProtocol::PlainUdp.as_str(), "Plain UDP (Legacy)");

    assert_eq!(
        DohProvider::Cloudflare.endpoint_url(),
        "https://cloudflare-dns.com/dns-query"
    );
    assert_eq!(DohProvider::Cloudflare.display_name(), "Cloudflare DoH");

    assert_eq!(
        DohProvider::Quad9.endpoint_url(),
        "https://dns.quad9.net/dns-query"
    );
    assert_eq!(
        DohProvider::Quad9.display_name(),
        "Quad9 DoH (Malware Blocking)"
    );

    assert_eq!(
        DohProvider::Mullvad.endpoint_url(),
        "https://dns.mullvad.net/dns-query"
    );
    assert_eq!(
        DohProvider::Mullvad.display_name(),
        "Mullvad DoH (Ad/Tracker Blocker)"
    );

    let custom = DohProvider::Custom("https://my-dns.internal/query".to_string());
    assert_eq!(custom.endpoint_url(), "https://my-dns.internal/query");
    assert_eq!(custom.display_name(), "Custom DoH Endpoint");
}

#[test]
fn test_magic_dns_config_default_and_validation() {
    let config = MagicDnsConfig::default();
    assert!(config.enabled);
    assert_eq!(config.magic_domain, "yip");
    assert_eq!(config.upstreams.len(), 2);
    assert_eq!(config.records.len(), 2);
    assert!(config.route_all_dns);
    assert!(config.validate().is_ok());
}

#[test]
fn test_magic_dns_validation_failures() {
    let config = MagicDnsConfig {
        magic_domain: "   ".to_string(),
        ..Default::default()
    };
    assert!(config.validate().is_err());

    let mut config2 = MagicDnsConfig::default();
    config2.upstreams[0].server = "".to_string();
    assert!(config2.validate().is_err());

    let mut config3 = MagicDnsConfig::default();
    config3.upstreams[0].port = 0;
    assert!(config3.validate().is_err());

    let mut config4 = MagicDnsConfig::default();
    config4.records.push(DnsRecord {
        name: "".to_string(),
        record_type: "A".to_string(),
        value: "1.2.3.4".to_string(),
        ttl_secs: 60,
    });
    assert!(config4.validate().is_err());

    let mut config5 = MagicDnsConfig::default();
    config5.records.push(DnsRecord {
        name: "test.yip".to_string(),
        record_type: "A".to_string(),
        value: "   ".to_string(),
        ttl_secs: 60,
    });
    assert!(config5.validate().is_err());
}

#[test]
fn test_magic_dns_resolve_static_records() {
    let config = MagicDnsConfig::default();
    let peers = vec![];

    let res = config.resolve_query("gateway.yip", &peers);
    assert_eq!(res.query, "gateway.yip");
    assert_eq!(res.resolved_ips, vec!["fd00:yip:4f9a::1"]);
    assert_eq!(res.resolver_type, "MagicDNS Static Record");
    assert!(!res.dnssec_authenticated, "nothing validates DNSSEC");
    assert_eq!(res.authority, "local-authority:yip");

    let res_derp = config.resolve_query("derp.yip.", &peers);
    assert_eq!(res_derp.resolved_ips, vec!["fd00:yip:4f9a::ff"]);
}

#[test]
fn test_magic_dns_resolve_mesh_peer() {
    let config = MagicDnsConfig::default();
    let peers = vec![PeerInfo {
        name: "core-node-1".to_string(),
        ip: "fd00:yip:4f9a::42".to_string(),
        rtt_ms: 4.2,
        rx_bytes: 2000,
        tx_bytes: 1000,
        direct: true,
        kem_algo: "ML-KEM-768".to_string(),
        pqc_hybrid: true,
        ..Default::default()
    }];

    // Resolve by mesh name with .yip suffix
    let res = config.resolve_query("core-node-1.yip", &peers);
    assert_eq!(res.resolved_ips, vec!["fd00:yip:4f9a::42"]);
    assert_eq!(res.resolver_type, "MagicDNS Peer Direct");
    assert!(res.authority.contains("core-node-1"));

    // Resolve by plain node name
    let res2 = config.resolve_query("core-node-1", &peers);
    assert_eq!(res2.resolved_ips, vec!["fd00:yip:4f9a::42"]);
}

#[test]
fn test_magic_dns_resolve_upstream_fallback() {
    let mut config = MagicDnsConfig::default();
    let peers = vec![];

    // Cloudflare fallback
    let res = config.resolve_query("example.com", &peers);
    assert_eq!(res.resolved_ips, vec!["93.184.216.34"]);
    assert_eq!(res.resolver_type, "Cloudflare 1.1.1.1 (DoH)");

    // Quad9 fallback
    config.doh_provider = DohProvider::Quad9;
    let res2 = config.resolve_query("quad9.net", &peers);
    assert_eq!(res2.resolved_ips, vec!["216.21.3.9"]);
    assert_eq!(res2.resolver_type, "Quad9 9.9.9.9 (DoH / DNSSEC)");

    // Mullvad fallback
    config.doh_provider = DohProvider::Mullvad;
    let res3 = config.resolve_query("ipv6.test", &peers);
    assert_eq!(res3.resolved_ips, vec!["2606:4700:4700::1111"]);
    assert_eq!(res3.resolver_type, "Mullvad AdBlock (DoH)");

    // Custom fallback
    config.doh_provider = DohProvider::Custom("https://custom.dns/query".to_string());
    let res4 = config.resolve_query("any.domain.com", &peers);
    assert_eq!(res4.resolved_ips, vec!["104.21.48.91"]);
    assert_eq!(res4.resolver_type, "Custom DoH Resolver");
}

#[test]
fn test_profile_store_update_magic_dns_config() {
    let temp_dir = tempfile::tempdir().unwrap();
    let file_path = temp_dir.path().join("profiles.json");
    let mut store = ProfileStore::new(file_path);

    let profile = Profile::new(
        "dns-test-net".to_string(),
        "mesh-dns-1".to_string(),
        RouteMode::MeshOnly,
    );
    let profile_id = profile.id.clone();
    store.add(profile).unwrap();

    let new_dns = MagicDnsConfig {
        magic_domain: "mesh.zone".to_string(),
        doh_provider: DohProvider::Quad9,
        ..Default::default()
    };

    let updated = store
        .update_magic_dns_config(&profile_id, new_dns.clone())
        .unwrap();
    assert_eq!(
        updated.magic_dns.as_ref().unwrap().magic_domain,
        "mesh.zone"
    );
    assert_eq!(
        updated.magic_dns.as_ref().unwrap().doh_provider,
        DohProvider::Quad9
    );

    // Profile not found error
    assert!(store
        .update_magic_dns_config("nonexistent-id", new_dns)
        .is_err());
}
