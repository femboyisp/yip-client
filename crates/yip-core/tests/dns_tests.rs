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
    assert!(config.records.is_empty(), "no sample records");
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
    // No sample records by default.
    assert!(MagicDnsConfig::default().records.is_empty());

    let mut config = MagicDnsConfig::default();
    for (name, value) in [
        ("gateway.yip", "fd00:7969:70::1"),
        ("derp.yip", "fd00:7969:70::ff"),
    ] {
        config.records.push(DnsRecord {
            name: name.to_string(),
            record_type: "AAAA".to_string(),
            value: value.to_string(),
            ttl_secs: 300,
        });
    }
    let peers = vec![];

    let res = config.resolve_query("gateway.yip", &peers);
    assert_eq!(res.query, "gateway.yip");
    assert_eq!(res.resolved_ips, vec!["fd00:7969:70::1"]);
    assert_eq!(res.resolver_type, "MagicDNS Static Record");
    assert!(!res.dnssec_authenticated, "nothing validates DNSSEC");
    assert_eq!(res.authority, "local-authority:yip");
    assert_eq!(res.latency_ms, None, "no query was timed");

    let res_derp = config.resolve_query("derp.yip.", &peers);
    assert_eq!(res_derp.resolved_ips, vec!["fd00:7969:70::ff"]);
}

#[test]
fn test_magic_dns_resolve_mesh_peer() {
    let config = MagicDnsConfig::default();
    let peers = vec![PeerInfo {
        name: "core-node-1".to_string(),
        ip: "fd00:yip:4f9a::42".to_string(),
        rtt_ms: Some(4.2),
        rx_bytes: Some(2000),
        tx_bytes: Some(1000),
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
    // The peer's measured RTT, or none when yipd has not measured one.
    assert_eq!(res2.latency_ms, Some(4.2));
    let unmeasured = vec![PeerInfo {
        rtt_ms: None,
        ..peers[0].clone()
    }];
    assert_eq!(
        config.resolve_query("core-node-1", &unmeasured).latency_ms,
        None
    );
}

#[test]
fn test_magic_dns_names_outside_the_mesh_get_no_made_up_answer() {
    let mut config = MagicDnsConfig::default();
    let peers = vec![];

    // Whatever the provider, a name outside the mesh gets no address, no
    // timing and no provider claim: the system's DNS answers it.
    for provider in [
        DohProvider::Cloudflare,
        DohProvider::Quad9,
        DohProvider::Mullvad,
        DohProvider::Custom("https://custom.dns/query".to_string()),
    ] {
        config.doh_provider = provider;
        for name in ["example.com", "quad9.net", "ipv6.test", "any.domain.com"] {
            let res = config.resolve_query(name, &peers);
            assert!(
                res.resolved_ips.is_empty(),
                "{name}: {:?}",
                res.resolved_ips
            );
            assert_eq!(res.resolver_type, yip_core::dns::NOT_IN_MESH);
            assert_eq!(res.latency_ms, None);
            assert!(!res.dnssec_authenticated);
            assert_eq!(res.authority, "system-dns");
        }
    }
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

#[test]
fn old_sample_records_are_dropped_when_a_saved_profile_is_read() {
    let saved = serde_json::json!({
        "records": [
            { "name": "gateway.yip", "record_type": "AAAA", "value": "fd00:yip:4f9a::1", "ttl_secs": 300 },
            { "name": "derp.yip", "record_type": "AAAA", "value": "fd00:yip:4f9a::ff", "ttl_secs": 300 },
            { "name": "gateway.yip", "record_type": "AAAA", "value": "fd00:7969:70::1", "ttl_secs": 60 },
            { "name": "nas.yip", "record_type": "AAAA", "value": "fd00:7969:70::8", "ttl_secs": 60 }
        ]
    });
    let config: MagicDnsConfig = serde_json::from_value(saved).unwrap();
    let kept: Vec<(&str, &str)> = config
        .records
        .iter()
        .map(|r| (r.name.as_str(), r.value.as_str()))
        .collect();
    // The user's own gateway.yip (another address) and nas.yip stay.
    assert_eq!(
        kept,
        vec![
            ("gateway.yip", "fd00:7969:70::1"),
            ("nas.yip", "fd00:7969:70::8")
        ]
    );
    assert!(config
        .resolve_query("derp.yip", &[])
        .resolved_ips
        .is_empty());
}
