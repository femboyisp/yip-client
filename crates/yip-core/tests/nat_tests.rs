use yip_core::nat::{
    classify_nat_from_heuristics, IceCandidateType, NatTraversalReport, NatType,
    PortMappingProtocol, PortMappingStatus,
};

#[test]
fn test_nat_type_attributes_and_descriptions() {
    assert!(NatType::DirectPublic.is_direct_p2p_friendly());
    assert!(NatType::FullCone.is_direct_p2p_friendly());
    assert!(NatType::RestrictedCone.is_direct_p2p_friendly());
    assert!(NatType::PortRestricted.is_direct_p2p_friendly());
    assert!(!NatType::Symmetric.is_direct_p2p_friendly());

    // Relay necessity
    assert!(NatType::Symmetric.requires_relay_with(NatType::Symmetric));
    assert!(NatType::Symmetric.requires_relay_with(NatType::PortRestricted));
    assert!(NatType::PortRestricted.requires_relay_with(NatType::Symmetric));
    assert!(!NatType::FullCone.requires_relay_with(NatType::Symmetric));
    assert!(!NatType::DirectPublic.requires_relay_with(NatType::FullCone));

    // Descriptions
    assert!(NatType::DirectPublic
        .description()
        .contains("DIRECT PUBLIC"));
    assert!(NatType::FullCone.description().contains("FULL CONE"));
    assert!(NatType::RestrictedCone.description().contains("RESTRICTED"));
    assert!(NatType::PortRestricted
        .description()
        .contains("PORT RESTRICTED"));
    assert!(NatType::Symmetric.description().contains("SYMMETRIC"));
}

#[test]
fn test_port_mapping_protocol_and_status() {
    assert_eq!(PortMappingProtocol::None.as_str(), "NONE");
    assert_eq!(PortMappingProtocol::Upnp.as_str(), "UPnP-IGD");
    assert_eq!(PortMappingProtocol::NatPmp.as_str(), "NAT-PMP");
    assert_eq!(PortMappingProtocol::Pcp.as_str(), "PCP");

    let def_status = PortMappingStatus::default();
    assert_eq!(def_status.protocol, PortMappingProtocol::None);
    assert!(!def_status.active);
    assert_eq!(def_status.internal_port, 51820);
    assert_eq!(def_status.external_port, None);
}

#[test]
fn test_ice_candidate_types_and_preferences() {
    assert_eq!(IceCandidateType::Host.as_str(), "HOST");
    assert_eq!(IceCandidateType::Srflx.as_str(), "SRFLX (STUN)");
    assert_eq!(IceCandidateType::Prflx.as_str(), "PRFLX (PEER)");
    assert_eq!(IceCandidateType::Relay.as_str(), "RELAY (DERP)");

    assert!(IceCandidateType::Host.base_preference() > IceCandidateType::Prflx.base_preference());
    assert!(IceCandidateType::Prflx.base_preference() > IceCandidateType::Srflx.base_preference());
    assert!(IceCandidateType::Srflx.base_preference() > IceCandidateType::Relay.base_preference());
}

#[test]
fn test_classify_nat_from_heuristics() {
    assert_eq!(
        classify_nat_from_heuristics(true, false, false, false),
        NatType::DirectPublic
    );
    assert_eq!(
        classify_nat_from_heuristics(false, true, false, false),
        NatType::Symmetric
    );
    assert_eq!(
        classify_nat_from_heuristics(false, false, false, true),
        NatType::PortRestricted
    );
    assert_eq!(
        classify_nat_from_heuristics(false, false, true, false),
        NatType::RestrictedCone
    );
    assert_eq!(
        classify_nat_from_heuristics(false, false, false, false),
        NatType::FullCone
    );
}

#[test]
fn test_nat_traversal_report_default_and_probe() {
    let report = NatTraversalReport::generate_default();
    assert_eq!(report.nat_type, NatType::FullCone);
    assert!(report.hairpinning);
    assert!(report.ipv6_direct);
    assert_eq!(report.port_mapping.protocol, PortMappingProtocol::Upnp);
    assert_eq!(report.candidates.len(), 4);
    assert!(report.candidates[0].selected);

    // Probe with Symmetric NAT override
    let sym_report = NatTraversalReport::probe_environment(
        Some("10.0.0.5:51820"),
        Some(NatType::Symmetric),
        5.0,
    );
    assert_eq!(sym_report.nat_type, NatType::Symmetric);
    assert!(!sym_report.hairpinning);
    assert!(!sym_report.port_mapping.active);
    assert_eq!(sym_report.local_endpoint, "10.0.0.5:51820");

    // The relay candidate should now be selected
    let relay_cand = sym_report
        .candidates
        .iter()
        .find(|c| c.candidate_type == IceCandidateType::Relay)
        .unwrap();
    assert!(relay_cand.selected);
    assert!(relay_cand.rtt_ms >= 33.0);

    // Sorting by priority
    let mut custom_report = report.clone();
    custom_report.candidates.reverse();
    assert_eq!(
        custom_report.candidates[0].candidate_type,
        IceCandidateType::Relay
    );
    custom_report.sort_candidates_by_priority();
    assert_eq!(
        custom_report.candidates[0].candidate_type,
        IceCandidateType::Host
    );

    // JSON serialization round-trip
    let json = serde_json::to_string(&report).unwrap();
    let deserialized: NatTraversalReport = serde_json::from_str(&json).unwrap();
    assert_eq!(report, deserialized);
}
