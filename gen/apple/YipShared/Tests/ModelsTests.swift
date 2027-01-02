import XCTest
@testable import YipShared

final class ModelsTests: XCTestCase {

    func testEditingAProfileKeepsItsKeys() {
        let stored = Profile(
            id: "p1", name: "Home", networkId: "net-1", overlayIp: "fd00::1/64", endpoint: "192.0.2.1:51820",
            caPublic: "01", cert: "02", roots: "03", localPrivate: "04", localPqSeed: "05",
            memberSignPrivate: "06", obfPsk: "07", controlUrl: "https://ctrl.example", controlTicket: "08",
            controlNodeId: "09", directoryNodeId: "10", relays: ["192.0.2.2:4444"]
        )
        var expected = stored
        expected.name = "Work"
        expected.networkId = "net-2"
        expected.overlayIp = "fd00::2/64"
        expected.endpoint = "192.0.2.3:1"
        expected.routeMode = .splitTunnel
        let edited = Profile.edited(
            stored, name: "Work", networkId: "net-2", overlayIp: "fd00::2/64",
            endpoint: "192.0.2.3:1", routeMode: .splitTunnel
        )
        XCTAssertEqual(edited, expected)
        XCTAssertFalse(Profile.edited(
            nil, name: "New", networkId: "net-3", overlayIp: "fd00::3/64", endpoint: "", routeMode: .meshOnly
        ).id.isEmpty)
    }

    func testProfileInitialization() {
        let profile = Profile(
            id: "prof-test-1",
            name: "Test Mesh",
            networkId: "net-test-1",
            overlayIp: "fd00:7969:70::100/64",
            endpoint: "192.0.2.1:443"
        )

        XCTAssertEqual(profile.id, "prof-test-1")
        XCTAssertEqual(profile.name, "Test Mesh")
        XCTAssertEqual(profile.networkId, "net-test-1")
        XCTAssertEqual(profile.overlayIp, "fd00:7969:70::100/64")
        XCTAssertEqual(profile.endpoint, "192.0.2.1:443")
    }

    func testConnectionStatusValues() {
        XCTAssertEqual(ConnectionStatus.disconnected.rawValue, "DISCONNECTED")
        XCTAssertEqual(ConnectionStatus.connecting.rawValue, "CONNECTING")
        XCTAssertEqual(ConnectionStatus.connected.rawValue, "CONNECTED")
        XCTAssertEqual(ConnectionStatus.allCases.count, 3)
    }

    func testPeerInfoInitialization() {
        let peer = PeerInfo(
            id: "peer-abc",
            endpoint: "198.51.100.5:443",
            rttMs: 14.2,
            handshakeSecsAgo: 3,
            pqKyberState: "ESTABLISHED",
            alias: "Desktop Gateway"
        )

        XCTAssertEqual(peer.id, "peer-abc")
        XCTAssertEqual(peer.endpoint, "198.51.100.5:443")
        XCTAssertEqual(peer.rttMs, 14.2)
        XCTAssertEqual(peer.handshakeSecsAgo, 3)
        XCTAssertEqual(peer.pqKyberState, "ESTABLISHED")
        XCTAssertEqual(peer.alias, "Desktop Gateway")
    }

    func testUnmeasuredPeerAndControllerNameAreMarked() {
        let peer = PeerInfo(
            id: "aabbccdd11223344", endpoint: "0.0.0.0:0", rttMs: nil, handshakeSecsAgo: 0,
            pqKyberState: "unknown", alias: "tokyo-1", nameUnverified: true, handshakeSeen: false
        )
        XCTAssertFalse(peer.rttMeasured)
        XCTAssertNil(formatRtt(peer.rttMs))
        // Measured below 1 ms: a reading, shown as "<1 ms".
        var lan = peer
        lan.rttMs = 0
        XCTAssertTrue(lan.rttMeasured)
        XCTAssertEqual(formatRtt(lan.rttMs), "<1 ms")
        XCTAssertEqual(formatRtt(0.4), "<1 ms")
        XCTAssertEqual(formatRtt(12.34), "12.3 ms")
        XCTAssertTrue(peer.nameUnverified)
        XCTAssertFalse(peer.handshakeSeen)
        // Defaults keep the old meaning for callers that pass none.
        let plain = PeerInfo(id: "x", endpoint: "e", rttMs: 9, handshakeSecsAgo: 1, pqKyberState: "s")
        XCTAssertTrue(plain.rttMeasured)
        XCTAssertFalse(plain.nameUnverified)
        XCTAssertTrue(plain.handshakeSeen)
    }

    func testDaitaModeProperties() {
        XCTAssertEqual(DaitaMode.allCases.count, 3)
        XCTAssertEqual(DaitaMode.off.rawValue, "Off")
        XCTAssertEqual(DaitaMode.conservative.rawValue, "Conservative")
        XCTAssertEqual(DaitaMode.aggressive.rawValue, "Aggressive")
        XCTAssertFalse(DaitaMode.conservative.description.isEmpty)
    }

    func testPacketStatsDefaultInitialization() {
        let stats = PacketStats()
        XCTAssertEqual(stats.rxPackets, 0)
        XCTAssertEqual(stats.replayDrops, 0)
    }

    func testNatProbeInfoDefaultInitialization() {
        // Nothing measured: unknown, not "Open Internet" and 0.0 ms.
        let probe = NatProbeInfo()
        XCTAssertNil(probe.stunType)
        XCTAssertFalse(probe.hasResult)
        XCTAssertEqual(probe.publicEndpoint, "")
        XCTAssertEqual(probe.localEndpoint, "")
        XCTAssertNil(probe.holePunchStatus)
        XCTAssertNil(probe.stunRttMs)
        XCTAssertTrue(NatProbeInfo(stunType: .symmetric).hasResult)
    }

    func testTelemetrySnapshotDefaultInitialization() {
        let snapshot = TelemetrySnapshot()
        XCTAssertEqual(snapshot.downHistory.count, 0)
        XCTAssertEqual(snapshot.upHistory.count, 0)
        XCTAssertEqual(snapshot.latencyHistory.count, 0)
        XCTAssertEqual(snapshot.packetStats.rxPackets, 0)
        XCTAssertNil(snapshot.natProbe.stunRttMs)
        XCTAssertFalse(snapshot.natProbe.hasResult)
    }

    func testFullTunnelIsHiddenAndFallsBackToMeshOnly() {
        XCTAssertFalse(RouteMode.exitNode.isAvailable)
        XCTAssertFalse(RouteMode.selectableCases.contains(.exitNode))
        XCTAssertEqual(RouteMode.exitNode.effective, .meshOnly)
        XCTAssertEqual(RouteMode.splitTunnel.effective, .splitTunnel)
        XCTAssertEqual(RouteMode.from("vpn"), .exitNode)
    }

    func testNetworkSettingsDefaultInitialization() {
        let settings = NetworkSettings()
        XCTAssertFalse(settings.splitTunneling)
        XCTAssertEqual(settings.routeMode, .meshOnly)
        XCTAssertEqual(settings.daitaMode, .conservative)
        XCTAssertFalse(settings.bypassLanSubnets.isEmpty)
    }

    func testAPeerStopsBeingOnlineOnceItGoesSilent() {
        func peer(_ secs: Int, seen: Bool = true) -> PeerInfo {
            PeerInfo(id: "p", endpoint: "e", rttMs: nil, handshakeSecsAgo: secs, pqKyberState: "s", handshakeSeen: seen)
        }
        XCTAssertEqual(countOnlinePeers([peer(onlineSecs), peer(onlineSecs + 1), peer(0, seen: false)]), 1)
        XCTAssertEqual(peer(59).lastHeard, "last heard 59s ago")
        XCTAssertEqual(peer(181).lastHeard, "last heard 3 min ago")
        XCTAssertEqual(peer(7200).lastHeard, "last heard 2 h ago")
        XCTAssertEqual(peer(0, seen: false).lastHeard, "no answer yet")

        XCTAssertNil(connectionNote(connected: true, peers: [peer(3)]))
        XCTAssertNil(connectionNote(connected: false, peers: []))
        XCTAssertEqual(connectionNote(connected: true, peers: [])?.hasSuffix("answered yet."), true)
        XCTAssertEqual(connectionNote(connected: true, peers: [peer(900)])?.hasSuffix("for a while."), true)
    }

    func testBlankDnsLeavesThePhonesOwn() {
        XCTAssertEqual(NetworkSettings().parsedDnsServers, [])
        XCTAssertEqual(NetworkSettings(dnsServers: " , ").parsedDnsServers, [])
        XCTAssertEqual(NetworkSettings(dnsServers: "9.9.9.9, 2620:fe::fe").parsedDnsServers, ["9.9.9.9", "2620:fe::fe"])
    }

    func testSignedMembershipFieldsRoundTripThroughQrAndCodable() throws {
        let json = """
        {
          "name": "Rooted Mesh",
          "network_id": "0123456789abcdef0123456789abcdef",
          "overlay_ipv6": "fd00:7969:70::9",
          "endpoint": "198.51.100.1:4444",
          "ca_public": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "cert": "deadbeef",
          "roots": "cafebabe",
          "member_sign_private": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          "obf_psk": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        }
        """
        let parsed = try QrParser.parse(json).get()
        let profile = parsed.toProfile()
        XCTAssertEqual(profile.caPublic, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        XCTAssertEqual(profile.cert, "deadbeef")
        XCTAssertEqual(profile.roots, "cafebabe")
        XCTAssertEqual(profile.memberSignPrivate, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        XCTAssertEqual(profile.obfPsk, "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")

        let encoded = try JSONEncoder().encode(profile)
        let decoded = try JSONDecoder().decode(Profile.self, from: encoded)
        XCTAssertEqual(decoded, profile)
    }

    func testYipmeshHostDetection() {
        XCTAssertTrue(YipmeshDirectory.isYipmeshHost("rendezvous.yipmesh.tech:443"))
        XCTAssertTrue(YipmeshDirectory.isYipmeshHost("yipmesh.tech"))
        XCTAssertTrue(YipmeshDirectory.isYipmeshHost("https://ctrl.yipmesh.tech/api"))
        XCTAssertTrue(YipmeshDirectory.isYipmeshHost(" Rendezvous.YIPMESH.tech. "))
        XCTAssertFalse(YipmeshDirectory.isYipmeshHost("192.0.2.1:443"))
        XCTAssertFalse(YipmeshDirectory.isYipmeshHost("evilyipmesh.tech:443"))
        XCTAssertFalse(YipmeshDirectory.isYipmeshHost("yipmesh.tech.example.com:443"))
        XCTAssertFalse(YipmeshDirectory.isYipmeshHost("[2001:db8::1]:443"))
        XCTAssertFalse(YipmeshDirectory.isYipmeshHost(""))
    }

    func testOnlyYipmeshIssuedProfilesWithKeysMayRegister() {
        var managed = Profile(
            id: "p1", name: "Cloud", networkId: "net", overlayIp: "fd00::1/64",
            endpoint: "rendezvous.yipmesh.tech:443",
            cert: "deadbeef", memberSignPrivate: String(repeating: "42", count: 32)
        )
        XCTAssertTrue(managed.isYipmeshIssued)
        XCTAssertTrue(managed.canRegisterWithYipmeshDirectory)

        managed.cert = nil
        XCTAssertFalse(managed.canRegisterWithYipmeshDirectory, "no unsigned heartbeat")

        let selfHosted = Profile(
            id: "p2", name: "Home", networkId: "net", overlayIp: "fd00::2/64",
            endpoint: "203.0.113.9:443",
            cert: "deadbeef", memberSignPrivate: String(repeating: "42", count: 32)
        )
        XCTAssertFalse(selfHosted.isYipmeshIssued)
        XCTAssertFalse(selfHosted.canRegisterWithYipmeshDirectory)

        // A self-hosted yip-ctrl network that borrows yipmesh.tech's rendezvous
        // is still self-hosted: the control URL decides.
        let selfHostedCtrl = Profile(
            id: "p3", name: "Ctrl", networkId: "net", overlayIp: "fd00::3/64",
            endpoint: "rendezvous.yipmesh.tech:443",
            cert: "deadbeef", memberSignPrivate: String(repeating: "42", count: 32),
            controlUrl: "https://ctrl.example.org"
        )
        XCTAssertFalse(selfHostedCtrl.isYipmeshIssued)
        XCTAssertFalse(selfHostedCtrl.canRegisterWithYipmeshDirectory)
    }

    func testDirectorySessionFollowsTheRunningTunnelNotTheSelection() {
        let cloudA = Profile(
            id: "a", name: "A", networkId: "net-a", overlayIp: "fd00::a/64",
            endpoint: "rendezvous.yipmesh.tech:443",
            cert: "cert-a", memberSignPrivate: String(repeating: "aa", count: 32)
        )
        let cloudB = Profile(
            id: "b", name: "B", networkId: "net-b", overlayIp: "fd00::b/64",
            endpoint: "rendezvous.yipmesh.tech:443",
            cert: "cert-b", memberSignPrivate: String(repeating: "bb", count: 32)
        )
        var session = TunnelDirectorySession()
        XCTAssertNil(session.registrant, "no tunnel, no heartbeat")

        session.begin(cloudA)
        guard let sent = session.registrant else { return XCTFail("A may register") }
        XCTAssertEqual(sent.profile.networkId, "net-a")
        XCTAssertEqual(sent.profile.cert, "cert-a")

        // Selecting B in the UI does not touch the session: still A's keys.
        XCTAssertEqual(session.registrant?.profile.id, "a")
        XCTAssertTrue(session.isCurrent(generation: sent.generation, profileId: "a"))

        // Reconnecting with B invalidates A's in-flight reply.
        session.end()
        XCTAssertNil(session.registrant)
        session.begin(cloudB)
        XCTAssertFalse(session.isCurrent(generation: sent.generation, profileId: "a"))
        XCTAssertEqual(session.registrant?.profile.networkId, "net-b")

        // A tunnel started from a raw config has no profile: nothing is sent.
        session.begin(nil)
        XCTAssertNil(session.registrant)
    }

    func testDirectorySessionAdoptsTheRunningTunnelAfterRelaunch() {
        let cloudA = Profile(
            id: "a", name: "A", networkId: "net-a", overlayIp: "fd00::a/64",
            endpoint: "rendezvous.yipmesh.tech:443",
            cert: "cert-a", memberSignPrivate: String(repeating: "aa", count: 32)
        )
        let cloudB = Profile(
            id: "b", name: "B", networkId: "net-b", overlayIp: "fd00::b/64",
            endpoint: "rendezvous.yipmesh.tech:443",
            cert: "cert-b", memberSignPrivate: String(repeating: "bb", count: 32)
        )
        let profiles = [cloudB, cloudA]

        // Relaunch: the tunnel was started with A; the selection may be B.
        var session = TunnelDirectorySession()
        session.adoptRunningTunnel(configJson: #"{"id": "a", "network_id": "net-a"}"#, profiles: profiles)
        XCTAssertEqual(session.registrant?.profile.id, "a")
        XCTAssertTrue(session.isTracking)

        // Once tracking, a later adopt does not replace the running profile.
        session.adoptRunningTunnel(configJson: #"{"id": "b"}"#, profiles: profiles)
        XCTAssertEqual(session.registrant?.profile.id, "a")

        // Unknown id, raw config without id, no saved config: nothing is sent.
        for config in [#"{"id": "gone"}"#, #"{"peers": []}"#, "not json", nil] as [String?] {
            var fresh = TunnelDirectorySession()
            fresh.adoptRunningTunnel(configJson: config, profiles: profiles)
            XCTAssertNil(fresh.registrant, String(describing: config))
            XCTAssertTrue(fresh.isTracking)
        }

        // Stopping clears tracking, so the next relaunch adopts again.
        session.end()
        XCTAssertFalse(session.isTracking)
        XCTAssertNil(session.registrant)
    }

    /// The engine's stats JSON as VpnManager reads it: a null RTT is not
    /// measured (nil), 0 is a reading below 1 ms.
    func testEngineStatsPeersKeepANullRttAsNotMeasured() throws {
        let json = """
        {"peers": [
          {"id": "aa", "endpoint": "198.51.100.1:4444", "rtt_ms": null, "handshake_secs_ago": 0,
           "pq_kyber_state": "unknown", "alias": "a", "handshake_seen": false},
          {"id": "bb", "endpoint": "198.51.100.2:4444", "rtt_ms": 0, "handshake_secs_ago": 3,
           "pq_kyber_state": "ML-KEM-768", "alias": "b", "handshake_seen": true},
          {"id": "cc", "endpoint": "198.51.100.3:4444", "rtt_ms": 12.5, "handshake_secs_ago": 1,
           "pq_kyber_state": "ML-KEM-768", "alias": "c"}
        ]}
        """
        let dict = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any]
        )
        let peers = parseEnginePeers(dict["peers"] as? [[String: Any]])
        XCTAssertEqual(peers.count, 3)
        XCTAssertNil(peers[0].rttMs, "JSON null is not measured, not 0")
        XCTAssertFalse(peers[0].rttMeasured)
        XCTAssertEqual(peers[1].rttMs, 0, "0 is a real reading below 1 ms")
        XCTAssertEqual(formatRtt(peers[1].rttMs), "<1 ms")
        XCTAssertEqual(peers[2].rttMs, 12.5)
        // No `handshake_seen`: no handshake, so not online.
        XCTAssertFalse(peers[2].handshakeSeen)
        XCTAssertEqual(countOnlinePeers(peers), 1)
        XCTAssertTrue(parseEnginePeers(nil).isEmpty)
    }

    func testThroughputHasNoValueForTheFirstReadingOrACounterReset() {
        // The first reading: nothing to compare with.
        XCTAssertNil(mbpsBetween(prevBytes: 0, prevAt: nil, nowBytes: 5_000_000, nowAt: 10))
        // No time passed, or the counter went back (a new tunnel).
        XCTAssertNil(mbpsBetween(prevBytes: 100, prevAt: 10, nowBytes: 200, nowAt: 10))
        XCTAssertNil(mbpsBetween(prevBytes: 9_000, prevAt: 10, nowBytes: 10, nowAt: 11))
        // 1 MB in 2 s: 4 Mbit/s; nothing moved is a measured 0.0.
        XCTAssertEqual(mbpsBetween(prevBytes: 1_000_000, prevAt: 10, nowBytes: 2_000_000, nowAt: 12), 4.0)
        XCTAssertEqual(mbpsBetween(prevBytes: 500, prevAt: 10, nowBytes: 500, nowAt: 11), 0.0)
        XCTAssertNil(formatMbps(nil))
        XCTAssertEqual(formatMbps(3.0), "3.0")
    }

    func testUnmeasuredThroughputSamplesAreGapsNotZeros() {
        let runs = measuredRuns([nil, 1.0, nil, 2.0, 4.0, nil])
        XCTAssertEqual(runs.count, 2)
        XCTAssertEqual(runs[0].map(\.index), [1])
        XCTAssertEqual(runs[1].map(\.index), [3, 4])
        XCTAssertEqual(runs[1].map(\.value), [2.0, 4.0])
        XCTAssertTrue(measuredRuns([nil, nil]).isEmpty, "nothing measured: nothing drawn")
        var snapshot = TelemetrySnapshot()
        snapshot.downHistory.append(nil)
        XCTAssertNil(snapshot.downHistory[0])
    }
}
