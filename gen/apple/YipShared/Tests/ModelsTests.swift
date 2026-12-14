import XCTest
@testable import YipShared

final class ModelsTests: XCTestCase {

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

    func testDaitaModeProperties() {
        XCTAssertEqual(DaitaMode.allCases.count, 3)
        XCTAssertEqual(DaitaMode.off.rawValue, "Off")
        XCTAssertEqual(DaitaMode.conservative.rawValue, "Conservative")
        XCTAssertEqual(DaitaMode.aggressive.rawValue, "Aggressive")
        XCTAssertFalse(DaitaMode.conservative.description.isEmpty)
    }

    func testFecStatsDefaultInitialization() {
        let fec = FecStats()
        XCTAssertEqual(fec.recoveredPackets, 0)
        XCTAssertEqual(fec.unrecoverablePackets, 0)
        XCTAssertEqual(fec.totalPackets, 0)
        XCTAssertEqual(fec.recoveryRate, 0.0)
    }

    func testNatProbeInfoDefaultInitialization() {
        let probe = NatProbeInfo()
        XCTAssertEqual(probe.stunType, .openInternet)
        XCTAssertEqual(probe.publicEndpoint, "")
        XCTAssertEqual(probe.localEndpoint, "")
        XCTAssertEqual(probe.holePunchStatus, "Inactive")
        XCTAssertEqual(probe.stunRttMs, 0.0)
    }

    func testTelemetrySnapshotDefaultInitialization() {
        let snapshot = TelemetrySnapshot()
        XCTAssertEqual(snapshot.downHistory.count, 0)
        XCTAssertEqual(snapshot.upHistory.count, 0)
        XCTAssertEqual(snapshot.latencyHistory.count, 0)
        XCTAssertEqual(snapshot.fecStats.recoveredPackets, 0)
        XCTAssertEqual(snapshot.natProbe.stunRttMs, 0.0)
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
}
