import XCTest
@testable import YipShared

final class ModelsTests: XCTestCase {

    func testProfileInitialization() {
        let profile = Profile(
            id: "prof-test-1",
            name: "Test Mesh",
            networkId: "net-test-1",
            overlayIp: "fd00:7969:70::100/64",
            endpoint: "192.0.2.1:51820"
        )

        XCTAssertEqual(profile.id, "prof-test-1")
        XCTAssertEqual(profile.name, "Test Mesh")
        XCTAssertEqual(profile.networkId, "net-test-1")
        XCTAssertEqual(profile.overlayIp, "fd00:7969:70::100/64")
        XCTAssertEqual(profile.endpoint, "192.0.2.1:51820")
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
            endpoint: "198.51.100.5:51820",
            rttMs: 14.2,
            handshakeSecsAgo: 3,
            pqKyberState: "ESTABLISHED",
            alias: "Desktop Gateway"
        )

        XCTAssertEqual(peer.id, "peer-abc")
        XCTAssertEqual(peer.endpoint, "198.51.100.5:51820")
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
        XCTAssertEqual(fec.recoveredPackets, 14208)
        XCTAssertEqual(fec.unrecoverablePackets, 124)
        XCTAssertEqual(fec.totalPackets, 14332)
        XCTAssertEqual(fec.recoveryRate, 99.13)
    }

    func testNatProbeInfoDefaultInitialization() {
        let probe = NatProbeInfo()
        XCTAssertEqual(probe.stunType, .portRestricted)
        XCTAssertEqual(probe.publicEndpoint, "198.51.100.42:48922")
        XCTAssertEqual(probe.localEndpoint, "192.168.1.142:51820")
        XCTAssertEqual(probe.holePunchStatus, "Direct Hole-Punched")
        XCTAssertEqual(probe.stunRttMs, 14.2)
    }

    func testTelemetrySnapshotDefaultInitialization() {
        let snapshot = TelemetrySnapshot()
        XCTAssertEqual(snapshot.downHistory.count, 15)
        XCTAssertEqual(snapshot.upHistory.count, 15)
        XCTAssertEqual(snapshot.latencyHistory.count, 15)
        XCTAssertEqual(snapshot.fecStats.recoveredPackets, 14208)
        XCTAssertEqual(snapshot.natProbe.stunRttMs, 14.2)
    }

    func testNetworkSettingsDefaultInitialization() {
        let settings = NetworkSettings()
        XCTAssertTrue(settings.splitTunneling)
        XCTAssertEqual(settings.daitaMode, .conservative)
        XCTAssertFalse(settings.bypassLanSubnets.isEmpty)
    }
}
