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
}
