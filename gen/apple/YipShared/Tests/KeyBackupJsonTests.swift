import XCTest
@testable import YipShared

final class KeyBackupJsonTests: XCTestCase {
    private let profile = Profile(
        id: "prof-1",
        name: "phone",
        networkId: "00112233445566778899aabbccddeeff",
        overlayIp: "fd00:7969:70::5",
        endpoint: "198.51.100.1:51820",
        routeMode: .splitTunnel,
        caPublic: "aa",
        cert: "bb",
        roots: "cc",
        localPrivate: String(repeating: "11", count: 32),
        localPqSeed: String(repeating: "44", count: 64),
        memberSignPrivate: String(repeating: "22", count: 32),
        obfPsk: String(repeating: "33", count: 32),
        controlUrl: "https://ctl.example",
        controlTicket: "tkt",
        controlNodeId: "node-7",
        directoryNodeId: "dir-9",
        relays: ["r1:1", "r2:2"]
    )

    func testMapsEveryFieldBothWaysThroughJsonText() throws {
        let native = KeyBackupJson.toNative(profile)
        XCTAssertEqual(native["route_mode"] as? String, "SplitTunnel")
        XCTAssertEqual(native["control_node_id"] as? String, "node-7")
        XCTAssertEqual(native["directory_node_id"] as? String, "dir-9")
        let data = try JSONSerialization.data(withJSONObject: native)
        let parsed = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(try KeyBackupJson.fromNative(parsed), profile)
    }

    func testBlankFieldsAreLeftOut() throws {
        let bare = Profile(id: "p", name: "n", networkId: "net", overlayIp: "")
        let native = KeyBackupJson.toNative(bare)
        XCTAssertNil(native["overlay_ip"])
        XCTAssertNil(native["local_private"])
        XCTAssertNil(native["local_pq_seed"])
        XCTAssertEqual(try KeyBackupJson.fromNative(native), bare)
    }

    func testUnknownRouteModeIsRefused() {
        var native = KeyBackupJson.toNative(profile)
        native["route_mode"] = "Teleport"
        XCTAssertThrowsError(try KeyBackupJson.fromNative(native))
    }

    func testRepliesUnwrapOrThrowTheRustError() throws {
        XCTAssertEqual(try KeyBackupJson.unwrap(#"{"ok":true,"value":1}"#) as? Int, 1)
        XCTAssertThrowsError(try KeyBackupJson.unwrap(#"{"ok":false,"error":"The quiz answers do not match"}"#)) {
            XCTAssertEqual($0 as? KeyBackupError, KeyBackupError("The quiz answers do not match"))
        }
        XCTAssertThrowsError(try KeyBackupJson.unwrap(nil))
    }

    func testProfilesSavedBeforeTheNewFieldsStillLoad() throws {
        let old = #"{"id":"p","name":"n","networkId":"net","overlayIp":"fd00::1"}"#
        let p = try JSONDecoder().decode(Profile.self, from: Data(old.utf8))
        XCTAssertNil(p.controlNodeId)
        XCTAssertNil(p.directoryNodeId)
        XCTAssertEqual(p.relays, [])
    }
}
