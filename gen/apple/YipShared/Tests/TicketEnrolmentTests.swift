import XCTest
@testable import YipShared

final class TicketEnrolmentTests: XCTestCase {
    private let home = Profile(
        id: "p-home",
        name: "Home",
        networkId: "net-home",
        overlayIp: "fd00::1/64",
        localPrivate: String(repeating: "aa", count: 32)
    )

    private func ticket(id: String = "p-home", name: String = "Office", net: String = "net-office") -> ParsedTicket {
        ParsedTicket(
            id: id,
            name: name,
            networkId: net,
            overlayIp: "fd00::5/64",
            localPrivate: String(repeating: "bb", count: 32)
        )
    }

    func testATicketNamingAnExistingIdGetsAFreshIdAndReplacesNothing() throws {
        // The link carries the id of the existing profile and other keys.
        let preview = TicketEnrolment.preview(ticket(id: "p-home"), existing: [home], source: .link)
        XCTAssertNotEqual(preview.profile.id, "p-home")
        XCTAssertEqual(preview.profile.id.count, 32)
        XCTAssertEqual(preview.profile.localPrivate, String(repeating: "bb", count: 32))

        let updated = try TicketEnrolment.adding(preview.profile, to: [home]).get()
        XCTAssertEqual(updated.count, 2)
        XCTAssertEqual(updated.first, home)
    }

    func testAddingNeverReplacesAProfileWithTheSameId() {
        var impostor = home
        impostor.localPrivate = String(repeating: "cc", count: 32)
        XCTAssertEqual(TicketEnrolment.adding(impostor, to: [home]), .failure(.idExists))
    }

    func testAProfileForTheSameNetworkOrWithTheSameNameNeedsConfirmation() {
        XCTAssertFalse(TicketEnrolment.preview(ticket(), existing: [home], source: .link).needsLookAlikeConfirmation)

        let sameNet = TicketEnrolment.preview(ticket(net: "NET-HOME"), existing: [home], source: .link)
        XCTAssertEqual(sameNet.sameNetwork, ["Home"])
        XCTAssertTrue(sameNet.needsLookAlikeConfirmation)

        let sameName = TicketEnrolment.preview(ticket(name: " home "), existing: [home], source: .qrCode)
        XCTAssertEqual(sameName.sameName, ["Home"])
        XCTAssertTrue(sameName.needsLookAlikeConfirmation)
    }

    func testATicketsRelaysReachTheProfile() throws {
        let json = #"{"network_id":"net-1","overlay_ipv6":"fd00::1","relays":[" r1.example:4444 ","",7,"192.0.2.2:4444"]}"#
        let ticket = try QrParser.parse(json).get()
        let relays = ["r1.example:4444", "192.0.2.2:4444"]
        XCTAssertEqual(TicketEnrolment.preview(ticket, existing: [], source: .qrCode).profile.relays, relays)
        XCTAssertEqual(ticket.toProfile().relays, relays)
    }

    func testIdsAreRandomHex() {
        let ids = Set((1...50).map { _ in TicketEnrolment.randomProfileId() })
        XCTAssertEqual(ids.count, 50)
        for id in ids {
            XCTAssertEqual(id.count, 32)
            XCTAssertTrue(id.allSatisfy { $0.isHexDigit && !$0.isUppercase })
        }
    }

    func testTicketTextIsShownAsYipCoreShowsIt() throws {
        // The vectors yip-core's own display_safe is tested against.
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        var file: URL?
        while file == nil, dir.path != "/" {
            let candidate = dir.appendingPathComponent("crates/yip-core/tests/data/display_safe_vectors.json")
            if FileManager.default.fileExists(atPath: candidate.path) { file = candidate }
            dir = dir.deletingLastPathComponent()
        }
        let data = try Data(contentsOf: try XCTUnwrap(file))
        let root = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        let vectors = try XCTUnwrap(root["vectors"] as? [[String: String]])
        XCTAssertGreaterThanOrEqual(vectors.count, 10)
        for v in vectors {
            let input = try XCTUnwrap(v["input"])
            XCTAssertEqual(TicketEnrolment.displaySafe(input), v["expected"], input)
        }
    }

    func testANameWithLookAlikeLettersIsFlagged() {
        let preview = TicketEnrolment.preview(ticket(name: "H\u{043E}me"), existing: [home], source: .link)
        XCTAssertTrue(TicketEnrolment.hasUnusualCharacters(preview.profile.name))
        XCTAssertFalse(TicketEnrolment.hasUnusualCharacters("Home"))
        XCTAssertEqual(TicketEnrolment.displaySafe(preview.profile.name), "H\\u{043e}me")
    }

    func testWhitespaceAroundAStoredNetworkIdDoesNotHideTheSameNetwork() {
        var stored = home
        stored.networkId = " net-home "
        let preview = TicketEnrolment.preview(ticket(net: "net-home"), existing: [stored], source: .link)
        XCTAssertEqual(preview.sameNetwork, ["Home"])
    }

    func testTicketsWithAnInvalidNetworkIdAreRefused() {
        XCTAssertNoThrow(try QrParser.parse("yip://enroll?net=sandbox-mesh&ip=fd00::5").get())
        XCTAssertEqual(QrParser.parse("yip://enroll?net=sandbox%20mesh&ip=fd00::5"), .failure(.invalidNetworkId))
        XCTAssertEqual(QrParser.parse("yip://enroll?net=%20sandbox-mesh&ip=fd00::5"), .failure(.invalidNetworkId))
        XCTAssertEqual(QrParser.parse("yip://enroll?net=sandbox-mesh%20&ip=fd00::5"), .failure(.invalidNetworkId))
        XCTAssertEqual(
            QrParser.parse(#"{"name":"n","network_id":" net-1 ","overlay_ipv6":"fd00::5"}"#),
            .failure(.invalidNetworkId)
        )
        for bad in [" net-1", "net-1 ", "-net", "n\u{0435}t", "net\u{202E}1", String(repeating: "a", count: 65), ""] {
            XCTAssertFalse(TicketEnrolment.isValidNetworkId(bad), bad)
            XCTAssertEqual(
                QrParser.validated(.success(ticket(net: bad))),
                .failure(.invalidNetworkId),
                bad
            )
        }
        XCTAssertTrue(TicketEnrolment.isValidNetworkId("e4f892a0e4f892a0e4f892a0e4f892a0"))
    }

    func testASecondLinkWhileAPreviewIsShownIsIgnoredAndOnlyTheShownOneIsAdded() {
        var gate = PendingLinkGate()
        let first = TicketEnrolment.preview(ticket(name: "First"), existing: [], source: .link)
        let second = TicketEnrolment.preview(ticket(name: "Second"), existing: [], source: .link)
        gate.show(first)
        XCTAssertTrue(gate.ignoreIfBusy())
        gate.show(second)
        XCTAssertEqual(gate.shown, first)
        XCTAssertEqual(gate.notice, PendingLinkGate.ignored)

        // Confirming something that is not on screen does nothing.
        XCTAssertNil(gate.take(second))
        XCTAssertEqual(gate.shown, first)
        XCTAssertEqual(gate.take(first), first)
        XCTAssertNil(gate.shown)
        XCTAssertNil(gate.notice)
        XCTAssertFalse(gate.ignoreIfBusy())
    }

    func testStartNeverPicksAnActiveProfileByItself() {
        let other = Profile(id: "p-2", name: "Two", networkId: "net-2", overlayIp: "fd00::2/64")
        // An install with a stored active profile keeps it.
        XCTAssertEqual(ActiveProfileChoice.choose([home, other], storedId: "p-2"), other)
        // "No active profile" stored, nothing stored, or a stale id: none.
        XCTAssertNil(ActiveProfileChoice.choose([home, other], storedId: ActiveProfileChoice.noActiveProfile))
        XCTAssertNil(ActiveProfileChoice.choose([home, other], storedId: nil))
        XCTAssertNil(ActiveProfileChoice.choose([home, other], storedId: "gone"))
    }

    func testRemovingTheActiveProfileLeavesNoActiveProfile() {
        XCTAssertNil(ActiveProfileChoice.afterRemoving("p-home", active: home))
        XCTAssertEqual(ActiveProfileChoice.afterRemoving("p-2", active: home), home)
        XCTAssertNil(ActiveProfileChoice.afterRemoving("p-2", active: nil))
    }

    func testLinksAreIgnoredWhileTheQrPreviewIsOpen() {
        var gate = PendingLinkGate()
        let link = TicketEnrolment.preview(ticket(), existing: [], source: .link)
        gate.show(link, otherPreviewOpen: true)
        XCTAssertNil(gate.shown, "not shown over the QR preview")
        gate.show(link, otherPreviewOpen: false)
        XCTAssertEqual(gate.shown, link)
    }

    func testMainButtonWithoutAnActiveProfile() {
        XCTAssertEqual(MainButtonAction.decide(tunnelRunning: true, hasActiveProfile: false, hasProfiles: true), .disconnect)
        XCTAssertEqual(MainButtonAction.decide(tunnelRunning: true, hasActiveProfile: false, hasProfiles: false), .disconnect)
        XCTAssertEqual(MainButtonAction.decide(tunnelRunning: false, hasActiveProfile: false, hasProfiles: true), .openProfiles)
        XCTAssertEqual(MainButtonAction.decide(tunnelRunning: false, hasActiveProfile: false, hasProfiles: false), .openScanner)
        XCTAssertEqual(MainButtonAction.decide(tunnelRunning: true, hasActiveProfile: true, hasProfiles: true), .toggle)
        XCTAssertEqual(MainButtonAction.decide(tunnelRunning: false, hasActiveProfile: true, hasProfiles: true), .toggle)
    }

    func testRemovingTheTunnelsProfileStopsItAfterTheUserSwitchedAway() {
        // Connect with A ("p-home"), then the user switches to B.
        let config = #"{"id": "p-home", "network_id": "net-1"}"#
        var tunnelId = TunnelProfile.idAfterStatus("p-home", running: true) { config }
        let active: Profile? = Profile(id: "p-2", name: "Two", networkId: "net-2", overlayIp: "fd00::2/64")

        XCTAssertTrue(TunnelProfile.removalStops("p-home", tunnelProfileId: tunnelId), "A's tunnel stops")
        XCTAssertFalse(TunnelProfile.removalStops("p-2", tunnelProfileId: tunnelId))
        // B stays selected after removing A, and nothing connects by itself.
        XCTAssertEqual(ActiveProfileChoice.afterRemoving("p-home", active: active), active)
        XCTAssertTrue(TunnelProfile.configIsOrphaned(config, remainingProfileIds: ["p-2"]), "A's config is deleted")

        // Once stopped, no profile is the tunnel's.
        tunnelId = TunnelProfile.idAfterStatus(tunnelId, running: false) { config }
        XCTAssertNil(tunnelId)
    }

    func testAfterARelaunchTheSavedConfigNamesTheTunnelsProfile() {
        let config = #"{"id": "p-home", "network_id": "net-1"}"#
        // The tunnel runs, this process did not start it: read it back.
        let tunnelId = TunnelProfile.idAfterStatus(nil, running: true) { config }
        XCTAssertEqual(tunnelId, "p-home")
        XCTAssertTrue(TunnelProfile.removalStops("p-home", tunnelProfileId: tunnelId))
        // No tunnel running: nothing is read back.
        XCTAssertNil(TunnelProfile.idAfterStatus(nil, running: false) { config })
        // A config not made from a profile names none and is never deleted.
        XCTAssertNil(TunnelProfile.idAfterStatus(nil, running: true) { #"{"network_id": "net-1"}"# })
        XCTAssertFalse(TunnelProfile.configIsOrphaned(#"{"network_id": "net-1"}"#, remainingProfileIds: []))
        XCTAssertFalse(TunnelProfile.configIsOrphaned(nil, remainingProfileIds: []))
        XCTAssertFalse(TunnelProfile.configIsOrphaned(config, remainingProfileIds: ["p-home"]))
    }

    func testSaveRestoredProfileFollowsTunnelProfileIdNotActiveProfile() {
        // Tunnel runs on A ("p-home"), even after the user switched activeProfile to B ("p-2").
        XCTAssertTrue(
            TunnelProfile.restoreNeedsReconnect("p-home", tunnelProfileId: "p-home", tunnelRunning: true),
            "Restoring the running tunnel's profile needs a reconnect"
        )
        XCTAssertFalse(
            TunnelProfile.restoreNeedsReconnect("p-2", tunnelProfileId: "p-home", tunnelRunning: true),
            "Restoring another profile does not need a reconnect"
        )
        XCTAssertFalse(
            TunnelProfile.restoreNeedsReconnect("p-home", tunnelProfileId: "p-home", tunnelRunning: false),
            "No reconnect needed when tunnel is not running"
        )
        XCTAssertFalse(
            TunnelProfile.restoreNeedsReconnect("p-home", tunnelProfileId: nil, tunnelRunning: true),
            "No reconnect needed when tunnel has no profile id"
        )
    }

    func testTheTunnelsProfileIsShownWhileItRuns() {
        func profile(_ id: String, _ name: String) -> Profile {
            Profile(id: id, name: name, networkId: "net-\(id)", overlayIp: "fd00::\(id)/64", endpoint: "", routeMode: .meshOnly)
        }
        let home = profile("1", "Home")
        let work = profile("2", "Work\u{202e}")
        let all = [home, work]
        XCTAssertEqual(TunnelProfile.shown(all, active: work, tunnelProfileId: "1", tunnelRunning: true), home)
        XCTAssertEqual(TunnelProfile.shown(all, active: nil, tunnelProfileId: "1", tunnelRunning: true), home)
        XCTAssertEqual(TunnelProfile.shown(all, active: work, tunnelProfileId: "1", tunnelRunning: false), work)
        XCTAssertEqual(TunnelProfile.shown(all, active: work, tunnelProfileId: nil, tunnelRunning: true), work)

        XCTAssertEqual(
            TunnelProfile.notice(connected: true, tunnel: home, active: work),
            #"Connected to "Home". Disconnect and connect again to use "Work\u{202e}"."#
        )
        XCTAssertEqual(TunnelProfile.notice(connected: false, tunnel: home, active: nil), #"Connecting to "Home"."#)
        XCTAssertNil(TunnelProfile.notice(connected: true, tunnel: home, active: home))
        XCTAssertNil(TunnelProfile.notice(connected: true, tunnel: nil, active: work))
    }
}
