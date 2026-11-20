import XCTest
@testable import YipShared

final class QrParserTests: XCTestCase {

    func testParseDirectJsonTicket() {
        let json = """
        {"name":"Femboy Mesh","network_id":"net-42","route_mode":"ExitNode","endpoint":"198.51.100.1:443","overlay_ipv6":"fd00:7969:70::42/64"}
        """
        let result = QrParser.parse(json)

        switch result {
        case .success(let ticket):
            XCTAssertEqual(ticket.name, "Femboy Mesh")
            XCTAssertEqual(ticket.networkId, "net-42")
            XCTAssertEqual(ticket.routeMode, "ExitNode")
            XCTAssertEqual(ticket.endpoint, "198.51.100.1:443")
            XCTAssertEqual(ticket.overlayIp, "fd00:7969:70::42/64")

            let profile = ticket.toProfile()
            XCTAssertEqual(profile.name, "Femboy Mesh")
            XCTAssertEqual(profile.networkId, "net-42")
            XCTAssertEqual(profile.endpoint, "198.51.100.1:443")
            XCTAssertEqual(profile.overlayIp, "fd00:7969:70::42/64")
        case .failure(let error):
            XCTFail("Expected success but got error: \(error)")
        }
    }

    func testParseBase64Ticket() {
        let json = """
        {"name":"Alpha Net","network_id":"net-alpha","route_mode":"MeshOnly","endpoint":"10.0.0.1:443","overlay_ipv6":"fd00:7969:70::10/64"}
        """
        guard let data = json.data(using: .utf8) else {
            XCTFail("Failed to convert json string to Data")
            return
        }
        let b64 = data.base64EncodedString()
        let result = QrParser.parse(b64)

        switch result {
        case .success(let ticket):
            XCTAssertEqual(ticket.name, "Alpha Net")
            XCTAssertEqual(ticket.networkId, "net-alpha")
            XCTAssertEqual(ticket.routeMode, "MeshOnly")
            XCTAssertEqual(ticket.endpoint, "10.0.0.1:443")
            XCTAssertEqual(ticket.overlayIp, "fd00:7969:70::10/64")
        case .failure(let error):
            XCTFail("Expected success but got error: \(error)")
        }
    }

    func testParseUrlSafeBase64Ticket() {
        let json = """
        {"name":"Url Safe Net","network_id":"net-url-safe","route_mode":"MeshOnly","endpoint":"10.0.0.2:443","overlay_ipv6":"fd00:7969:70::20/64"}
        """
        guard let data = json.data(using: .utf8) else {
            XCTFail("Failed to convert json string to Data")
            return
        }
        let b64 = data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .trimmingCharacters(in: CharacterSet(charactersIn: "="))

        let result = QrParser.parse(b64)
        switch result {
        case .success(let ticket):
            XCTAssertEqual(ticket.name, "Url Safe Net")
            XCTAssertEqual(ticket.networkId, "net-url-safe")
            XCTAssertEqual(ticket.overlayIp, "fd00:7969:70::20/64")
        case .failure(let error):
            XCTFail("Expected success but got error: \(error)")
        }
    }

    func testParseYipUriWithTicketParam() {
        let json = """
        {"name":"Secure Ring","network_id":"ring-01","route_mode":"SplitTunnel","endpoint":"vpn.ring.net:443","overlay_ipv6":"fd00:7969:70::30/64"}
        """
        guard let data = json.data(using: .utf8) else {
            XCTFail("Failed to convert json string to Data")
            return
        }
        let b64 = data.base64EncodedString()
        let uri = "yip://ticket?ticket=\(b64)"

        let result = QrParser.parse(uri)
        switch result {
        case .success(let ticket):
            XCTAssertEqual(ticket.name, "Secure Ring")
            XCTAssertEqual(ticket.networkId, "ring-01")
            XCTAssertEqual(ticket.routeMode, "SplitTunnel")
            XCTAssertEqual(ticket.endpoint, "vpn.ring.net:443")
            XCTAssertEqual(ticket.overlayIp, "fd00:7969:70::30/64")
        case .failure(let error):
            XCTFail("Expected success but got error: \(error)")
        }
    }

    func testParseYipUriWithQueryParams() {
        let uri = "yip://join?name=FallbackNet&net=net-99&mode=SplitTunnel&endpoint=10.0.0.1:1234&ip=fd00:7969:70::99/64"

        let result = QrParser.parse(uri)
        switch result {
        case .success(let ticket):
            XCTAssertEqual(ticket.name, "FallbackNet")
            XCTAssertEqual(ticket.networkId, "net-99")
            XCTAssertEqual(ticket.routeMode, "SplitTunnel")
            XCTAssertEqual(ticket.endpoint, "10.0.0.1:1234")
            XCTAssertEqual(ticket.overlayIp, "fd00:7969:70::99/64")
        case .failure(let error):
            XCTFail("Expected success but got error: \(error)")
        }
    }

    func testParseYipCloudEnrollUri() {
        let uri = "yip://enroll?ticket=8385ef5ffef4556fea2909ef7e133b67&net=sandbox-mesh&endpoint=rendezvous.yipmesh.tech:443&ip=fd00:7969:70::5e4c"
        let result = QrParser.parse(uri)
        switch result {
        case .success(let ticket):
            XCTAssertEqual(ticket.name, "sandbox-mesh")
            XCTAssertEqual(ticket.networkId, "sandbox-mesh")
            XCTAssertEqual(ticket.endpoint, "rendezvous.yipmesh.tech:443")
            XCTAssertEqual(ticket.overlayIp, "fd00:7969:70::5e4c")

            let profile = ticket.toProfile()
            XCTAssertEqual(profile.name, "sandbox-mesh")
            XCTAssertEqual(profile.networkId, "sandbox-mesh")
            XCTAssertEqual(profile.endpoint, "rendezvous.yipmesh.tech:443")
            XCTAssertEqual(profile.overlayIp, "fd00:7969:70::5e4c")
        case .failure(let error):
            XCTFail("Expected success for cloud enroll URI: \(error)")
        }
    }

    func testParseYipUriWithHarmonizedQueryParams() {
        let uri = "yip://connect?name=Harmonized&networkid=net-harm&routemode=ExitNode&endpoint=10.0.0.2:443&overlay_ip=fd00:7969:70::42"
        let result = QrParser.parse(uri)
        switch result {
        case .success(let ticket):
            XCTAssertEqual(ticket.name, "Harmonized")
            XCTAssertEqual(ticket.networkId, "net-harm")
            XCTAssertEqual(ticket.routeMode, "ExitNode")
            XCTAssertEqual(ticket.endpoint, "10.0.0.2:443")
            XCTAssertEqual(ticket.overlayIp, "fd00:7969:70::42")
        case .failure(let error):
            XCTFail("Expected success for harmonized URI: \(error)")
        }
    }

    func testParseEmptyAndInvalidPayloads() {
        let emptyResult = QrParser.parse("")
        XCTAssertEqual(emptyResult, .failure(.emptyPayload))

        let whitespaceResult = QrParser.parse("   \n\t  ")
        XCTAssertEqual(whitespaceResult, .failure(.emptyPayload))

        let invalidResult = QrParser.parse("invalid!not-base64-or-json!")
        XCTAssertEqual(invalidResult, .failure(.invalidBase64))

        let missingNetResult = QrParser.parse("{\"name\":\"Incomplete\"}")
        XCTAssertEqual(missingNetResult, .failure(.missingNetworkId))

        let missingIpResult = QrParser.parse("{\"name\":\"ValidNet\",\"network_id\":\"net-1\"}")
        XCTAssertEqual(missingIpResult, .failure(.missingOverlayIp))

        let whitespaceNetResult = QrParser.parse("{\"name\":\"Whitespace\",\"network_id\":\"   \"}")
        XCTAssertEqual(whitespaceNetResult, .failure(.missingNetworkId))
    }
}
