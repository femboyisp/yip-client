import Foundation

public struct ParsedTicket: Equatable {
    public let id: String
    public let name: String
    public let networkId: String
    public let routeMode: String
    public let endpoint: String
    public let overlayIp: String

    public init(
        id: String = "",
        name: String = "Enrolled Mesh",
        networkId: String,
        routeMode: String = "MeshOnly",
        endpoint: String = "",
        overlayIp: String
    ) {
        self.id = id.isEmpty ? "prof-\(Int(Date().timeIntervalSince1970 * 1000))" : id
        self.name = name.isEmpty ? "Enrolled Mesh" : name
        self.networkId = networkId
        self.routeMode = routeMode.isEmpty ? "MeshOnly" : routeMode
        self.endpoint = endpoint
        self.overlayIp = overlayIp
    }

    public func toProfile() -> Profile {
        return Profile(
            id: id,
            name: name,
            networkId: networkId,
            overlayIp: overlayIp,
            endpoint: endpoint
        )
    }
}

public enum QrParserError: LocalizedError, Equatable {
    case emptyPayload
    case missingNetworkId
    case missingOverlayIp
    case invalidBase64
    case invalidJson
    case unparseableUri

    public var errorDescription: String? {
        switch self {
        case .emptyPayload:
            return "Ticket payload is empty"
        case .missingNetworkId:
            return "Ticket missing required network ID"
        case .missingOverlayIp:
            return "Ticket missing required overlay IP assignment"
        case .invalidBase64:
            return "Unable to decode base64 ticket payload"
        case .invalidJson:
            return "Invalid JSON ticket format"
        case .unparseableUri:
            return "Unable to parse ticket URL"
        }
    }
}

public final class QrParser {
    public static let shared = QrParser()

    public init() {}

    public static func parse(_ raw: String) -> Result<ParsedTicket, QrParserError> {
        return shared.parseTicket(raw)
    }

    public func parseTicket(_ raw: String) -> Result<ParsedTicket, QrParserError> {
        let cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else {
            return .failure(.emptyPayload)
        }

        var jsonStr: String?

        if cleaned.lowercased().hasPrefix("yip://") {
            guard let components = URLComponents(string: cleaned) else {
                return parseUriQueryManually(cleaned)
            }

            var ticketParam: String?
            var nameParam: String?
            var netParam: String?
            var modeParam: String?
            var endpointParam: String?
            var overlayIpParam: String?

            if let queryItems = components.queryItems {
                for item in queryItems {
                    switch item.name.lowercased() {
                    case "ticket":
                        ticketParam = item.value
                    case "name":
                        nameParam = item.value
                    case "net", "network_id", "networkid":
                        netParam = item.value
                    case "mode", "route_mode", "routemode":
                        modeParam = item.value
                    case "endpoint":
                        endpointParam = item.value
                    case "ip", "overlay_ipv6", "overlay_ip", "overlayip":
                        overlayIpParam = item.value
                    default:
                        break
                    }
                }
            }

            if let ticket = ticketParam?.trimmingCharacters(in: .whitespacesAndNewlines), !ticket.isEmpty {
                jsonStr = decodeBase64Safe(ticket)
            }
            if jsonStr == nil, let net = netParam?.trimmingCharacters(in: .whitespacesAndNewlines), !net.isEmpty {
                guard let overlayIp = overlayIpParam?.trimmingCharacters(in: .whitespacesAndNewlines), !overlayIp.isEmpty else {
                    return .failure(.missingOverlayIp)
                }
                let trimmedName = nameParam?.trimmingCharacters(in: .whitespacesAndNewlines)
                let parsed = ParsedTicket(
                    id: "prof-\(Int(Date().timeIntervalSince1970 * 1000))",
                    name: (trimmedName?.isEmpty == false) ? trimmedName! : net,
                    networkId: net,
                    routeMode: modeParam?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "MeshOnly",
                    endpoint: endpointParam?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "",
                    overlayIp: overlayIp
                )
                return .success(parsed)
            } else if jsonStr == nil {
                return .failure(.missingNetworkId)
            }
        } else if cleaned.hasPrefix("{") {
            jsonStr = cleaned
        } else {
            jsonStr = decodeBase64Safe(cleaned)
        }

        guard let json = jsonStr, !json.isEmpty else {
            return .failure(.invalidBase64)
        }

        return parseJsonPayload(json)
    }

    private func parseUriQueryManually(_ uriString: String) -> Result<ParsedTicket, QrParserError> {
        guard let questionIndex = uriString.firstIndex(of: "?") else {
            return .failure(.unparseableUri)
        }

        let queryPart = String(uriString[uriString.index(after: questionIndex)...])
        let pairs = queryPart.components(separatedBy: "&")

        var ticketParam: String?
        var nameParam: String?
        var netParam: String?
        var modeParam: String?
        var endpointParam: String?
        var overlayIpParam: String?

        for pair in pairs {
            let parts = pair.components(separatedBy: "=")
            if parts.count == 2 {
                let key = parts[0].lowercased()
                let value = parts[1].removingPercentEncoding ?? parts[1]
                switch key {
                case "ticket":
                    ticketParam = value
                case "name":
                    nameParam = value
                case "net", "network_id", "networkid":
                    netParam = value
                case "mode", "route_mode", "routemode":
                    modeParam = value
                case "endpoint":
                    endpointParam = value
                case "ip", "overlay_ipv6", "overlay_ip", "overlayip":
                    overlayIpParam = value
                default:
                    break
                }
            }
        }

        if let ticket = ticketParam, !ticket.isEmpty, let decoded = decodeBase64Safe(ticket) {
            return parseJsonPayload(decoded)
        } else if let net = netParam, !net.isEmpty {
            guard let overlayIp = overlayIpParam?.trimmingCharacters(in: .whitespacesAndNewlines), !overlayIp.isEmpty else {
                return .failure(.missingOverlayIp)
            }
            let parsed = ParsedTicket(
                id: "prof-\(Int(Date().timeIntervalSince1970 * 1000))",
                name: (nameParam?.isEmpty == false) ? nameParam! : net,
                networkId: net,
                routeMode: modeParam ?? "MeshOnly",
                endpoint: endpointParam ?? "",
                overlayIp: overlayIp
            )
            return .success(parsed)
        }

        return .failure(.missingNetworkId)
    }

    private func decodeBase64Safe(_ input: String) -> String? {
        var base64 = input
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        let remainder = base64.count % 4
        if remainder > 0 {
            base64.append(String(repeating: "=", count: 4 - remainder))
        }

        guard let data = Data(base64Encoded: base64) else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    private func parseJsonPayload(_ jsonString: String) -> Result<ParsedTicket, QrParserError> {
        guard let data = jsonString.data(using: .utf8) else {
            return .failure(.invalidJson)
        }

        do {
            guard let dict = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                return .failure(.invalidJson)
            }

            let name = (dict["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let networkId = (dict["network_id"] as? String)
                ?? (dict["networkId"] as? String)
                ?? (dict["net"] as? String)

            guard let net = networkId?.trimmingCharacters(in: .whitespacesAndNewlines), !net.isEmpty else {
                return .failure(.missingNetworkId)
            }

            let routeMode = (dict["route_mode"] as? String)
                ?? (dict["routeMode"] as? String)
                ?? (dict["mode"] as? String)
                ?? "MeshOnly"

            let endpoint = (dict["endpoint"] as? String) ?? ""
            let overlayIp = (dict["overlay_ipv6"] as? String)
                ?? (dict["overlayIp"] as? String)
                ?? (dict["assigned_ip"] as? String)
                ?? (dict["ip"] as? String)

            guard let cleanIp = overlayIp?.trimmingCharacters(in: .whitespacesAndNewlines), !cleanIp.isEmpty else {
                return .failure(.missingOverlayIp)
            }

            let id = (dict["id"] as? String) ?? "prof-\(Int(Date().timeIntervalSince1970 * 1000))"

            let ticket = ParsedTicket(
                id: id,
                name: (name?.isEmpty == false) ? name! : "Enrolled Mesh",
                networkId: net,
                routeMode: routeMode,
                endpoint: endpoint,
                overlayIp: cleanIp
            )

            return .success(ticket)
        } catch {
            return .failure(.invalidJson)
        }
    }
}
