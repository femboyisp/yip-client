import Foundation

/// A key-backup call that Rust refused, with its message.
public struct KeyBackupError: Error, LocalizedError, Equatable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }
}

/// Maps profiles to and from the JSON yip-core's key backup expects (#114)
/// and unwraps its replies. Pure, so it is unit-tested without the Rust
/// library. The backup is the desktop app's sealed `.yipkeys` format; the
/// recovery phrase is never stored.
public enum KeyBackupJson {
    private static func nonEmpty(_ s: String?) -> String? {
        guard let s = s, !s.isEmpty else { return nil }
        return s
    }

    /// The profile under yip-core's `NativeProfile` field names.
    public static func toNative(_ p: Profile) -> [String: Any] {
        var o: [String: Any] = [
            "id": p.id,
            "name": p.name,
            "network_id": p.networkId,
            "route_mode": p.routeMode.rawValue,
            "relays": p.relays,
        ]
        let optional: [(String, String?)] = [
            ("overlay_ip", p.overlayIp),
            ("endpoint", p.endpoint),
            ("ca_public", p.caPublic),
            ("cert", p.cert),
            ("roots", p.roots),
            ("local_private", p.localPrivate),
            ("local_pq_seed", p.localPqSeed),
            ("member_sign_private", p.memberSignPrivate),
            ("obf_psk", p.obfPsk),
            ("control_url", p.controlUrl),
            ("control_ticket", p.controlTicket),
            ("control_node_id", p.controlNodeId),
            ("directory_node_id", p.directoryNodeId),
        ]
        for (key, value) in optional {
            if let v = nonEmpty(value) { o[key] = v }
        }
        return o
    }

    /// A restored profile as the app stores it.
    public static func fromNative(_ o: [String: Any]) throws -> Profile {
        func str(_ key: String) -> String? { nonEmpty(o[key] as? String) }
        guard let id = o["id"] as? String, let name = o["name"] as? String,
              let networkId = o["network_id"] as? String else {
            throw KeyBackupError("The restored profile is incomplete")
        }
        let modeRaw = str("route_mode") ?? RouteMode.meshOnly.rawValue
        guard let mode = RouteMode(rawValue: modeRaw) else {
            throw KeyBackupError("Unknown route mode in the backup")
        }
        return Profile(
            id: id,
            name: name,
            networkId: networkId,
            overlayIp: str("overlay_ip") ?? "",
            endpoint: str("endpoint") ?? "",
            routeMode: mode,
            caPublic: str("ca_public"),
            cert: str("cert"),
            roots: str("roots"),
            localPrivate: str("local_private"),
            localPqSeed: str("local_pq_seed"),
            memberSignPrivate: str("member_sign_private"),
            obfPsk: str("obf_psk"),
            controlUrl: str("control_url"),
            controlTicket: str("control_ticket"),
            controlNodeId: str("control_node_id"),
            directoryNodeId: str("directory_node_id"),
            relays: o["relays"] as? [String] ?? []
        )
    }

    /// The value of an `{"ok":true}` reply; throws the error of any other.
    public static func unwrap(_ reply: String?) throws -> Any? {
        guard let reply = reply, let data = reply.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw KeyBackupError("Key backup is unavailable in this build")
        }
        if obj["ok"] as? Bool == true {
            let value = obj["value"]
            return value is NSNull ? nil : value
        }
        throw KeyBackupError(obj["error"] as? String ?? "Key backup failed")
    }

    /// A request as JSON text.
    public static func request(_ op: String, _ fields: [String: Any] = [:]) throws -> String {
        var o = fields
        o["op"] = op
        let data = try JSONSerialization.data(withJSONObject: o)
        guard let text = String(data: data, encoding: .utf8) else {
            throw KeyBackupError("Cannot encode the request")
        }
        return text
    }
}
