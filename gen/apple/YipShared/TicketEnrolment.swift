import Foundation

/// Where a ticket came from: a link can be opened by any app or web page.
public enum TicketSource: Equatable {
    case qrCode
    case link
}

/// What adding a ticket would do, shown before anything changes.
///
/// `profile` always has a fresh random id, so a ticket can never name, and
/// so replace, a profile that exists. `sameNetwork` and `sameName` list the
/// existing profiles it could be mistaken for; adding then needs an
/// explicit confirmation.
public struct TicketPreview: Equatable, Identifiable {
    public let profile: Profile
    public let source: TicketSource
    public let sameNetwork: [String]
    public let sameName: [String]
    public let routeModeNote: String?

    public var id: String { profile.id }

    public var needsLookAlikeConfirmation: Bool {
        !sameNetwork.isEmpty || !sameName.isEmpty
    }

    public var keysIncluded: Bool {
        !(profile.localPrivate ?? "").isEmpty || !(profile.memberSignPrivate ?? "").isEmpty
    }
}

/// Why an enrolled profile was not added.
public enum EnrolError: LocalizedError, Equatable {
    case idExists
    /// The stored profiles couldn't be read; the text says so.
    case profilesUnreadable(String)

    public var errorDescription: String? {
        switch self {
        case .idExists:
            return "A profile with this id already exists. It was not replaced."
        case .profilesUnreadable(let why):
            return why
        }
    }
}

public enum TicketEnrolment {
    /// A random profile id: 16 bytes from the system's secure random
    /// generator, in hex.
    public static func randomProfileId() -> String {
        var rng = SystemRandomNumberGenerator()
        return (0..<16).map { _ in String(format: "%02x", UInt8.random(in: 0...255, using: &rng)) }
            .joined()
    }

    public static func preview(
        _ ticket: ParsedTicket,
        existing: [Profile],
        source: TicketSource,
        newId: () -> String = randomProfileId
    ) -> TicketPreview {
        // The ticket's own id is not used: the new profile gets a fresh one.
        let profile = Profile(
            id: newId(),
            name: ticket.name,
            networkId: ticket.networkId,
            overlayIp: ticket.overlayIp,
            endpoint: ticket.endpoint,
            routeMode: RouteMode.from(ticket.routeMode),
            caPublic: ticket.caPublic,
            cert: ticket.cert,
            roots: ticket.roots,
            localPrivate: ticket.localPrivate,
            localPqSeed: ticket.localPqSeed,
            memberSignPrivate: ticket.memberSignPrivate,
            obfPsk: ticket.obfPsk,
            controlUrl: ticket.controlUrl,
            controlTicket: ticket.controlTicket,
            relays: ticket.relays
        )
        let net = profile.networkId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let name = profile.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return TicketPreview(
            profile: profile,
            source: source,
            sameNetwork: existing
                .filter { !net.isEmpty && $0.networkId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == net }
                .map { displaySafe($0.name) },
            sameName: existing
                .filter { $0.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == name }
                .map { displaySafe($0.name) },
            routeModeNote: RouteMode.from(ticket.routeMode).isAvailable
                ? nil : "not available yet, connects mesh-only"
        )
    }

    /// The profile list with `profile` added. A profile with the same id is
    /// never replaced.
    public static func adding(_ profile: Profile, to profiles: [Profile]) -> Result<[Profile], EnrolError> {
        if profiles.contains(where: { $0.id == profile.id }) {
            return .failure(.idExists)
        }
        return .success(profiles + [profile])
    }

    /// Ticket text as yip-core's display_safe shows it: printable ASCII as
    /// it is, a backslash doubled, every other character (non-ASCII letters,
    /// bidi overrides, control characters) as \u{xxxx}, cut at 160
    /// characters. Tested against yip-core's shared vectors.
    public static func displaySafe(_ raw: String) -> String {
        let scalars = Array(raw.unicodeScalars)
        var out = ""
        for scalar in scalars.prefix(maxShown) {
            if scalar == "\\" {
                out += "\\\\"
            } else if (0x20...0x7e).contains(scalar.value) {
                out.unicodeScalars.append(scalar)
            } else {
                out += "\\u{" + String(format: "%04x", scalar.value) + "}"
            }
        }
        if scalars.count > maxShown {
            out += "... (+\(scalars.count - maxShown) chars)"
        }
        return out
    }

    static let maxShown = 160

    /// Whether `raw` has characters outside printable ASCII, shown escaped.
    public static func hasUnusualCharacters(_ raw: String) -> Bool {
        raw.unicodeScalars.contains { !(0x20...0x7e).contains($0.value) }
    }

    /// yip-core's network-ID rule: 1 to 64 ASCII letters, digits, '.', '_'
    /// or '-', starting with a letter or digit.
    public static func isValidNetworkId(_ id: String) -> Bool {
        let bytes = Array(id.utf8)
        func alnum(_ b: UInt8) -> Bool {
            (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a)
        }
        guard !bytes.isEmpty, bytes.count <= 64, alnum(bytes[0]) else { return false }
        return bytes.allSatisfy { alnum($0) || $0 == 0x2e || $0 == 0x5f || $0 == 0x2d }
    }
}

/// The active profile at start: only the one whose id was stored. With "no
/// active profile" stored, no id stored, or an id that matches nothing, no
/// profile is active: the app never picks one by itself, so a profile added
/// without switching never becomes active unasked.
public enum ActiveProfileChoice {
    /// Stored as the active profile id when no profile is active.
    public static let noActiveProfile = "-"

    /// The active profile after removing the one with `id`: none when it
    /// was the active one (never another profile picked by itself), else
    /// unchanged.
    public static func afterRemoving(_ id: String, active: Profile?) -> Profile? {
        active?.id == id ? nil : active
    }

    public static func choose(_ profiles: [Profile], storedId: String?) -> Profile? {
        guard let id = storedId, !id.isEmpty, id != noActiveProfile else { return nil }
        return profiles.first { $0.id == id }
    }
}

/// The one yip:// link preview on screen. While it is shown a new link is
/// ignored (with a notice), and confirming acts only on the preview that was
/// displayed, so the user never adds anything other than what they read.
public struct PendingLinkGate: Equatable {
    public private(set) var shown: TicketPreview?
    public private(set) var notice: String?

    public static let ignored =
        "Another yip:// link was opened while this one is shown. It was ignored: decide on this one first."

    public init() {}

    /// True when a preview is shown, or another ticket preview (the QR
    /// scanner's) is open: the new link is then ignored.
    public mutating func ignoreIfBusy(otherPreviewOpen: Bool = false) -> Bool {
        if shown != nil {
            notice = Self.ignored
            return true
        }
        return otherPreviewOpen
    }

    public mutating func show(_ preview: TicketPreview, otherPreviewOpen: Bool = false) {
        if ignoreIfBusy(otherPreviewOpen: otherPreviewOpen) { return }
        shown = preview
        notice = nil
    }

    /// The preview to add when the user confirmed `displayed`, or nil.
    public mutating func take(_ displayed: TicketPreview) -> TicketPreview? {
        guard shown == displayed else { return nil }
        shown = nil
        notice = nil
        return displayed
    }

    public mutating func cancel() {
        shown = nil
        notice = nil
    }
}

/// What the main tunnel button does.
public enum MainButtonAction: Equatable {
    case toggle, disconnect, openProfiles, openScanner

    /// With an active profile the button connects or disconnects. Without
    /// one it still stops a running or starting tunnel (after the active
    /// profile was removed, say), else opens the profile list when there
    /// are profiles, and the scanner only when there are none.
    public static func decide(tunnelRunning: Bool, hasActiveProfile: Bool, hasProfiles: Bool) -> MainButtonAction {
        if hasActiveProfile { return .toggle }
        if tunnelRunning { return .disconnect }
        return hasProfiles ? .openProfiles : .openScanner
    }
}

/// Which profile a running tunnel belongs to. The tunnel keeps the profile
/// it was started with even when the user switches the active profile, and
/// removing that profile stops it.
public enum TunnelProfile {
    /// The profile id in a tunnel config ("id"), nil for a config not made
    /// from a profile.
    public static func profileId(fromConfig json: String?) -> String? {
        guard let data = json?.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let id = object["id"] as? String,
              !id.trimmingCharacters(in: .whitespaces).isEmpty
        else { return nil }
        return id
    }

    /// The tunnel's profile id after a status change: cleared when no tunnel
    /// runs, else kept, or taken from the saved config when the tunnel runs
    /// without this process starting it (app relaunch).
    public static func idAfterStatus(_ current: String?, running: Bool, savedConfig: () -> String?) -> String? {
        guard running else { return nil }
        return current ?? profileId(fromConfig: savedConfig())
    }

    /// Whether removing profile `id` stops the tunnel: it was started with
    /// that profile, whatever the active profile is by now.
    public static func removalStops(_ id: String, tunnelProfileId: String?) -> Bool {
        tunnelProfileId == id
    }

    /// The profile whose address is shown: the one the tunnel runs on, else
    /// the active one.
    public static func shown(_ profiles: [Profile], active: Profile?, tunnelProfileId: String?, tunnelRunning: Bool) -> Profile? {
        guard tunnelRunning, let id = tunnelProfileId else { return active }
        return profiles.first { $0.id == id }
    }

    /// What the tunnel screen says while the tunnel runs on a profile other
    /// than the active one, nil otherwise.
    public static func notice(connected: Bool, tunnel: Profile?, active: Profile?) -> String? {
        guard let tunnel, tunnel.id != active?.id else { return nil }
        let safe = TicketEnrolment.displaySafe
        let state = connected ? "Connected to" : "Connecting to"
        let next = active.map { " Disconnect and connect again to use \"\(safe($0.name))\"." } ?? ""
        return "\(state) \"\(safe(tunnel.name))\".\(next)"
    }

    /// Whether restoring profile `id` affects the running tunnel (so it
    /// needs a reconnect): it was started with that profile, whatever the
    /// active profile is by now.
    public static func restoreNeedsReconnect(_ id: String, tunnelProfileId: String?, tunnelRunning: Bool) -> Bool {
        tunnelRunning && tunnelProfileId == id
    }

    /// Whether the saved tunnel config belongs to a profile that no longer
    /// exists: it is then deleted, so on-demand or a system start can't
    /// bring that tunnel back.
    public static func configIsOrphaned(_ json: String?, remainingProfileIds: [String]) -> Bool {
        guard let id = profileId(fromConfig: json) else { return false }
        return !remainingProfileIds.contains(id)
    }
}
