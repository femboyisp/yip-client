import SwiftUI
import YipShared

/// The preview shown before a ticket from a QR code or a yip:// link is
/// added. Nothing is stored until the user picks "Add" or "Add and switch to
/// it", and only the second one changes the active profile.
struct TicketPreviewView: View {
    let preview: TicketPreview
    var notice: String? = nil
    let onAdd: (_ switchTo: Bool) -> Void
    let onCancel: () -> Void

    @State private var lookAlikeConfirmed = false

    private var canAdd: Bool {
        !preview.needsLookAlikeConfirmation || lookAlikeConfirmed
    }

    private func safe(_ s: String) -> String { TicketEnrolment.displaySafe(s) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    Image(systemName: "qrcode")
                        .font(.system(size: 22))
                        .foregroundColor(.neonOrange)
                    Text("Add mesh network?")
                        .font(.system(size: 17, weight: .bold))
                        .foregroundColor(.textPrimary)
                    Spacer()
                }

                if let notice {
                    note(notice, .warningYellow)
                        .accessibilityIdentifier("ticket-ignored-link")
                }
                if preview.source == .link {
                    note(
                        "This was opened from a link. Any app or web page can open one: add it only if you expected it.",
                        .warningYellow
                    )
                }

                let p = preview.profile
                VStack(spacing: 8) {
                    paramRow("Name", safe(p.name))
                    paramRow("Network ID", safe(p.networkId), mono: true)
                    paramRow(
                        "Route mode",
                        preview.routeModeNote.map { "\(p.routeMode.rawValue) (\($0))" } ?? p.routeMode.rawValue
                    )
                    paramRow(
                        "Endpoint",
                        p.endpoint.isEmpty ? "Dynamic peer exchange" : safe(p.endpoint),
                        mono: !p.endpoint.isEmpty
                    )
                    paramRow("Overlay IP", safe(p.overlayIp), mono: true)
                    paramRow("Private keys", preview.keysIncluded ? "included" : "none")
                    paramRow("Certificate", included(p.cert))
                    paramRow("CA key", included(p.caPublic))
                    paramRow("Roots", included(p.roots))
                    paramRow("Control ticket", included(p.controlTicket))
                    paramRow("Obfuscation key", included(p.obfPsk))
                    if let url = p.controlUrl, !url.isEmpty {
                        paramRow("Control URL", safe(url), mono: true)
                    }
                    if !p.relays.isEmpty {
                        paramRow("Relays", p.relays.map { safe($0) }.joined(separator: ", "), mono: true)
                    }
                }
                .padding(12)
                .background(Color.surfaceElevated)
                .cornerRadius(8)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1))

                if TicketEnrolment.hasUnusualCharacters(p.name) {
                    note(
                        "The name has characters other than plain ASCII letters, digits and punctuation, shown as \\u{...}. Letters from other alphabets can imitate another name: check it is the one you expect.",
                        .warningYellow
                    )
                }
                note("It is added as a new profile. No existing profile is replaced.", .textSecondary)
                if !preview.sameNetwork.isEmpty {
                    note(
                        "You already have a profile for this network: \(preview.sameNetwork.joined(separator: ", ")).",
                        .disconnectedRed
                    )
                }
                if !preview.sameName.isEmpty {
                    note(
                        "You already have a profile with this name: \(preview.sameName.joined(separator: ", ")).",
                        .disconnectedRed
                    )
                }
                if preview.needsLookAlikeConfirmation {
                    Toggle("I want a second profile like this one", isOn: $lookAlikeConfirmed)
                        .font(.system(size: 12))
                        .foregroundColor(.textPrimary)
                        .accessibilityIdentifier("ticket-lookalike-confirm")
                }

                button("Add", primary: false) { onAdd(false) }
                    .accessibilityIdentifier("ticket-add")
                button("Add and switch to it", primary: true) { onAdd(true) }
                    .accessibilityIdentifier("ticket-add-switch")
                Button("Cancel", action: onCancel)
                    .font(.system(size: 14, weight: .medium))
                    .foregroundColor(.textSecondary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
            }
            .padding(20)
        }
        .background(Color.surfaceCard)
        .cornerRadius(16)
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(Color.cardBorder, lineWidth: 1))
    }

    private func included(_ value: String?) -> String {
        (value ?? "").isEmpty ? "none" : "included"
    }

    private func note(_ text: String, _ color: Color) -> some View {
        Text(text)
            .font(.system(size: 12))
            .foregroundColor(color)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func paramRow(_ label: String, _ value: String, mono: Bool = false) -> some View {
        HStack(alignment: .top) {
            Text(label)
                .font(.system(size: 11))
                .foregroundColor(.textSecondary)
            Spacer()
            Text(value)
                .font(mono ? .system(size: 11, design: .monospaced) : .system(size: 11))
                .foregroundColor(.textPrimary)
                .multilineTextAlignment(.trailing)
        }
    }

    private func button(_ title: String, primary: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 14, weight: .bold))
                .foregroundColor(primary ? .oledBlack : .neonOrange)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .background(primary ? Color.neonOrange : Color.clear)
                .cornerRadius(8)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1))
        }
        .disabled(!canAdd)
        .opacity(canAdd ? 1 : 0.4)
    }
}
