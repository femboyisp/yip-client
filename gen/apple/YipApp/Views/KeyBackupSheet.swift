import SwiftUI
import UniformTypeIdentifiers
import YipShared
#if canImport(UIKit)
import UIKit
#endif

/// The backup file as a document for the exporter.
struct BackupDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.data] }
    var text: String
    init(text: String) { self.text = text }
    init(configuration: ReadConfiguration) throws {
        text = String(decoding: configuration.file.regularFileContents ?? Data(), as: UTF8.self)
    }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}

/// Largest backup file read (matches yip-core's MAX_BACKUP_BYTES).
private let maxBackupBytes = 256 * 1024

/// Reads at most `maxBackupBytes`: an oversized file is refused after one
/// byte past the limit, not after reading all of it. Call it off the main
/// thread.
private func readBackup(_ url: URL) throws -> String {
    let scoped = url.startAccessingSecurityScopedResource()
    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
    do {
        let data = try BoundedRead.read(contentsOf: url, limit: maxBackupBytes)
        return String(decoding: data, as: UTF8.self)
    } catch is BoundedRead.TooLarge {
        throw KeyBackupError("The file is too large to be a key backup")
    }
}

/// A text field for the phrase or passphrase: no autocorrect, predictive
/// text or capitalisation. iOS has no switch to turn off Keychain autofill;
/// the one-time-code content type keeps password suggestions off the field
/// in practice, which is a mitigation, not a guarantee.
private struct SecretField: View {
    let title: String
    @Binding var text: String
    var hidden = false
    var body: some View {
        Group {
            if hidden {
                SecureField(title, text: $text)
            } else {
                TextField(title, text: $text, axis: .vertical)
            }
        }
        .autocorrectionDisabled(true)
        #if os(iOS)
        .textInputAutocapitalization(.never)
        .keyboardType(.asciiCapable)
        .textContentType(.oneTimeCode)
        #endif
        .privacySensitive()
        .font(.system(size: 13, design: .monospaced))
        .padding(10)
        .background(Color.oledBlack)
        .cornerRadius(8)
    }
}

private enum Step { case menu, phrase, quiz, save, verify, done, restoreOpen, restorePreview }

/// Key backup and restore (#114), over the desktop app's `.yipkeys` format.
/// The phrase lives only in this view's state: never stored, never on the
/// clipboard, gone when the sheet closes. It is covered when the app leaves
/// the foreground (app switcher) and while the screen is being captured.
struct KeyBackupSheet: View {
    @ObservedObject var vpn: VpnManager
    var onClose: () -> Void

    @Environment(\.scenePhase) private var scenePhase
    @State private var captured = false
    @State private var screenshotWarning = false

    @State private var step: Step = .menu
    @State private var busy = false
    @State private var error: String?
    @State private var notice: String?

    @State private var phrase = ""
    @State private var passphrase = ""
    @State private var quiz: [BackupQuizQuestion] = []
    @State private var answers: [Int: String] = [:]
    @State private var sealed: SealedBackupFile?
    @State private var exporting = false
    @State private var savedURL: URL?
    @State private var retyped = ""
    @State private var retypedPass = ""

    @State private var importing = false
    @State private var backupText = ""
    @State private var preview: [String: Any]?
    @State private var snapshot: [Profile] = []
    @State private var confirmReplace = false
    @State private var restoredDone = false

    private var vault: KeychainVault { KeychainVault() }

    var body: some View {
        ZStack {
            Color.surfaceElevated.ignoresSafeArea()
            ScrollView { content.padding(20) }
            if scenePhase != .active || captured {
                Color.oledBlack.ignoresSafeArea()
                Text(captured
                     ? "The screen is being recorded or mirrored. The recovery phrase is hidden until that stops."
                     : "Hidden")
                    .foregroundColor(.warningYellow)
                    .padding()
            }
        }
        #if canImport(UIKit)
        .onAppear { captured = UIScreen.main.isCaptured }
        .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
            captured = UIScreen.main.isCaptured
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.userDidTakeScreenshotNotification)) { _ in
            screenshotWarning = true
        }
        #endif
        .fileExporter(
            isPresented: $exporting,
            document: sealed.map { BackupDocument(text: $0.contents) },
            contentType: .data,
            defaultFilename: sealed?.fileName ?? "backup.yipkeys"
        ) { result in
            switch result {
            case .success(let url):
                savedURL = url
                step = .verify
            case .failure(let e):
                error = e.localizedDescription
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
            switch result {
            case .success(let url):
                // Read off the main thread; the state changes on it.
                busy = true
                error = nil
                DispatchQueue.global(qos: .userInitiated).async {
                    let result = Result { try readBackup(url) }
                    DispatchQueue.main.async {
                        busy = false
                        switch result {
                        case .success(let text):
                            backupText = text
                            step = .restoreOpen
                        case .failure(let failure):
                            self.error = failure.localizedDescription
                        }
                    }
                }
            case .failure(let e):
                error = e.localizedDescription
            }
        }
    }

    private func run(_ work: @escaping () throws -> Void) {
        busy = true
        error = nil
        DispatchQueue.global(qos: .userInitiated).async {
            var failure: String?
            do { try work() } catch { failure = error.localizedDescription }
            DispatchQueue.main.async {
                if let failure = failure { error = failure }
                busy = false
            }
        }
    }

    private func onMain(_ f: @escaping () -> Void) { DispatchQueue.main.async(execute: f) }

    @ViewBuilder private var content: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Key backup").font(.system(size: 18, weight: .bold)).foregroundColor(.textPrimary)
            if screenshotWarning {
                line("A screenshot was taken. If it shows your recovery phrase, delete it, and start over with a new phrase.", .warningYellow)
            }
            if let error = error { line(error, .disconnectedRed) }
            if let notice = notice { line(notice, .warningYellow) }

            switch step {
            case .menu: menu
            case .phrase:
                line("Write these 24 words down on paper, in order. They are not copied anywhere. iOS cannot block screenshots: do not take one.")
                phraseBox
                button("I WROTE THEM DOWN") {
                    let p = phrase
                    run {
                        let q = try KeyBackup.quiz(p)
                        onMain { quiz = q; answers = [:]; step = .quiz }
                    }
                }
            case .quiz: quizView
            case .save:
                line("Save the backup file somewhere off this phone (iCloud Drive, a drive or another device).")
                button("SAVE BACKUP FILE") { exporting = true }
            case .verify: verifyView
            case .done:
                if !restoredDone {
                    line("Verified. Keep the file and the paper copy in different places.", .connectedGreen)
                }
                button("CLOSE") { onClose() }
            case .restoreOpen:
                SecretField(title: "Recovery phrase", text: $retyped)
                SecretField(title: "Extra passphrase, if set", text: $retypedPass, hidden: true)
                button("OPEN BACKUP", enabled: !retyped.isEmpty) {
                    vpn.retryLoadingProfiles()
                    let (text, ph, pass, profiles) = (backupText, retyped, retypedPass, vpn.profiles)
                    run {
                        let pv = try KeyBackup.preview(backup: text, phrase: ph, passphrase: pass, profiles: profiles)
                        onMain { preview = pv; snapshot = profiles; confirmReplace = false; step = .restorePreview }
                    }
                }
            case .restorePreview: restorePreview
            }
        }
    }

    @ViewBuilder private var menu: some View {
        line("A backup is a file holding this profile's private keys, locked with a new 24-word recovery phrase. You need both the file and the phrase to restore. The phrase is shown once and never stored on this phone.")
        if let p = vpn.activeProfile, !(p.localPrivate ?? "").isEmpty, !(p.memberSignPrivate ?? "").isEmpty {
            button("BACK UP \"\(p.name)\"") {
                run {
                    let ph = try KeyBackup.generatePhrase()
                    onMain { phrase = ph; step = .phrase }
                }
            }
        } else {
            line("The selected profile holds no private keys, so there is nothing to back up.")
        }
        button("RESTORE FROM A BACKUP FILE") { importing = true }
    }

    private var phraseBox: some View {
        let words = phrase.split(separator: " ").map(String.init)
        return VStack(alignment: .leading, spacing: 4) {
            ForEach(Array(stride(from: 0, to: words.count, by: 3)), id: \.self) { i in
                Text((i..<min(i + 3, words.count)).map { "\($0 + 1). \(words[$0])" }.joined(separator: "   "))
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundColor(.textPrimary)
            }
        }
        .privacySensitive()
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.oledBlack)
        .cornerRadius(12)
    }

    @ViewBuilder private var quizView: some View {
        line("Pick the right word for each position.")
        ForEach(quiz) { q in
            line("Word #\(q.slot)")
            HStack {
                ForEach(q.options, id: \.self) { opt in
                    Button(opt) { answers[q.slot] = opt }
                        .font(.system(size: 12, design: .monospaced))
                        .padding(6)
                        .background(answers[q.slot] == opt ? Color.neonOrange : Color.clear)
                        .foregroundColor(answers[q.slot] == opt ? .oledBlack : .textPrimary)
                        .cornerRadius(6)
                }
            }
        }
        SecretField(title: "Optional extra passphrase", text: $passphrase, hidden: true)
        button("SEAL THE KEYS", enabled: answers.count == quiz.count) {
            guard let profile = vpn.activeProfile else { return }
            let picked = quiz.map { ($0.slot, answers[$0.slot] ?? "") }
            let (ph, pass) = (phrase, passphrase)
            run {
                let file = try KeyBackup.seal(profile, phrase: ph, passphrase: pass, answers: picked)
                onMain { sealed = file; step = .save }
            }
        }
        button("START OVER WITH A NEW PHRASE") { phrase = ""; passphrase = ""; step = .menu }
    }

    @ViewBuilder private var verifyView: some View {
        line("Type the 24 words again from your paper copy. The saved file is read back and opened with them; only then is this profile marked as backed up.")
        SecretField(title: "Recovery phrase", text: $retyped)
        SecretField(title: "Extra passphrase, if you set one", text: $retypedPass, hidden: true)
        button("VERIFY SAVED FILE", enabled: !retyped.isEmpty) {
            guard let url = savedURL else { return }
            // Verify against the profile as it is now, not as it was sealed.
            guard let profile = vpn.profiles.first(where: { $0.id == vpn.activeProfile?.id }) else {
                error = "The profile was removed"
                return
            }
            let (ph, pass, v) = (retyped.trimmingCharacters(in: .whitespacesAndNewlines), retypedPass, vault)
            run {
                let text = try readBackup(url)
                let status = try KeyBackup.verify(profile, backup: text, phrase: ph, passphrase: pass)
                try KeyBackupStore.saveStatus(status, profileId: profile.id, vault: v)
                onMain {
                    phrase = ""; passphrase = ""; retyped = ""; retypedPass = ""
                    vpn.objectWillChange.send()
                    step = .done
                }
            }
        }
    }

    @ViewBuilder private var restorePreview: some View {
        if let pv = preview {
            line("Backup of \"\(pv["profile_name"] as? String ?? "")\", network \(pv["network_id"] as? String ?? "")")
            line("Made \(pv["created_at"] as? String ?? ""), key fingerprint \(pv["fingerprint"] as? String ?? "")")
            ForEach(Array(((pv["settings"] as? [[String: Any]]) ?? []).enumerated()), id: \.offset) { _, s in
                line("\((s["field"] as? String ?? "").uppercased()): \(s["value"] as? String ?? "")")
            }
            let reset = (pv["reset_settings"] as? [String]) ?? []
            if !reset.isEmpty {
                line("Some settings in this backup are invalid. The keys are restored; these are reset:", .warningYellow)
                ForEach(Array(reset.enumerated()), id: \.offset) { _, r in line(r, .warningYellow) }
            }
            let unknown = (pv["unknown_fields"] as? [String]) ?? []
            if !unknown.isEmpty {
                line("Made by a newer app. This version drops these settings: \(unknown.joined(separator: ", "))", .warningYellow)
            }
            let extra = (pv["extra_secrets"] as? [String]) ?? []
            if pv["existing"] as? [String: Any] == nil && !extra.isEmpty {
                line("Besides the private keys, this backup also holds: \(extra.joined(separator: ", ")) (not shown).")
            }
            let notKept = (pv["not_kept"] as? [[String: Any]]) ?? []
            if !notKept.isEmpty {
                line("Not kept on this phone (this app has no such setting):", .warningYellow)
                ForEach(Array(notKept.enumerated()), id: \.offset) { _, d in
                    line("\((d["field"] as? String ?? "").uppercased()): backup \(d["backup"] as? String ?? ""), kept \(d["current"] as? String ?? "")", .warningYellow)
                }
            }
            if !((pv["similar_profiles"] as? [Any]) ?? []).isEmpty {
                line("Other profiles share this backup's name or network. Check it is the one you meant.", .warningYellow)
            }
            let existing = pv["existing"] as? [String: Any]
            if let existing = existing {
                let same = existing["same_keys"] as? Bool ?? false
                line(same ? "A profile with this id exists with the same keys."
                          : "A profile with this id exists with DIFFERENT keys. Restoring replaces them.",
                     same ? .textSecondary : .disconnectedRed)
                ForEach(Array(((existing["differences"] as? [[String: Any]]) ?? []).enumerated()), id: \.offset) { _, d in
                    line("\((d["field"] as? String ?? "").uppercased()): now \(d["current"] as? String ?? ""), backup \(d["backup"] as? String ?? "")")
                }
            }
            let needsConfirm = existing?["needs_confirmation"] as? Bool ?? false
            if needsConfirm {
                Toggle("Replace \"\(existing?["profile_name"] as? String ?? "")\" with the backup", isOn: $confirmReplace)
                    .foregroundColor(.textPrimary)
            }
            button("RESTORE", enabled: !needsConfirm || confirmReplace) {
                let (text, ph, pass, snap, replace, v) = (backupText, retyped, retypedPass, snapshot, confirmReplace, vault)
                run {
                    let (profile, status) = try KeyBackup.restore(
                        backup: text, phrase: ph, passphrase: pass,
                        preview: pv, replaceExisting: replace, profiles: snap)
                    // Saving touches VpnManager, which lives on the main actor.
                    var saveError: Error?
                    var reconnect = false
                    let manager = vpn
                    DispatchQueue.main.sync {
                        MainActor.assumeIsolated {
                            do {
                                reconnect = try manager.saveRestoredProfile(snapshot: snap, profile: profile)
                            } catch {
                                saveError = error
                            }
                        }
                    }
                    if let saveError = saveError { throw saveError }
                    // The profile is saved now: a status failure must not
                    // read as a failed restore.
                    var statusError: String?
                    do {
                        try KeyBackupStore.saveStatus(status, profileId: profile.id, vault: v)
                    } catch {
                        statusError = error.localizedDescription
                    }
                    onMain {
                        retyped = ""; retypedPass = ""
                        var text = reconnect
                            ? "Restored. This profile is connected: disconnect and connect again to use the restored keys."
                            : "Restored."
                        if let statusError = statusError {
                            text += " The backup status could not be saved (\(statusError)), so the profile may read as not backed up."
                        }
                        notice = text
                        restoredDone = true
                        step = .done
                    }
                }
            }
        }
    }

    private func line(_ text: String, _ color: Color = .textSecondary) -> some View {
        Text(text).font(.system(size: 13)).foregroundColor(color)
    }

    private func button(_ title: String, enabled: Bool = true, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 12, weight: .bold, design: .monospaced))
                .foregroundColor(enabled && !busy ? .neonOrange : .textSecondary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .background(Color.surfaceCard)
                .cornerRadius(10)
        }
        .disabled(!enabled || busy)
    }
}
