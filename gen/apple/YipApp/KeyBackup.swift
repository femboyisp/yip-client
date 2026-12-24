import Foundation
import YipShared
#if canImport(CYipCore)
import CYipCore
#endif

/// A sealed backup file ready to save.
struct SealedBackupFile {
    let fileName: String
    let contents: String
    let fingerprint: String
}

struct BackupQuizQuestion: Identifiable {
    let slot: Int
    let options: [String]
    var id: Int { slot }
}

/// The key-backup calls (#114), over the shared Rust code and the desktop
/// app's `.yipkeys` format. Every call derives a BIP-39 seed: run them off
/// the main thread. The phrase is never stored.
enum KeyBackup {
    private static func call(_ op: String, _ fields: [String: Any] = [:]) throws -> Any? {
        let request = try KeyBackupJson.request(op, fields)
        #if canImport(CYipCore)
        let reply: String? = request.withCString { ptr in
            guard let out = yip_mobile_key_backup(ptr) else { return nil }
            defer { yip_mobile_tunnel_free_string(out) }
            return String(cString: out)
        }
        return try KeyBackupJson.unwrap(reply)
        #else
        return try KeyBackupJson.unwrap(nil)
        #endif
    }

    private static func object(_ v: Any?) throws -> [String: Any] {
        guard let o = v as? [String: Any] else { throw KeyBackupError("Unexpected key backup reply") }
        return o
    }

    static func generatePhrase() throws -> String {
        guard let phrase = try object(call("generate_phrase"))["phrase"] as? String else {
            throw KeyBackupError("No phrase returned")
        }
        return phrase
    }

    static func quiz(_ phrase: String) throws -> [BackupQuizQuestion] {
        let qs = try object(call("quiz", ["phrase": phrase]))["questions"] as? [[String: Any]] ?? []
        return qs.compactMap { q in
            guard let slot = q["slot"] as? Int, let opts = q["options"] as? [String] else { return nil }
            return BackupQuizQuestion(slot: slot, options: opts)
        }
    }

    static func seal(_ profile: Profile, phrase: String, passphrase: String, answers: [(Int, String)]) throws -> SealedBackupFile {
        let v = try object(call("seal", [
            "profile": KeyBackupJson.toNative(profile),
            "phrase": phrase,
            "passphrase": passphrase,
            "quiz_answers": answers.map { [$0.0, $0.1] as [Any] },
        ]))
        guard let name = v["file_name"] as? String, let contents = v["contents"] as? String,
              let fp = v["fingerprint"] as? String else {
            throw KeyBackupError("Unexpected seal reply")
        }
        return SealedBackupFile(fileName: name, contents: contents, fingerprint: fp)
    }

    /// Reopens the saved file with the retyped phrase; returns the status to store.
    static func verify(_ profile: Profile, backup: String, phrase: String, passphrase: String) throws -> [String: Any] {
        try object(call("verify", [
            "profile": KeyBackupJson.toNative(profile),
            "backup": backup,
            "phrase": phrase,
            "passphrase": passphrase,
        ]))
    }

    /// Whether `profile`'s current keys are in a verified backup, and when.
    static func status(_ profile: Profile, stored: [String: Any]?) throws -> (Bool, String?) {
        var fields: [String: Any] = ["profile": KeyBackupJson.toNative(profile)]
        if let stored = stored { fields["stored"] = stored }
        let v = try object(call("status", fields))
        return (v["backed_up"] as? Bool ?? false, v["verified_at"] as? String)
    }

    static func preview(backup: String, phrase: String, passphrase: String, profiles: [Profile]) throws -> [String: Any] {
        try object(call("preview", [
            "backup": backup,
            "phrase": phrase,
            "passphrase": passphrase,
            "profiles": profiles.map(KeyBackupJson.toNative),
        ]))
    }

    static func restore(
        backup: String, phrase: String, passphrase: String,
        preview: [String: Any], replaceExisting: Bool, profiles: [Profile]
    ) throws -> (Profile, [String: Any]) {
        let existing = preview["existing"] as? [String: Any]
        let v = try object(call("restore", [
            "backup": backup,
            "phrase": phrase,
            "passphrase": passphrase,
            "backup_hash": preview["backup_hash"] as? String ?? "",
            "existing_profile_hash": (existing?["profile_hash"] as? String).map { $0 as Any } ?? NSNull(),
            "replace_existing": replaceExisting,
            "profiles": profiles.map(KeyBackupJson.toNative),
        ]))
        guard let p = v["profile"] as? [String: Any], let status = v["status"] as? [String: Any] else {
            throw KeyBackupError("Unexpected restore reply")
        }
        return (try KeyBackupJson.fromNative(p), status)
    }
}

/// Backup statuses and the one-time notice about the deleted old phrase.
enum KeyBackupStore {
    static let legacyNoticeKey = "yip.legacyPhraseDeletedNotice"

    /// Deletes the phrase older versions stored (#114). It was never tied
    /// to the profile keys, so it could not restore anything. Only that item
    /// is removed.
    static func deleteLegacyPhrase(vault: KeychainVault) {
        if (try? vault.loadSecret(key: KeychainVault.KnownKey.nodeIdentitySeed)) != nil {
            try? vault.deleteSecretIfExists(key: KeychainVault.KnownKey.nodeIdentitySeed)
            UserDefaults.standard.set(true, forKey: legacyNoticeKey)
        }
    }

    static func saveStatus(_ status: [String: Any], profileId: String, vault: KeychainVault) throws {
        let data = try JSONSerialization.data(withJSONObject: status)
        try vault.saveSecret(key: "key_backup_status_\(profileId)", secretData: data)
    }

    static func loadStatus(profileId: String, vault: KeychainVault) -> [String: Any]? {
        guard let data = try? vault.loadSecret(key: "key_backup_status_\(profileId)") else { return nil }
        return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }
}
