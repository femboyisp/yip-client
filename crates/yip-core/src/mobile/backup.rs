//! Key backup for the native apps (#114): the same sealed `.yipkeys` format
//! as the desktop app ([`crate::key_backup`]), behind one JSON call so the C
//! and JNI ABIs stay a single function each.
//!
//! The recovery phrase is never stored: the app shows it, checks it with a
//! quiz, seals the profile's real keys under it into a file the user saves,
//! and asks for it again to verify that file. Restoring shows a preview first
//! and is bound to it, with the desktop app's confirmation rules.
//!
//! Requests are JSON objects with an `op` field; replies are
//! `{"ok":true,"value":...}` or `{"ok":false,"error":"..."}`.

use crate::key_backup::{
    backup_text_hash, display_safe, existing_profile_info, extra_secrets, key_fingerprint,
    open_key_backup, open_key_backup_detailed, profile_differences, profile_hash,
    seal_profile_keys, similar_profiles, trust_settings, SealedKeyBackup,
};
use crate::mnemonic::{
    create_backup_quiz, generate_node_mnemonic_full, verify_quiz_answers, KeyBackupFile,
    KeyBackupPreview, MnemonicBackupStatus, ProfileDifference,
};
use crate::profile::{Profile, RouteMode};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// The profile fields the native apps hold, under one set of names for both
/// apps. Each app maps its own model to and from this.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeProfile {
    pub id: String,
    pub name: String,
    pub network_id: String,
    #[serde(default)]
    pub overlay_ip: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub route_mode: Option<String>,
    #[serde(default)]
    pub ca_public: Option<String>,
    #[serde(default)]
    pub cert: Option<String>,
    #[serde(default)]
    pub roots: Option<String>,
    #[serde(default)]
    pub local_private: Option<String>,
    /// Absent in a backup of a device enrolled before it had one.
    #[serde(default)]
    pub local_pq_seed: Option<String>,
    #[serde(default)]
    pub member_sign_private: Option<String>,
    #[serde(default)]
    pub obf_psk: Option<String>,
    #[serde(default)]
    pub control_url: Option<String>,
    #[serde(default)]
    pub control_ticket: Option<String>,
    #[serde(default)]
    pub control_node_id: Option<String>,
    /// yipmesh.tech peer-directory node ID (#111). Optional in the backup.
    #[serde(default)]
    pub directory_node_id: Option<String>,
    #[serde(default)]
    pub relays: Vec<String>,
}

impl std::fmt::Debug for NativeProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeProfile")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("network_id", &self.network_id)
            .finish_non_exhaustive()
    }
}

impl Drop for NativeProfile {
    fn drop(&mut self) {
        for s in [
            &mut self.local_private,
            &mut self.local_pq_seed,
            &mut self.member_sign_private,
            &mut self.obf_psk,
            &mut self.control_ticket,
        ]
        .into_iter()
        .flatten()
        {
            s.zeroize();
        }
    }
}

fn non_empty(v: &Option<String>) -> Option<String> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

impl NativeProfile {
    /// The yip-core profile this stands for: the same fields the desktop
    /// app seals, everything else at its default.
    /// Fails only for a route mode yip-core does not know.
    pub fn to_profile(&self) -> Result<Profile, String> {
        let mode = match self.route_mode.as_deref().unwrap_or("MeshOnly") {
            "MeshOnly" => RouteMode::MeshOnly,
            "ExitNode" | "FullExitNode" => RouteMode::ExitNode,
            "SplitTunnel" => RouteMode::SplitTunnel,
            other => {
                return Err(format!(
                    "Unknown route mode \"{}\" in profile \"{}\"",
                    display_safe(other),
                    display_safe(&self.name)
                ))
            }
        };
        let mut p = Profile::new(self.name.clone(), self.network_id.clone(), mode);
        p.id = self.id.clone();
        p.assigned_ip = non_empty(&self.overlay_ip);
        p.endpoint = non_empty(&self.endpoint);
        p.ca_root_pubkey = non_empty(&self.ca_public);
        p.member_cert_hex = non_empty(&self.cert);
        p.roots_hex = non_empty(&self.roots);
        p.local_private_hex = non_empty(&self.local_private);
        p.local_pq_seed_hex = non_empty(&self.local_pq_seed);
        p.member_sign_private_hex = non_empty(&self.member_sign_private);
        p.obf_psk_hex = non_empty(&self.obf_psk);
        p.control_url = non_empty(&self.control_url);
        p.control_ticket = non_empty(&self.control_ticket);
        p.control_node_id = non_empty(&self.control_node_id);
        p.directory_node_id = non_empty(&self.directory_node_id);
        p.relays = self.relays.clone();
        // Fixed values, so the same native profile always maps to the same
        // profile (and hash) whatever the device.
        p.device_name = None;
        p.created_at = String::new();
        Ok(p)
    }

    /// The native fields of a restored profile.
    pub fn from_profile(p: &Profile) -> Self {
        Self {
            id: p.id.clone(),
            name: p.name.clone(),
            network_id: p.network_id.clone(),
            overlay_ip: p.assigned_ip.clone(),
            endpoint: p.endpoint.clone(),
            route_mode: Some(p.route_mode.as_str().to_string()),
            ca_public: p.ca_root_pubkey.clone(),
            cert: p.member_cert_hex.clone(),
            roots: p.roots_hex.clone(),
            local_private: p.local_private_hex.clone(),
            local_pq_seed: p.local_pq_seed_hex.clone(),
            member_sign_private: p.member_sign_private_hex.clone(),
            obf_psk: p.obf_psk_hex.clone(),
            control_url: p.control_url.clone(),
            control_ticket: p.control_ticket.clone(),
            control_node_id: p.control_node_id.clone(),
            directory_node_id: p.directory_node_id.clone(),
            relays: p.relays.clone(),
        }
    }
}

/// One request from a native app.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    /// A new phrase to show. Never stored by Rust or the app.
    GeneratePhrase,
    /// Quiz questions for a phrase.
    Quiz { phrase: String },
    /// Seal `profile`'s keys under the phrase, once the quiz is answered.
    Seal {
        profile: Box<NativeProfile>,
        phrase: String,
        #[serde(default)]
        passphrase: String,
        quiz_answers: Vec<(usize, String)>,
    },
    /// Reopen a saved file with the phrase typed again; succeeds only if it
    /// holds `profile`'s current keys.
    Verify {
        profile: Box<NativeProfile>,
        backup: String,
        phrase: String,
        #[serde(default)]
        passphrase: String,
    },
    /// The backup status for `profile`, recomputed against its keys.
    Status {
        profile: Box<NativeProfile>,
        #[serde(default)]
        stored: Option<MnemonicBackupStatus>,
    },
    /// What a backup holds, against the app's `profiles`.
    Preview {
        backup: String,
        phrase: String,
        #[serde(default)]
        passphrase: String,
        profiles: Vec<NativeProfile>,
    },
    /// Restore, bound to the preview. Returns the profile for the app to
    /// save; the app saves nothing else.
    Restore {
        backup: String,
        phrase: String,
        #[serde(default)]
        passphrase: String,
        backup_hash: String,
        existing_profile_hash: Option<String>,
        #[serde(default)]
        replace_existing: bool,
        profiles: Vec<NativeProfile>,
    },
}

impl Drop for Request {
    fn drop(&mut self) {
        match self {
            Request::Quiz { phrase }
            | Request::Seal { phrase, .. }
            | Request::Verify { phrase, .. }
            | Request::Preview { phrase, .. }
            | Request::Restore { phrase, .. } => phrase.zeroize(),
            Request::GeneratePhrase | Request::Status { .. } => {}
        }
        match self {
            Request::Seal { passphrase, .. }
            | Request::Verify { passphrase, .. }
            | Request::Preview { passphrase, .. }
            | Request::Restore { passphrase, .. } => passphrase.zeroize(),
            _ => {}
        }
    }
}

/// A backup's profile as this device would keep it. The native apps hold
/// fewer fields than the desktop app: a backup whose keys or identity they
/// cannot hold is refused, and any setting they drop is listed.
struct DeviceRestore {
    reset_settings: Vec<String>,
    unknown_fields: Vec<String>,
    extra_secrets: Vec<String>,
    kept: Profile,
    fingerprint: String,
    created_at: String,
    not_kept: Vec<ProfileDifference>,
}

fn open_for_device(backup: &str, phrase: &str, passphrase: &str) -> Result<DeviceRestore, String> {
    let sealed = SealedKeyBackup::from_text(backup).map_err(|e| e.to_string())?;
    let (mut restored, unknown) =
        open_key_backup_detailed(&sealed, phrase, passphrase).map_err(|e| e.to_string())?;
    // As on the desktop: invalid settings never keep anyone from their
    // keys. The bad sections are reset and listed (already escaped).
    let reset_settings = restored.reset_invalid_settings();
    let kept = NativeProfile::from_profile(&restored).to_profile()?;
    // The fingerprint covers every key and identity field; the certificate
    // object is not covered, so it is checked on its own.
    let same_identity = key_fingerprint(&kept).ok().as_deref() == Some(sealed.fingerprint.as_str())
        && restored.certificate.is_none();
    if !same_identity {
        return Err(
            "This backup holds keys or an identity this app cannot store (for example a control-plane signing key or certificate from the desktop app); restore it on the desktop app instead"
                .into(),
        );
    }
    // `current` is what this device keeps, `backup` the backup's value. An
    // unlisted difference stays in as "other settings", so nothing dropped
    // is hidden.
    let not_kept = profile_differences(&kept, &restored);
    Ok(DeviceRestore {
        extra_secrets: extra_secrets(&kept),
        kept,
        fingerprint: sealed.fingerprint,
        created_at: sealed.created_at,
        not_kept,
        reset_settings,
        unknown_fields: unknown.iter().map(|f| display_safe(f)).collect(),
    })
}

fn native_profiles(profiles: &[NativeProfile]) -> Result<Vec<Profile>, String> {
    profiles.iter().map(NativeProfile::to_profile).collect()
}

/// The preview for the native apps: the desktop app's preview, compared
/// against the profile as this device would keep it, plus the backup's
/// settings this device drops.
#[derive(Debug, Serialize, Deserialize)]
pub struct NativeBackupPreview {
    #[serde(flatten)]
    pub preview: KeyBackupPreview,
    /// Settings in the backup that this app does not keep (backup value in
    /// `backup`, what is kept in `current`). Display-safe.
    pub not_kept: Vec<ProfileDifference>,
    /// The backup holds no peer-directory node ID: the restored profile
    /// must be re-enrolled to appear in the yipmesh.tech directory.
    pub directory_node_id_missing: bool,
}

/// What a restore returns to the app.
#[derive(Debug, Serialize, Deserialize)]
pub struct NativeRestoreResult {
    pub profile: NativeProfile,
    pub status: MnemonicBackupStatus,
}

fn backup_file_name(name: &str) -> String {
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{safe}.yipkeys")
}

fn status_for(profile: &Profile, fingerprint: String) -> MnemonicBackupStatus {
    MnemonicBackupStatus {
        profile_id: profile.id.clone(),
        backed_up: true,
        verified_at: Some(crate::clock::now_rfc3339()),
        fingerprint,
    }
}

fn json<T: Serialize>(value: &T) -> Result<serde_json::Value, String> {
    serde_json::to_value(value).map_err(|e| e.to_string())
}

fn handle(request: &Request) -> Result<serde_json::Value, String> {
    match request {
        Request::GeneratePhrase => {
            let res = generate_node_mnemonic_full(None).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({ "phrase": res.phrase, "words": res.words }))
        }
        Request::Quiz { phrase } => {
            let quiz = create_backup_quiz(phrase, 3).map_err(|e| e.to_string())?;
            json(&quiz)
        }
        Request::Seal {
            profile,
            phrase,
            passphrase,
            quiz_answers,
        } => {
            let answers: Vec<(usize, &str)> =
                quiz_answers.iter().map(|(s, a)| (*s, a.as_str())).collect();
            if !verify_quiz_answers(phrase, &answers) {
                return Err("The quiz answers do not match the recovery phrase".into());
            }
            let p = profile.to_profile()?;
            let backup = seal_profile_keys(&p, phrase, passphrase).map_err(|e| e.to_string())?;
            json(&KeyBackupFile {
                file_name: backup_file_name(&p.name),
                contents: backup.to_text().map_err(|e| e.to_string())?,
                fingerprint: backup.fingerprint.clone(),
                network_id: backup.network_id.clone(),
            })
        }
        Request::Verify {
            profile,
            backup,
            phrase,
            passphrase,
        } => {
            let p = profile.to_profile()?;
            let current = key_fingerprint(&p).map_err(|e| e.to_string())?;
            let sealed = SealedKeyBackup::from_text(backup).map_err(|e| e.to_string())?;
            let opened = open_key_backup(&sealed, phrase, passphrase).map_err(|e| e.to_string())?;
            // As on the desktop: never mark verified a backup that would
            // not restore as it is.
            opened.validate_settings().map_err(|e| {
                format!(
                    "This backup's settings are invalid, so it is not marked verified: {}. Make a new backup",
                    display_safe(&e.to_string())
                )
            })?;
            if opened.id != p.id || sealed.fingerprint != current {
                return Err(
                    "This backup does not hold this profile's current keys: make a new one".into(),
                );
            }
            json(&status_for(&p, current))
        }
        Request::Status { profile, stored } => {
            let mut p = profile.to_profile()?;
            p.mnemonic_backup = stored.clone();
            json(&crate::key_backup::current_backup_status(&p))
        }
        Request::Preview {
            backup,
            phrase,
            passphrase,
            profiles,
        } => {
            let device = open_for_device(backup, phrase, passphrase)?;
            let others = native_profiles(profiles)?;
            let existing = others
                .iter()
                .find(|o| o.id == device.kept.id)
                .map(|o| existing_profile_info(o, &device.kept, &device.fingerprint));
            json(&NativeBackupPreview {
                preview: KeyBackupPreview {
                    profile_id: display_safe(&device.kept.id),
                    profile_name: display_safe(&device.kept.name),
                    network_id: display_safe(&device.kept.network_id),
                    fingerprint: display_safe(&device.fingerprint),
                    created_at: display_safe(&device.created_at),
                    settings: trust_settings(&device.kept),
                    backup_hash: backup_text_hash(backup),
                    existing,
                    similar_profiles: similar_profiles(&others, &device.kept),
                    reset_settings: device.reset_settings,
                    unknown_fields: device.unknown_fields,
                    extra_secrets: device.extra_secrets,
                },
                not_kept: device.not_kept,
                directory_node_id_missing: device.kept.directory_node_id.is_none(),
            })
        }
        Request::Restore {
            backup,
            phrase,
            passphrase,
            backup_hash,
            existing_profile_hash,
            replace_existing,
            profiles,
        } => {
            if backup_text_hash(backup) != *backup_hash {
                return Err(
                    "The backup file differs from the one previewed; open it again before restoring"
                        .into(),
                );
            }
            let device = open_for_device(backup, phrase, passphrase)?;
            let others = native_profiles(profiles)?;
            let current = others.iter().find(|o| o.id == device.kept.id);
            if current.map(profile_hash).as_deref() != existing_profile_hash.as_deref() {
                return Err(
                    "The existing profile changed since the preview; open the backup again before restoring"
                        .into(),
                );
            }
            if let Some(existing) = current {
                let info = existing_profile_info(existing, &device.kept, &device.fingerprint);
                if info.needs_confirmation && !replace_existing {
                    return Err(format!(
                        "A profile with this id (\"{}\") already exists with different keys or settings; confirm replacing it to restore",
                        display_safe(&existing.name)
                    ));
                }
            }
            json(&NativeRestoreResult {
                profile: NativeProfile::from_profile(&device.kept),
                status: status_for(&device.kept, device.fingerprint.clone()),
            })
        }
    }
}

/// Run one key-backup request from a native app (see the module docs).
/// Never panics; every failure is an `{"ok":false}` reply.
pub fn key_backup_call(request_json: &str) -> String {
    let reply = std::panic::catch_unwind(|| {
        let request: Request = serde_json::from_str(request_json)
            .map_err(|e| format!("Invalid key backup request: {e}"))?;
        handle(&request)
    })
    .unwrap_or_else(|_| Err("Key backup failed unexpectedly".into()));
    match reply {
        Ok(value) => serde_json::json!({ "ok": true, "value": value }),
        Err(error) => serde_json::json!({ "ok": false, "error": error }),
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(req: serde_json::Value) -> Result<serde_json::Value, String> {
        let reply: serde_json::Value =
            serde_json::from_str(&key_backup_call(&req.to_string())).unwrap();
        if reply["ok"] == true {
            Ok(reply["value"].clone())
        } else {
            Err(reply["error"].as_str().unwrap().to_string())
        }
    }

    fn native() -> serde_json::Value {
        serde_json::json!({
            "id": "prof-1",
            "name": "phone",
            "network_id": "00112233445566778899aabbccddeeff",
            "overlay_ip": "fd00:7969:70::5",
            "local_private": "11".repeat(32),
            "member_sign_private": "22".repeat(32),
            "obf_psk": "33".repeat(32),
            "cert": "deadbeef",
            "directory_node_id": "node-7",
        })
    }

    fn answers(phrase: &str) -> Vec<(usize, String)> {
        let quiz = call(serde_json::json!({"op": "quiz", "phrase": phrase})).unwrap();
        let words: Vec<&str> = phrase.split_whitespace().collect();
        quiz["questions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| {
                let slot = q["slot"].as_u64().unwrap() as usize;
                (slot, words[slot - 1].to_string())
            })
            .collect()
    }

    #[test]
    fn seal_verify_preview_restore_round_trip() {
        let generated = call(serde_json::json!({"op": "generate_phrase"})).unwrap();
        let phrase = generated["phrase"].as_str().unwrap().to_string();

        // The quiz must be answered.
        let wrong = vec![(1usize, "zzz".to_string())];
        assert!(call(serde_json::json!({
            "op": "seal", "profile": native(), "phrase": phrase, "quiz_answers": wrong
        }))
        .is_err());
        let file = call(serde_json::json!({
            "op": "seal", "profile": native(), "phrase": phrase,
            "passphrase": "pw", "quiz_answers": answers(&phrase)
        }))
        .unwrap();
        let contents = file["contents"].as_str().unwrap().to_string();
        assert!(!contents.contains(&"11".repeat(32)), "keys are sealed");
        assert!(file["file_name"].as_str().unwrap().ends_with(".yipkeys"));

        // The same format as the desktop: yip-core opens it directly.
        let sealed = SealedKeyBackup::from_text(&contents).unwrap();
        let opened = open_key_backup(&sealed, &phrase, "pw").unwrap();
        assert_eq!(
            opened.local_private_hex.as_deref(),
            Some("11".repeat(32).as_str())
        );

        // Verify needs the phrase and passphrase typed again.
        assert!(call(serde_json::json!({
            "op": "verify", "profile": native(), "backup": contents, "phrase": phrase, "passphrase": "pX"
        }))
        .is_err());
        let status = call(serde_json::json!({
            "op": "verify", "profile": native(), "backup": contents, "phrase": phrase, "passphrase": "pw"
        }))
        .unwrap();
        assert_eq!(status["backed_up"], true);
        // Rekeyed since: the stored status no longer counts.
        let mut rekeyed = native();
        rekeyed["local_private"] = serde_json::json!("44".repeat(32));
        let now = call(serde_json::json!({"op": "status", "profile": rekeyed, "stored": status}))
            .unwrap();
        assert_eq!(now["backed_up"], false);
        let kept = call(serde_json::json!({"op": "status", "profile": native(), "stored": status}))
            .unwrap();
        assert_eq!(kept["backed_up"], true);

        // Preview with no such profile, then restore bound to it.
        let pv = call(serde_json::json!({
            "op": "preview", "backup": contents, "phrase": phrase, "passphrase": "pw", "profiles": []
        }))
        .unwrap();
        assert!(pv["existing"].is_null());
        assert_eq!(pv["directory_node_id_missing"], false);
        let restored = call(serde_json::json!({
            "op": "restore", "backup": contents, "phrase": phrase, "passphrase": "pw",
            "backup_hash": pv["backup_hash"], "existing_profile_hash": null, "profiles": []
        }))
        .unwrap();
        assert_eq!(restored["profile"]["local_private"], "11".repeat(32));
        assert_eq!(restored["profile"]["directory_node_id"], "node-7");
        assert_eq!(restored["status"]["backed_up"], true);

        // A changed file is refused.
        assert!(call(serde_json::json!({
            "op": "restore", "backup": format!("{contents}\n"), "phrase": phrase, "passphrase": "pw",
            "backup_hash": pv["backup_hash"], "existing_profile_hash": null, "profiles": []
        }))
        .is_err());

        // Over a rekeyed profile with the same id: confirmation needed.
        let pv = call(serde_json::json!({
            "op": "preview", "backup": contents, "phrase": phrase, "passphrase": "pw", "profiles": [rekeyed]
        }))
        .unwrap();
        assert_eq!(pv["existing"]["same_keys"], false);
        assert_eq!(pv["existing"]["needs_confirmation"], true);
        let restore = |replace: bool, hash: &serde_json::Value| {
            call(serde_json::json!({
                "op": "restore", "backup": contents, "phrase": phrase, "passphrase": "pw",
                "backup_hash": pv["backup_hash"], "existing_profile_hash": hash,
                "replace_existing": replace, "profiles": [rekeyed]
            }))
        };
        let hash = pv["existing"]["profile_hash"].clone();
        assert!(restore(false, &hash).unwrap_err().contains("confirm"));
        assert!(restore(true, &serde_json::json!("stale"))
            .unwrap_err()
            .contains("changed"));
        assert!(restore(true, &hash).is_ok());
    }

    fn desktop_backup(edit: impl FnOnce(&mut Profile)) -> (String, String) {
        let phrase = call(serde_json::json!({"op": "generate_phrase"})).unwrap()["phrase"]
            .as_str()
            .unwrap()
            .to_string();
        let n: NativeProfile = serde_json::from_value(native()).unwrap();
        let mut p = n.to_profile().unwrap();
        p.directory_node_id = None;
        edit(&mut p);
        let text = seal_profile_keys(&p, &phrase, "")
            .unwrap()
            .to_text()
            .unwrap();
        (text, phrase)
    }

    #[test]
    fn desktop_only_keys_are_refused_and_dropped_settings_listed() {
        // A control-plane signing key the phone cannot hold: refused, never
        // restored without it.
        let (text, phrase) = desktop_backup(|p| {
            p.control_sign_private_hex = Some("55".repeat(32));
        });
        let requests = [
            serde_json::json!({
                "op": "preview", "backup": text, "phrase": phrase, "profiles": []
            }),
            serde_json::json!({
                "op": "restore", "backup": text, "phrase": phrase,
                "backup_hash": backup_text_hash(&text), "existing_profile_hash": null,
                "profiles": []
            }),
        ];
        for req in requests {
            let err = call(req).unwrap_err();
            assert!(err.contains("cannot store"), "{err}");
        }

        // Settings the phone drops are listed, and the restored profile's
        // backup status still counts.
        let (text, phrase) = desktop_backup(|p| {
            p.daita_enabled = !p.daita_enabled;
            p.auto_connect = !p.auto_connect;
        });
        let pv = call(serde_json::json!({
            "op": "preview", "backup": text, "phrase": phrase, "profiles": []
        }))
        .unwrap();
        let dropped: Vec<&str> = pv["not_kept"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["field"].as_str().unwrap())
            .collect();
        assert!(dropped.len() >= 2, "{dropped:?}");
        // desktop_backup clears the directory ID: the preview says so, and
        // the backup still restores.
        assert_eq!(pv["directory_node_id_missing"], true);
        // The backup's value is under `backup`, the device default under
        // `current`.
        let default =
            NativeProfile::from_profile(&Profile::new("x".into(), "y".into(), RouteMode::MeshOnly))
                .to_profile()
                .unwrap()
                .daita_enabled;
        let daita = pv["not_kept"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["field"] == "daita_enabled")
            .expect("daita listed");
        assert_eq!(daita["current"], default.to_string());
        assert_eq!(daita["backup"], (!default).to_string());
        let restored = call(serde_json::json!({
            "op": "restore", "backup": text, "phrase": phrase,
            "backup_hash": pv["backup_hash"], "existing_profile_hash": null, "profiles": []
        }))
        .unwrap();
        let now = call(serde_json::json!({
            "op": "status", "profile": restored["profile"], "stored": restored["status"]
        }))
        .unwrap();
        assert_eq!(now["backed_up"], true);
    }

    #[test]
    fn reset_sections_are_escaped_once() {
        let (text, phrase) = desktop_backup(|p| {
            p.split_tunnel = Some(crate::profile::SplitTunnelConfig {
                enabled: true,
                mode: crate::profile::SplitMode::Exclude,
                cidrs: vec!["10.0.0.0/33\u{202e}".into()],
                domains: vec![],
                apps: vec![],
            });
        });
        let pv = call(serde_json::json!({
            "op": "preview", "backup": text, "phrase": phrase, "passphrase": "", "profiles": []
        }))
        .unwrap();
        let reset = pv["reset_settings"][0].as_str().unwrap();
        assert!(reset.contains("split tunnel"), "{reset}");
        assert!(
            reset.contains("\\u{202e}") && !reset.contains('\u{202e}'),
            "{reset}"
        );
        assert!(!reset.contains("\\\\"), "escaped twice: {reset}");
    }

    #[test]
    fn unknown_route_mode_is_refused() {
        let mut odd = native();
        odd["route_mode"] = serde_json::json!("Teleport");
        let err = call(serde_json::json!({"op": "status", "profile": odd})).unwrap_err();
        assert!(err.contains("Unknown route mode"), "{err}");
    }

    #[test]
    fn bad_requests_are_refused_not_panics() {
        assert!(call(serde_json::json!({"op": "nope"})).is_err());
        assert!(key_backup_call("not json").contains("\"ok\":false"));
        let mut extra = native();
        extra["unknown_field"] = serde_json::json!(1);
        assert!(call(serde_json::json!({"op": "status", "profile": extra})).is_err());
        let mut keyless = native();
        keyless["local_private"] = serde_json::Value::Null;
        let phrase = call(serde_json::json!({"op": "generate_phrase"})).unwrap()["phrase"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(call(serde_json::json!({
            "op": "seal", "profile": keyless, "phrase": phrase, "quiz_answers": answers(&phrase)
        }))
        .is_err());
    }
}
