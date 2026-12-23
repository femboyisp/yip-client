//! Mnemonic-sealed backup of a profile's real keys (#110).
//!
//! A profile's keys are issued at enrolment (yipmesh.tech or yip-ctrl), so
//! they cannot be derived from a phrase. Instead the phrase seals them:
//!
//! - key: BIP-39 `to_seed(passphrase)` (PBKDF2-HMAC-SHA512, 2048 rounds), then
//!   BLAKE3 `derive_key` with a fixed context string;
//! - seal: XChaCha20-Poly1305 with a random 24-byte nonce; every header field
//!   is bound as associated data.
//!
//! The result is a backup file. Restoring needs that file and the phrase.
//! The phrase itself is never stored anywhere.

use crate::errors::YipError;
use crate::mnemonic::MnemonicBackupStatus;
use crate::profile::Profile;
use bip39::{Language, Mnemonic};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// `format` field of every backup file.
pub const BACKUP_FORMAT: &str = "yip-key-backup";
/// Current backup file version.
pub const BACKUP_VERSION: u32 = 1;

/// Largest backup file accepted, in bytes. A real one is a few KiB.
pub const MAX_BACKUP_BYTES: usize = 256 * 1024;

const FILE_HASH_CONTEXT: &str = "yip-client 2026-12-23 key-backup file hash v1";
const PROFILE_HASH_CONTEXT: &str = "yip-client 2026-12-23 profile snapshot hash v1";

const SEAL_KEY_CONTEXT: &str = "yip-client 2026-12-22 key-backup seal key v1";
const FINGERPRINT_CONTEXT: &str = "yip-client 2026-12-22 key-backup fingerprint v1";

/// A sealed backup file. Only `ciphertext_hex` is secret; the header is
/// authenticated as associated data.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedKeyBackup {
    pub format: String,
    pub version: u32,
    pub profile_id: String,
    pub profile_name: String,
    pub network_id: String,
    /// [`key_fingerprint`] of the sealed keys.
    pub fingerprint: String,
    pub created_at: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

impl SealedKeyBackup {
    /// Serialize as the backup file's text.
    pub fn to_text(&self) -> Result<String, YipError> {
        serde_json::to_string_pretty(self)
            .map_err(|e| YipError::Crypto(format!("Cannot encode key backup: {e}")))
    }

    /// Parse a backup file's text.
    pub fn from_text(text: &str) -> Result<Self, YipError> {
        if text.len() > MAX_BACKUP_BYTES {
            return Err(YipError::Crypto(format!(
                "Not a yip key backup file: larger than {MAX_BACKUP_BYTES} bytes"
            )));
        }
        let backup: Self = serde_json::from_str(text.trim())
            .map_err(|e| YipError::Crypto(format!("Not a yip key backup file: {e}")))?;
        if backup.format != BACKUP_FORMAT || backup.version != BACKUP_VERSION {
            return Err(YipError::Crypto(format!(
                "Unsupported key backup format {} v{}",
                backup.format, backup.version
            )));
        }
        Ok(backup)
    }

    /// Length-prefixed header fields, bound as AEAD associated data.
    fn aad(&self) -> Vec<u8> {
        let fields: [&[u8]; 8] = [
            self.format.as_bytes(),
            &self.version.to_le_bytes(),
            self.profile_id.as_bytes(),
            self.profile_name.as_bytes(),
            self.network_id.as_bytes(),
            self.fingerprint.as_bytes(),
            self.created_at.as_bytes(),
            self.nonce_hex.as_bytes(),
        ];
        let mut out = Vec::new();
        for f in fields {
            out.extend_from_slice(&(f.len() as u64).to_le_bytes());
            out.extend_from_slice(f);
        }
        out
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn decode_key32(hex: Option<&str>, what: &str) -> Result<Zeroizing<[u8; 32]>, YipError> {
    let raw = hex.map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
        YipError::Crypto(format!(
            "This profile holds no {what}: yipd keeps this node's keys, so there is nothing to back up here"
        ))
    })?;
    let bytes = Zeroizing::new(
        hex_decode(raw).ok_or_else(|| YipError::Crypto(format!("{what} is not hex")))?,
    );
    let mut out = Zeroizing::new([0u8; 32]);
    if bytes.len() != 32 {
        return Err(YipError::Crypto(format!("{what} must be 32 bytes")));
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Fingerprint of a profile's key material: the first 16 bytes of a BLAKE3
/// `derive_key` over the X25519 public key of `local_private_hex`, the
/// Ed25519 public key of `member_sign_private_hex`, and a hash of every other
/// sealed credential (control signing key, obfuscation key, member cert, CA
/// key, roots, control ticket and identity, network and profile id), as hex.
/// Changing any of them changes the fingerprint, so an older backup no longer
/// counts as current. Names and settings are not covered.
pub fn key_fingerprint(profile: &Profile) -> Result<String, YipError> {
    let local = decode_key32(profile.local_private_hex.as_deref(), "local private key")?;
    let sign = decode_key32(
        profile.member_sign_private_hex.as_deref(),
        "member signing key",
    )?;
    let x_pub = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*local));
    let e_pub = ed25519_dalek::SigningKey::from_bytes(&sign).verifying_key();
    let mut hasher = blake3::Hasher::new_derive_key(FINGERPRINT_CONTEXT);
    hasher.update(x_pub.as_bytes());
    hasher.update(e_pub.as_bytes());
    let others: [Option<&str>; 10] = [
        Some(profile.id.as_str()),
        Some(profile.network_id.as_str()),
        profile.control_sign_private_hex.as_deref(),
        profile.obf_psk_hex.as_deref(),
        profile.member_cert_hex.as_deref(),
        profile.ca_root_pubkey.as_deref(),
        profile.roots_hex.as_deref(),
        profile.control_ticket.as_deref(),
        profile.control_mesh_id.as_deref(),
        profile.control_node_id.as_deref(),
    ];
    for field in others {
        match field {
            Some(v) => {
                hasher.update(&[1]);
                hasher.update(&(v.len() as u64).to_le_bytes());
                hasher.update(v.as_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
    }
    let digest = hasher.finalize();
    Ok(hex_encode(&digest.as_bytes()[..16]))
}

fn seal_key(phrase: &str, passphrase: &str) -> Result<Zeroizing<[u8; 32]>, YipError> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
        .map_err(|e| YipError::Crypto(format!("Invalid recovery phrase: {e}")))?;
    let seed = Zeroizing::new(mnemonic.to_seed(passphrase));
    Ok(Zeroizing::new(blake3::derive_key(SEAL_KEY_CONTEXT, &*seed)))
}

/// Seal every field of `profile` (keys, cert, CA, roots, obfuscation key,
/// control-plane identity, endpoint, address) under `phrase` + `passphrase`.
/// Fails for a profile without its own private keys.
pub fn seal_profile_keys(
    profile: &Profile,
    phrase: &str,
    passphrase: &str,
) -> Result<SealedKeyBackup, YipError> {
    let fingerprint = key_fingerprint(profile)?;
    let key = seal_key(phrase, passphrase)?;

    let mut sealed = profile.clone();
    sealed.mnemonic_backup = None;
    let encoded = serde_json::to_vec(&sealed);
    wipe_secrets(&mut sealed);
    let plaintext = Zeroizing::new(
        encoded.map_err(|e| YipError::Crypto(format!("Cannot encode profile: {e}")))?,
    );

    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce)
        .map_err(|e| YipError::Crypto(format!("Failed to sample nonce: {e}")))?;

    let mut backup = SealedKeyBackup {
        format: BACKUP_FORMAT.to_string(),
        version: BACKUP_VERSION,
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        network_id: profile.network_id.clone(),
        fingerprint,
        created_at: crate::clock::now_rfc3339(),
        nonce_hex: hex_encode(&nonce),
        ciphertext_hex: String::new(),
    };
    let aad = backup.aad();
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| YipError::Crypto("Sealing the key backup failed".into()))?;
    backup.ciphertext_hex = hex_encode(&ciphertext);
    Ok(backup)
}

/// Open a backup with `phrase` + `passphrase` and return the sealed profile.
/// Fails on a wrong phrase or passphrase, or on any change to the file.
pub fn open_key_backup(
    backup: &SealedKeyBackup,
    phrase: &str,
    passphrase: &str,
) -> Result<Profile, YipError> {
    let key = seal_key(phrase, passphrase)?;
    let nonce: [u8; 24] = hex_decode(&backup.nonce_hex)
        .and_then(|n| n.try_into().ok())
        .ok_or_else(|| YipError::Crypto("Backup nonce is malformed".into()))?;
    let ciphertext = hex_decode(&backup.ciphertext_hex)
        .ok_or_else(|| YipError::Crypto("Backup ciphertext is malformed".into()))?;
    let aad = backup.aad();
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                YipError::Crypto(
                    "Cannot open the backup: wrong recovery phrase or passphrase, or the file was changed"
                        .into(),
                )
            })?,
    );
    let mut profile: Profile = serde_json::from_slice(&plaintext)
        .map_err(|e| YipError::Crypto(format!("Backup holds no valid profile: {e}")))?;
    let matches = profile.id == backup.profile_id
        && profile.network_id == backup.network_id
        && key_fingerprint(&profile).is_ok_and(|fp| fp == backup.fingerprint);
    if !matches {
        wipe_secrets(&mut profile);
        return Err(YipError::Crypto(
            "Backup header does not match its sealed keys".into(),
        ));
    }
    Ok(profile)
}

/// Overwrite a profile copy's secret strings before it is dropped.
fn wipe_secrets(profile: &mut Profile) {
    use zeroize::Zeroize;
    for secret in [
        &mut profile.local_private_hex,
        &mut profile.member_sign_private_hex,
        &mut profile.control_sign_private_hex,
        &mut profile.obf_psk_hex,
        &mut profile.control_ticket,
    ] {
        if let Some(s) = secret.as_mut() {
            s.zeroize();
        }
        *secret = None;
    }
}

/// Hash of a backup file's exact text, binding a restore to what was
/// previewed.
pub fn backup_text_hash(text: &str) -> String {
    hex_encode(blake3::derive_key(FILE_HASH_CONTEXT, text.as_bytes()).as_slice())
}

/// Hash of a stored profile's full contents, binding a confirmed replace to
/// the profile the user saw.
pub fn profile_hash(profile: &Profile) -> String {
    let encoded = Zeroizing::new(serde_json::to_vec(profile).unwrap_or_default());
    hex_encode(blake3::derive_key(PROFILE_HASH_CONTEXT, &encoded).as_slice())
}

fn opt(v: &Option<String>) -> String {
    v.as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("none")
        .to_string()
}

/// Compact JSON of an optional nested config, so every one of its fields is
/// shown and compared.
fn json_or_none<T: Serialize>(v: &Option<T>) -> String {
    match v {
        Some(v) => serde_json::to_string(v).unwrap_or_else(|_| "unprintable".into()),
        None => "none".into(),
    }
}

/// Field label used when settings differ outside the listed ones.
pub const OTHER_SETTINGS: &str = "other settings";

/// Every profile setting in display form. `Profile` is destructured without
/// `..`: a new field does not compile until someone decides whether it is a
/// setting to show or a secret compared through [`key_fingerprint`]. Private
/// keys and tickets are never listed.
pub fn trust_settings(profile: &Profile) -> Vec<crate::mnemonic::ProfileSetting> {
    let Profile {
        id,
        name,
        network_id,
        endpoint,
        assigned_ip,
        route_mode,
        split_tunnel,
        daita_enabled,
        daita_config,
        auto_connect,
        certificate,
        ca_server,
        ca_root_pubkey,
        member_cert_hex,
        roots_hex,
        control_url,
        control_mesh_id,
        control_node_id,
        relays,
        exit_gateway_endpoint,
        exit_gateway_public_key,
        exit_gateway_pq_public_key,
        device_name,
        mdns_enabled,
        fec_config,
        magic_dns,
        crypto_workers,
        // Secrets: covered by key_fingerprint and the whole-profile hash,
        // never displayed.
        local_private_hex: _,
        member_sign_private_hex: _,
        obf_psk_hex: _,
        control_ticket: _,
        control_sign_private_hex: _,
        // Not settings: normalised away by `comparable_hash`.
        mnemonic_backup: _,
        created_at: _,
    } = profile;
    let fields: Vec<(&str, String)> = vec![
        ("id", id.clone()),
        ("name", name.clone()),
        ("network_id", network_id.clone()),
        ("endpoint", opt(endpoint)),
        ("assigned_ip", opt(assigned_ip)),
        ("route_mode", route_mode.as_str().to_string()),
        ("exit_gateway_endpoint", opt(exit_gateway_endpoint)),
        ("exit_gateway_public_key", opt(exit_gateway_public_key)),
        (
            "exit_gateway_pq_public_key",
            opt(exit_gateway_pq_public_key),
        ),
        ("control_url", opt(control_url)),
        ("control_mesh_id", opt(control_mesh_id)),
        ("control_node_id", opt(control_node_id)),
        ("ca_server", opt(ca_server)),
        ("ca_root_pubkey", opt(ca_root_pubkey)),
        ("roots", opt(roots_hex)),
        ("member_cert", opt(member_cert_hex)),
        ("certificate", json_or_none(certificate)),
        (
            "relays",
            if relays.is_empty() {
                "none".into()
            } else {
                relays.join(", ")
            },
        ),
        ("dns", json_or_none(magic_dns)),
        ("mdns_enabled", mdns_enabled.to_string()),
        ("split_rules", json_or_none(split_tunnel)),
        ("daita_enabled", daita_enabled.to_string()),
        ("daita", json_or_none(daita_config)),
        ("fec", json_or_none(fec_config)),
        ("auto_connect", auto_connect.to_string()),
        ("device_name", opt(device_name)),
        ("crypto_workers", crypto_workers.to_string()),
    ];
    fields
        .into_iter()
        .map(|(field, value)| crate::mnemonic::ProfileSetting {
            field: field.to_string(),
            value,
        })
        .collect()
}

/// Hash of the whole profile with only non-settings (backup status,
/// creation time) normalised. Any other difference, listed or not, changes
/// it.
pub fn comparable_hash(profile: &Profile) -> String {
    let mut p = profile.clone();
    p.mnemonic_backup = None;
    p.created_at = String::new();
    let hash = profile_hash(&p);
    wipe_secrets(&mut p);
    hash
}

/// True when restoring `backup` over `current` would change nothing but
/// the backup status and creation time.
pub fn profiles_match(current: &Profile, backup: &Profile) -> bool {
    comparable_hash(current) == comparable_hash(backup)
}

/// Settings whose values differ between `current` and `backup`. If the
/// profiles differ somewhere not listed (a secret, or a field shown the same
/// way), an [`OTHER_SETTINGS`] entry says so.
pub fn profile_differences(
    current: &Profile,
    backup: &Profile,
) -> Vec<crate::mnemonic::ProfileDifference> {
    let mut diffs: Vec<_> = trust_settings(current)
        .into_iter()
        .zip(trust_settings(backup))
        .filter(|(a, b)| a.value != b.value)
        .map(|(a, b)| crate::mnemonic::ProfileDifference {
            field: a.field,
            current: a.value,
            backup: b.value,
        })
        .collect();
    // The only fields not listed are secrets (and the normalised
    // non-settings): say when those differ without showing them.
    let secrets = |p: &Profile| {
        [
            p.local_private_hex.clone(),
            p.member_sign_private_hex.clone(),
            p.obf_psk_hex.clone(),
            p.control_ticket.clone(),
            p.control_sign_private_hex.clone(),
        ]
    };
    let (mut a, mut b) = (secrets(current), secrets(backup));
    let secrets_differ = a != b;
    for s in a.iter_mut().chain(b.iter_mut()).flatten() {
        zeroize::Zeroize::zeroize(s);
    }
    if secrets_differ {
        diffs.push(crate::mnemonic::ProfileDifference {
            field: "private keys or tickets".into(),
            current: "differs".into(),
            backup: "differs".into(),
        });
    }
    if diffs.is_empty() && !profiles_match(current, backup) {
        diffs.push(crate::mnemonic::ProfileDifference {
            field: OTHER_SETTINGS.into(),
            current: "differs".into(),
            backup: "differs".into(),
        });
    }
    diffs
}

/// The backup status to show for `profile`. A stored status counts only if
/// its fingerprint matches the profile's current keys, so statuses written by
/// the old, key-less backup (`"verified-bip39"`) read as not backed up.
pub fn current_backup_status(profile: &Profile) -> MnemonicBackupStatus {
    let current = key_fingerprint(profile).ok();
    match (&profile.mnemonic_backup, &current) {
        (Some(stored), Some(fp)) if stored.backed_up && &stored.fingerprint == fp => stored.clone(),
        _ => MnemonicBackupStatus {
            profile_id: profile.id.clone(),
            backed_up: false,
            verified_at: None,
            fingerprint: current.unwrap_or_default(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::RouteMode;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    fn keyed_profile() -> Profile {
        let mut p = Profile::new(
            "home".into(),
            "00112233445566778899aabbccddeeff".into(),
            RouteMode::MeshOnly,
        );
        p.local_private_hex = Some("11".repeat(32));
        p.member_sign_private_hex = Some("22".repeat(32));
        p.obf_psk_hex = Some("33".repeat(32));
        p.control_sign_private_hex = Some("44".repeat(32));
        p.member_cert_hex = Some("deadbeef".into());
        p.ca_root_pubkey = Some("55".repeat(32));
        p.roots_hex = Some("cafe".into());
        p.endpoint = Some("rendezvous.example:443".into());
        p.assigned_ip = Some("fd00:7969:70::42/64".into());
        p
    }

    #[test]
    fn restore_returns_the_same_keys() {
        let profile = keyed_profile();
        let backup = seal_profile_keys(&profile, PHRASE, "pw").unwrap();
        let text = backup.to_text().unwrap();
        assert!(!text.contains("abandon"), "the phrase is never written");
        assert!(!text.contains(&"11".repeat(32)), "keys are sealed");

        let restored =
            open_key_backup(&SealedKeyBackup::from_text(&text).unwrap(), PHRASE, "pw").unwrap();
        assert_eq!(restored.local_private_hex, profile.local_private_hex);
        assert_eq!(
            restored.member_sign_private_hex,
            profile.member_sign_private_hex
        );
        assert_eq!(restored.obf_psk_hex, profile.obf_psk_hex);
        assert_eq!(
            restored.control_sign_private_hex,
            profile.control_sign_private_hex
        );
        assert_eq!(restored.member_cert_hex, profile.member_cert_hex);
        assert_eq!(restored.ca_root_pubkey, profile.ca_root_pubkey);
        assert_eq!(restored.roots_hex, profile.roots_hex);
        assert_eq!(restored.endpoint, profile.endpoint);
        assert_eq!(restored.assigned_ip, profile.assigned_ip);
        assert_eq!(restored.id, profile.id);
        assert_eq!(key_fingerprint(&restored).unwrap(), backup.fingerprint);
    }

    #[test]
    fn wrong_phrase_passphrase_or_tampering_fails() {
        let profile = keyed_profile();
        let backup = seal_profile_keys(&profile, PHRASE, "").unwrap();
        let other = crate::mnemonic::generate_mnemonic_phrase()
            .unwrap()
            .to_string();
        assert!(open_key_backup(&backup, &other, "").is_err());
        assert!(open_key_backup(&backup, PHRASE, "wrong").is_err());
        assert!(open_key_backup(&backup, "not a phrase", "").is_err());

        let mut renamed = backup.clone();
        renamed.network_id = "ffffffffffffffffffffffffffffffff".into();
        assert!(open_key_backup(&renamed, PHRASE, "").is_err());

        let mut flipped = backup.clone();
        let last = flipped.ciphertext_hex.pop().unwrap();
        flipped
            .ciphertext_hex
            .push(if last == '0' { '1' } else { '0' });
        assert!(open_key_backup(&flipped, PHRASE, "").is_err());

        // Every header field is bound as associated data.
        let mut later = backup.clone();
        later.created_at = "2030-01-01T00:00:00Z".into();
        assert!(open_key_backup(&later, PHRASE, "").is_err());
        let mut renamed_profile = backup.clone();
        renamed_profile.profile_name = "someone else".into();
        assert!(open_key_backup(&renamed_profile, PHRASE, "").is_err());
        let mut other_id = backup.clone();
        other_id.profile_id = "other".into();
        assert!(open_key_backup(&other_id, PHRASE, "").is_err());
        let mut other_fp = backup.clone();
        other_fp.fingerprint = "00".repeat(16);
        assert!(open_key_backup(&other_fp, PHRASE, "").is_err());

        let mut bad_nonce = backup.clone();
        bad_nonce.nonce_hex = "zz".into();
        assert!(open_key_backup(&bad_nonce, PHRASE, "").is_err());
        let mut bad_ct = backup;
        bad_ct.ciphertext_hex = "abc".into();
        assert!(open_key_backup(&bad_ct, PHRASE, "").is_err());
    }

    #[test]
    fn keyless_profile_cannot_be_backed_up() {
        let mut p = keyed_profile();
        p.local_private_hex = None;
        assert!(seal_profile_keys(&p, PHRASE, "").is_err());
        p.local_private_hex = Some("abcd".into());
        assert!(key_fingerprint(&p).is_err());
        p.local_private_hex = Some("zz".repeat(32));
        assert!(key_fingerprint(&p).is_err());
        p.local_private_hex = Some("abc".into());
        assert!(key_fingerprint(&p).is_err());
    }

    #[test]
    fn fingerprint_covers_every_sealed_credential() {
        let base = keyed_profile();
        let fp = key_fingerprint(&base).unwrap();
        let changes: [fn(&mut Profile); 9] = [
            |p| p.control_sign_private_hex = Some("77".repeat(32)),
            |p| p.obf_psk_hex = None,
            |p| p.member_cert_hex = Some("beefdead".into()),
            |p| p.ca_root_pubkey = Some("66".repeat(32)),
            |p| p.roots_hex = Some("f00d".into()),
            |p| p.control_ticket = Some("ticket".into()),
            |p| p.network_id = "ffffffffffffffffffffffffffffffff".into(),
            |p| p.id = "other".into(),
            |p| p.member_sign_private_hex = Some("88".repeat(32)),
        ];
        for change in changes {
            let mut p = base.clone();
            change(&mut p);
            assert_ne!(key_fingerprint(&p).unwrap(), fp);
        }
        // Names and settings are not key material.
        let mut renamed = base.clone();
        renamed.name = "renamed".into();
        renamed.endpoint = Some("other.example:443".into());
        assert_eq!(key_fingerprint(&renamed).unwrap(), fp);
    }

    #[test]
    fn trust_settings_and_differences() {
        let base = keyed_profile();
        let fields: Vec<String> = trust_settings(&base).into_iter().map(|s| s.field).collect();
        for f in [
            "route_mode",
            "exit_gateway_endpoint",
            "exit_gateway_public_key",
            "exit_gateway_pq_public_key",
            "control_url",
            "ca_server",
            "ca_root_pubkey",
            "relays",
            "dns",
            "mdns_enabled",
            "split_rules",
            "daita_enabled",
            "daita",
            "fec",
            "auto_connect",
            "device_name",
            "crypto_workers",
        ] {
            assert!(fields.iter().any(|x| x == f), "{f}");
        }
        assert!(profile_differences(&base, &base.clone()).is_empty());

        let mut changed = base.clone();
        changed.exit_gateway_public_key = Some("ab".repeat(32));
        changed.relays = vec!["r1:443".into(), "r2:443".into()];
        changed.route_mode = crate::profile::RouteMode::ExitNode;
        changed.split_tunnel = Some(crate::profile::SplitTunnelConfig {
            enabled: true,
            cidrs: vec!["10.0.0.0/8".into()],
            ..Default::default()
        });
        let mut dns = crate::dns::MagicDnsConfig::default();
        dns.route_all_dns = !dns.route_all_dns;
        changed.magic_dns = Some(dns);
        changed.daita_enabled = true;
        changed.daita_config = Some(crate::profile::DaitaConfig::default());
        let diffs = profile_differences(&base, &changed);
        let names: Vec<&str> = diffs.iter().map(|d| d.field.as_str()).collect();
        for f in [
            "exit_gateway_public_key",
            "relays",
            "route_mode",
            "split_rules",
            "dns",
            "daita_enabled",
            "daita",
        ] {
            assert!(names.contains(&f), "{f}: {names:?}");
        }
        let relays = diffs.iter().find(|d| d.field == "relays").unwrap();
        assert_eq!(relays.current, "none");
        assert_eq!(relays.backup, "r1:443, r2:443");
        assert!(
            !trust_settings(&changed)
                .iter()
                .any(|s| s.value.contains(&"11".repeat(32))),
            "private keys are never listed"
        );
    }

    #[test]
    fn any_difference_needs_confirmation() {
        let base = keyed_profile();
        // Non-settings are normalised: backup status and creation time.
        let mut status_only = base.clone();
        status_only.created_at = "2001-01-01T00:00:00Z".into();
        status_only.mnemonic_backup = Some(MnemonicBackupStatus {
            profile_id: base.id.clone(),
            backed_up: true,
            verified_at: None,
            fingerprint: "x".into(),
        });
        assert!(profiles_match(&base, &status_only));
        assert!(profile_differences(&base, &status_only).is_empty());

        // Every other field counts, listed or not.
        let changes: [fn(&mut Profile); 8] = [
            |p| p.auto_connect = !p.auto_connect,
            |p| p.device_name = Some("laptop-under-test".into()),
            |p| p.mdns_enabled = !p.mdns_enabled,
            |p| p.crypto_workers += 1,
            |p| p.fec_config = None,
            |p| p.obf_psk_hex = Some("99".repeat(32)),
            |p| p.control_ticket = Some("other-ticket".into()),
            |p| p.magic_dns = None,
        ];
        for change in changes {
            let mut p = base.clone();
            change(&mut p);
            assert!(!profiles_match(&base, &p));
            let diffs = profile_differences(&base, &p);
            assert!(!diffs.is_empty());
            assert!(
                diffs.iter().all(|d| !d.current.contains(&"33".repeat(32))
                    && !d.backup.contains(&"99".repeat(32))),
                "secrets are never shown"
            );
        }
        let mut secret = base.clone();
        secret.control_ticket = Some("other-ticket".into());
        assert_eq!(
            profile_differences(&base, &secret)[0].field,
            "private keys or tickets"
        );
    }

    #[test]
    fn hashes_bind_exact_contents() {
        assert_eq!(backup_text_hash("a"), backup_text_hash("a"));
        assert_ne!(backup_text_hash("a"), backup_text_hash("a\n"));
        let p = keyed_profile();
        let mut q = p.clone();
        assert_eq!(profile_hash(&p), profile_hash(&q));
        q.relays.push("x:1".into());
        assert_ne!(profile_hash(&p), profile_hash(&q));
    }

    #[test]
    fn rejects_foreign_files() {
        assert!(SealedKeyBackup::from_text("{}").is_err());
        let huge = " ".repeat(MAX_BACKUP_BYTES + 1);
        assert!(SealedKeyBackup::from_text(&huge)
            .unwrap_err()
            .to_string()
            .contains("larger than"));
        let mut b = seal_profile_keys(&keyed_profile(), PHRASE, "").unwrap();
        b.version = 9;
        assert!(SealedKeyBackup::from_text(&b.to_text().unwrap()).is_err());
    }

    #[test]
    fn legacy_status_reads_as_not_backed_up() {
        let mut p = keyed_profile();
        p.mnemonic_backup = Some(MnemonicBackupStatus {
            profile_id: p.id.clone(),
            backed_up: true,
            verified_at: Some("2026-10-28T22:00:00Z".into()),
            fingerprint: "verified-bip39".into(),
        });
        let status = current_backup_status(&p);
        assert!(!status.backed_up);
        assert_eq!(status.fingerprint, key_fingerprint(&p).unwrap());

        let real = MnemonicBackupStatus {
            profile_id: p.id.clone(),
            backed_up: true,
            verified_at: Some(crate::clock::now_rfc3339()),
            fingerprint: key_fingerprint(&p).unwrap(),
        };
        p.mnemonic_backup = Some(real.clone());
        assert_eq!(current_backup_status(&p), real);

        // Keys replaced since the backup: no longer backed up.
        p.member_sign_private_hex = Some("66".repeat(32));
        assert!(!current_backup_status(&p).backed_up);

        p.local_private_hex = None;
        assert_eq!(current_backup_status(&p).fingerprint, "");
    }
}
