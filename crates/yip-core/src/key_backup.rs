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
///
/// A new top-level `Profile` field older apps can drop is listed as unknown
/// by them, so it needs no bump. A new field *inside* a section or a new enum
/// value makes older apps fail to open (or silently drop it without saying
/// so): that needs a version bump.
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
        // Every error quotes the file escaped: parser messages can echo
        // its text.
        let backup: Self = serde_json::from_str(text.trim()).map_err(|e| {
            YipError::Crypto(format!(
                "Not a yip key backup file: {}",
                display_safe(&e.to_string())
            ))
        })?;
        if backup.format != BACKUP_FORMAT || backup.version != BACKUP_VERSION {
            return Err(YipError::Crypto(format!(
                "Unsupported key backup format {} v{}",
                display_safe(&backup.format),
                backup.version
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
///
/// FROZEN for backup format v1: the field list, its order and the
/// present/absent encoding are part of every v1 file (even an absent field
/// is hashed, as a 0 byte). Adding, removing or reordering a field breaks
/// every existing backup; that needs a new format version. New non-secret
/// fields (such as a directory node ID) stay out of it. The
/// `fixed_v1_file_still_opens` test holds it to a file made outside Rust.
/// `local_pq_seed_hex` came later and is hashed only when present, so files
/// without one keep their fingerprint.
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
    if let Some(seed) = profile.local_pq_seed_hex.as_deref() {
        if seed.len() != 128 || !seed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(YipError::Crypto(
                "Invalid ML-KEM seed: expected 128 hex characters".to_string(),
            ));
        }
        hasher.update(&[1]);
        hasher.update(&(seed.len() as u64).to_le_bytes());
        hasher.update(seed.as_bytes());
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
    open_key_backup_detailed(backup, phrase, passphrase).map(|(p, _)| p)
}

/// Overwrite every string in a JSON value (it may hold keys).
fn wipe_json(v: &mut serde_json::Value) {
    use zeroize::Zeroize;
    match v {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(items) => items.iter_mut().for_each(wipe_json),
        serde_json::Value::Object(map) => map.values_mut().for_each(wipe_json),
        _ => {}
    }
}

/// Top-level sealed fields this version does not know (set, not null),
/// sorted. A newer app may have written them; this one drops them.
fn unknown_fields(plaintext: &[u8], profile: &Profile) -> Vec<String> {
    let Ok(mut sealed) = serde_json::from_slice::<serde_json::Value>(plaintext) else {
        return Vec::new();
    };
    let mut known = serde_json::to_value(profile).unwrap_or_default();
    let mut out: Vec<String> = match (&sealed, &known) {
        (serde_json::Value::Object(s), serde_json::Value::Object(k)) => s
            .iter()
            .filter(|(key, value)| !value.is_null() && !k.contains_key(key.as_str()))
            .map(|(key, _)| key.clone())
            .collect(),
        _ => Vec::new(),
    };
    wipe_json(&mut sealed);
    wipe_json(&mut known);
    out.sort();
    out
}

/// [`open_key_backup`], also returning the sealed fields this version does
/// not know (see [`unknown_fields`]), unescaped.
pub fn open_key_backup_detailed(
    backup: &SealedKeyBackup,
    phrase: &str,
    passphrase: &str,
) -> Result<(Profile, Vec<String>), YipError> {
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
    let mut profile: Profile = serde_json::from_slice(&plaintext).map_err(|e| {
        YipError::Crypto(format!(
            "Backup holds no valid profile: {}",
            display_safe(&e.to_string())
        ))
    })?;
    let matches = profile.id == backup.profile_id
        && profile.network_id == backup.network_id
        && key_fingerprint(&profile).is_ok_and(|fp| fp == backup.fingerprint);
    if !matches {
        wipe_secrets(&mut profile);
        return Err(YipError::Crypto(
            "Backup header does not match its sealed keys".into(),
        ));
    }
    let unknown = unknown_fields(&plaintext, &profile);
    Ok((profile, unknown))
}

/// The secrets in `profile` besides the two private keys, by name.
pub fn extra_secrets(profile: &Profile) -> Vec<String> {
    [
        (profile.obf_psk_hex.is_some(), "obfuscation key"),
        (profile.control_ticket.is_some(), "control ticket"),
        (
            profile.control_sign_private_hex.is_some(),
            "control signing key",
        ),
    ]
    .into_iter()
    .filter(|(present, _)| *present)
    .map(|(_, name)| name.to_string())
    .collect()
}

/// Overwrite a profile copy's secret strings before it is dropped.
fn wipe_secrets(profile: &mut Profile) {
    use zeroize::Zeroize;
    for secret in [
        &mut profile.local_private_hex,
        &mut profile.local_pq_seed_hex,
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

/// Longest piece of text shown per entry, and most entries shown per list.
const MAX_ENTRY_CHARS: usize = 160;
const MAX_LIST_ENTRIES: usize = 32;

/// `s` made safe to show: printable ASCII is kept, everything else
/// (control, bidi, zero-width and any non-ASCII character) is shown as an
/// escape such as `\u{202e}`, and a backslash as `\\`. Long text is cut.
pub fn display_safe(s: &str) -> String {
    escape_capped(s, MAX_ENTRY_CHARS)
}

/// [`display_safe`] without the cut, for a "show all" view.
pub fn display_safe_full(s: &str) -> String {
    escape_capped(s, usize::MAX)
}

fn escape_capped(s: &str, cap: usize) -> String {
    let total = s.chars().count();
    let mut out = String::new();
    for c in s.chars().take(cap) {
        match c {
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{{{:04x}}}", c as u32);
            }
        }
    }
    if total > cap {
        use std::fmt::Write as _;
        let _ = write!(out, "... (+{} chars)", total - cap);
    }
    out
}

/// One entry of a list or object, on one line, escaped and cut at `cap`.
fn render_inline(v: &serde_json::Value, cap: usize) -> String {
    match v {
        serde_json::Value::Null => "none".into(),
        serde_json::Value::String(s) if s.is_empty() => "(empty)".into(),
        serde_json::Value::String(s) => escape_capped(s, cap),
        other => escape_capped(&other.to_string(), cap),
    }
}

/// A setting's raw value in display form: lists one entry per line, objects
/// one key per line, every piece escaped; entries cut at `cap` chars and
/// lists at `max_entries`.
fn render_value_with(v: &serde_json::Value, cap: usize, max_entries: usize) -> String {
    let lines: Vec<String> = match v {
        serde_json::Value::Array(items) if items.is_empty() => vec!["none".into()],
        serde_json::Value::Array(items) => items.iter().map(|i| render_inline(i, cap)).collect(),
        serde_json::Value::Object(map) => map
            .iter()
            .map(|(k, v)| format!("{}: {}", escape_capped(k, cap), render_inline(v, cap)))
            .collect(),
        other => vec![render_inline(other, cap)],
    };
    let more = lines.len().saturating_sub(max_entries);
    let mut shown: Vec<String> = lines.into_iter().take(max_entries).collect();
    if more > 0 {
        shown.push(format!("... (+{more} more)"));
    }
    shown.join("\n")
}

/// The capped display form.
fn render_value(v: &serde_json::Value) -> String {
    render_value_with(v, MAX_ENTRY_CHARS, MAX_LIST_ENTRIES)
}

/// The whole value, escaped, when the capped form cut it.
fn render_full_if_cut(v: &serde_json::Value, shown: &str) -> Option<String> {
    let full = render_value_with(v, usize::MAX, usize::MAX);
    (full != shown).then_some(full)
}

/// Field label used when settings differ outside the listed ones.
pub const OTHER_SETTINGS: &str = "other settings";

/// Every profile setting with its raw value. `Profile` and
/// `MagicDnsConfig` are destructured without `..`: a new field does not
/// compile until someone decides whether it is a setting to show or a
/// secret compared through [`key_fingerprint`]. Private keys and tickets
/// are never listed.
fn setting_values(profile: &Profile) -> Vec<(&'static str, serde_json::Value)> {
    use serde_json::{json, Value};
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
        directory_node_id,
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
        local_pq_seed_hex: _,
        member_sign_private_hex: _,
        obf_psk_hex: _,
        control_ticket: _,
        control_sign_private_hex: _,
        // Not settings: normalised away by `comparable_hash`.
        mnemonic_backup: _,
        created_at: _,
    } = profile;
    let dns_fields = |d: &crate::dns::MagicDnsConfig| {
        let crate::dns::MagicDnsConfig {
            enabled,
            magic_domain,
            search_domains,
            upstreams,
            doh_provider,
            route_all_dns,
            mdns_enabled,
            records,
        } = d;
        [
            json!(enabled),
            json!(magic_domain),
            json!(search_domains),
            json!(upstreams),
            json!(doh_provider),
            json!(route_all_dns),
            json!(mdns_enabled),
            json!(records),
        ]
    };
    let [dns_enabled, magic_domain, search_domains, dns_upstreams, doh_provider, route_all_dns, dns_mdns, dns_records] =
        match magic_dns {
            Some(d) => dns_fields(d),
            None => std::array::from_fn(|_| Value::Null),
        };
    let split_fields = |c: &crate::profile::SplitTunnelConfig| {
        let crate::profile::SplitTunnelConfig {
            enabled,
            mode,
            cidrs,
            domains,
            apps,
        } = c;
        [
            json!(enabled),
            json!(mode),
            json!(cidrs),
            json!(domains),
            json!(apps),
        ]
    };
    let [split_enabled, split_mode, split_cidrs, split_domains, split_apps] = match split_tunnel {
        Some(c) => split_fields(c),
        None => std::array::from_fn(|_| Value::Null),
    };
    vec![
        ("id", json!(id)),
        ("name", json!(name)),
        ("network_id", json!(network_id)),
        ("endpoint", json!(endpoint)),
        ("assigned_ip", json!(assigned_ip)),
        ("route_mode", json!(route_mode.as_str())),
        ("exit_gateway_endpoint", json!(exit_gateway_endpoint)),
        ("exit_gateway_public_key", json!(exit_gateway_public_key)),
        (
            "exit_gateway_pq_public_key",
            json!(exit_gateway_pq_public_key),
        ),
        ("control_url", json!(control_url)),
        ("control_mesh_id", json!(control_mesh_id)),
        ("control_node_id", json!(control_node_id)),
        ("directory_node_id", json!(directory_node_id)),
        ("ca_server", json!(ca_server)),
        ("ca_root_pubkey", json!(ca_root_pubkey)),
        ("roots", json!(roots_hex)),
        ("member_cert", json!(member_cert_hex)),
        ("certificate", json!(certificate)),
        ("relays", json!(relays)),
        ("dns_enabled", dns_enabled),
        ("magic_domain", magic_domain),
        ("search_domains", search_domains),
        ("dns_upstreams", dns_upstreams),
        ("doh_provider", doh_provider),
        ("route_all_dns", route_all_dns),
        ("dns_mdns_enabled", dns_mdns),
        ("dns_records", dns_records),
        ("mdns_enabled", json!(mdns_enabled)),
        ("split_enabled", split_enabled),
        ("split_mode", split_mode),
        ("split_cidrs", split_cidrs),
        ("split_domains", split_domains),
        ("split_apps", split_apps),
        ("daita_enabled", json!(daita_enabled)),
        ("daita", json!(daita_config)),
        ("fec", json!(fec_config)),
        ("auto_connect", json!(auto_connect)),
        ("device_name", json!(device_name)),
        ("crypto_workers", json!(crypto_workers)),
    ]
}

/// Every profile setting in display form (see [`display_safe`]).
pub fn trust_settings(profile: &Profile) -> Vec<crate::mnemonic::ProfileSetting> {
    setting_values(profile)
        .into_iter()
        .map(|(field, value)| {
            let shown = render_value(&value);
            crate::mnemonic::ProfileSetting {
                field: field.to_string(),
                full_value: render_full_if_cut(&value, &shown),
                value: shown,
            }
        })
        .collect()
}

/// Names compared loosely for the look-alike warning: case and anything but
/// ASCII letters and digits are ignored.
fn loose_name(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Profiles with a different id that share `backup`'s name (compared
/// loosely) or network ID.
pub fn similar_profiles<'a>(
    profiles: impl IntoIterator<Item = &'a Profile>,
    backup: &Profile,
) -> Vec<crate::mnemonic::SimilarProfile> {
    let name = loose_name(&backup.name);
    profiles
        .into_iter()
        .filter(|p| p.id != backup.id)
        .filter_map(|p| {
            let same_name =
                p.name == backup.name || (!name.is_empty() && loose_name(&p.name) == name);
            let same_network = p.network_id.eq_ignore_ascii_case(&backup.network_id);
            (same_name || same_network).then(|| crate::mnemonic::SimilarProfile {
                profile_name: display_safe(&p.name),
                same_name,
                same_network,
            })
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
    // Raw values are compared, not their display form: two values that
    // escape or cut to the same text still count as different.
    let mut diffs: Vec<_> = setting_values(current)
        .into_iter()
        .zip(setting_values(backup))
        .filter(|((_, a), (_, b))| a != b)
        .map(|((field, a), (_, b))| {
            let (current, backup) = (render_value(&a), render_value(&b));
            let (full_a, full_b) = (
                render_full_if_cut(&a, &current),
                render_full_if_cut(&b, &backup),
            );
            let cut = full_a.is_some() || full_b.is_some();
            crate::mnemonic::ProfileDifference {
                field: field.to_string(),
                full_current: cut.then(|| full_a.unwrap_or_else(|| current.clone())),
                full_backup: cut.then(|| full_b.unwrap_or_else(|| backup.clone())),
                current,
                backup,
            }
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
            full_current: None,
            full_backup: None,
        });
    }
    if diffs.is_empty() && !profiles_match(current, backup) {
        diffs.push(crate::mnemonic::ProfileDifference {
            field: OTHER_SETTINGS.into(),
            current: "differs".into(),
            backup: "differs".into(),
            full_current: None,
            full_backup: None,
        });
    }
    diffs
}

/// How restoring `backup` would change `existing`, the profile that already
/// has its id: whether the keys match, every differing setting, and whether
/// the user must confirm (any difference at all). Shared by the desktop app
/// and the native apps (#114).
pub fn existing_profile_info(
    existing: &Profile,
    backup: &Profile,
    backup_fp: &str,
) -> crate::mnemonic::ExistingProfileInfo {
    let fingerprint = key_fingerprint(existing).unwrap_or_default();
    let same_keys = fingerprint == backup_fp;
    crate::mnemonic::ExistingProfileInfo {
        profile_name: display_safe(&existing.name),
        // The whole profile is compared, not only the listed settings.
        needs_confirmation: !same_keys || !profiles_match(existing, backup),
        same_keys,
        differences: profile_differences(existing, backup),
        profile_hash: profile_hash(existing),
        fingerprint,
    }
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
    fn the_ml_kem_seed_is_backed_up_and_fingerprinted() {
        let without = keyed_profile();
        let mut with = keyed_profile();
        with.local_pq_seed_hex = Some("66".repeat(64));
        let backup = seal_profile_keys(&with, PHRASE, "").unwrap();
        assert!(!backup.to_text().unwrap().contains(&"66".repeat(64)));
        assert_ne!(backup.fingerprint, key_fingerprint(&without).unwrap());
        let restored = open_key_backup(&backup, PHRASE, "").unwrap();
        assert_eq!(restored.local_pq_seed_hex, with.local_pq_seed_hex);

        for bad in ["66".repeat(32), "zz".repeat(64)] {
            with.local_pq_seed_hex = Some(bad);
            assert!(key_fingerprint(&with).is_err());
        }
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

        // profile_name and created_at are not compared after decryption:
        // only the AEAD tag catches them. Changed in the file text, opening
        // fails at authentication, not at the header check.
        let aead_err = "Cannot open the backup";
        let text = backup.to_text().unwrap();
        for (field, forged) in [
            ("profile_name", "someone else"),
            ("created_at", "2030-01-01T00:00:00Z"),
        ] {
            let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert!(v.get(field).is_some(), "{field} is a header field");
            v[field] = serde_json::Value::String(forged.into());
            let forged_text = serde_json::to_string(&v).unwrap();
            let forged_backup = SealedKeyBackup::from_text(&forged_text).unwrap();
            let err = open_key_backup(&forged_backup, PHRASE, "")
                .unwrap_err()
                .to_string();
            assert!(err.contains(aead_err), "{field}: {err}");
        }
        // The untouched text still opens, so the failures above are the tag.
        let reread = SealedKeyBackup::from_text(&text).unwrap();
        assert!(open_key_backup(&reread, PHRASE, "").is_ok());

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
            "roots",
            "magic_domain",
            "search_domains",
            "dns_upstreams",
            "doh_provider",
            "route_all_dns",
            "dns_records",
            "mdns_enabled",
            "split_enabled",
            "split_mode",
            "split_cidrs",
            "split_domains",
            "split_apps",
            "daita_enabled",
            "daita",
            "fec",
            "auto_connect",
            "device_name",
            "crypto_workers",
            "directory_node_id",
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
            cidrs: vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()],
            ..Default::default()
        });
        let mut dns = crate::dns::MagicDnsConfig::default();
        dns.route_all_dns = !dns.route_all_dns;
        changed.magic_dns = Some(dns);
        changed.daita_enabled = !base.daita_enabled;
        changed.daita_config = Some(crate::profile::DaitaConfig::for_mode(
            crate::profile::DaitaMode::MaxResilience,
        ));
        let diffs = profile_differences(&base, &changed);
        let names: Vec<&str> = diffs.iter().map(|d| d.field.as_str()).collect();
        for f in [
            "exit_gateway_public_key",
            "relays",
            "route_mode",
            "split_enabled",
            "split_cidrs",
            "route_all_dns",
            "daita_enabled",
            "daita",
        ] {
            assert!(names.contains(&f), "{f}: {names:?}");
        }
        let relays = diffs.iter().find(|d| d.field == "relays").unwrap();
        assert_eq!(relays.current, "none");
        assert_eq!(relays.backup, "r1:443\nr2:443", "one entry per line");
        let cidrs = diffs.iter().find(|d| d.field == "split_cidrs").unwrap();
        assert_eq!(
            cidrs.backup, "10.0.0.0/8\n192.168.0.0/16",
            "one CIDR per line"
        );
        assert!(
            !trust_settings(&changed)
                .iter()
                .any(|s| s.value.contains(&"11".repeat(32))),
            "private keys are never listed"
        );
    }

    #[test]
    fn preview_text_is_escaped_capped_and_compared_raw() {
        let mut p = keyed_profile();
        p.name = "evil\u{202e}gnp.exe\u{200b}\x1b[31m\\".into();
        p.relays = vec!["a:1".into(), "b\nc:2".into()];
        let shown = trust_settings(&p);
        let value = |f: &str| shown.iter().find(|s| s.field == f).unwrap().value.clone();
        assert_eq!(
            value("name"),
            "evil\\u{202e}gnp.exe\\u{200b}\\u{001b}[31m\\\\"
        );
        assert_eq!(value("relays"), "a:1\nb\\u{000a}c:2");
        for s in &shown {
            assert!(
                s.value
                    .chars()
                    .all(|c| c == '\n' || (' '..='~').contains(&c)),
                "{}: {:?}",
                s.field,
                s.value
            );
        }

        // Capped: long text and long lists are cut, and say how much.
        p.endpoint = Some("x".repeat(10_000));
        p.relays = (0..100).map(|i| format!("r{i}:443")).collect();
        let shown = trust_settings(&p);
        let value = |f: &str| shown.iter().find(|s| s.field == f).unwrap().value.clone();
        assert!(value("endpoint").len() < 200);
        assert!(value("endpoint").ends_with("(+9840 chars)"));
        let relays = value("relays");
        assert_eq!(relays.lines().count(), MAX_LIST_ENTRIES + 1);
        assert!(relays.ends_with("(+68 more)"));

        // Compared raw: values that differ only past the cut still differ.
        let mut a = keyed_profile();
        a.endpoint = Some("x".repeat(500));
        let mut b = a.clone();
        b.endpoint = Some(format!("{}y", "x".repeat(499)));
        let shown_a = trust_settings(&a);
        let shown_b = trust_settings(&b);
        let ep = |v: &[crate::mnemonic::ProfileSetting]| {
            v.iter()
                .find(|s| s.field == "endpoint")
                .unwrap()
                .value
                .clone()
        };
        assert_eq!(ep(&shown_a), ep(&shown_b), "same display text");
        let diffs = profile_differences(&a, &b);
        assert!(diffs.iter().any(|d| d.field == "endpoint"), "{diffs:?}");
    }

    #[test]
    fn similar_profiles_are_flagged() {
        let backup = keyed_profile();
        let mut same_name = Profile::new(
            "  HOME-Mesh ".into(),
            "other-net".into(),
            crate::profile::RouteMode::MeshOnly,
        );
        let mut base = backup.clone();
        base.name = "home mesh".into();
        same_name.id = "other-id".into();
        let mut same_net = Profile::new(
            "Work".into(),
            backup.network_id.to_uppercase(),
            crate::profile::RouteMode::MeshOnly,
        );
        same_net.id = "third-id".into();
        let unrelated = Profile::new(
            "Unrelated".into(),
            "elsewhere".into(),
            crate::profile::RouteMode::MeshOnly,
        );
        // The same id is the replace case, not a look-alike.
        let found = similar_profiles([&base, &same_name, &same_net, &unrelated], &base);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].same_name && !found[0].same_network);
        assert!(found[1].same_network && !found[1].same_name);
        assert_eq!(found[1].profile_name, "Work");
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

    /// A v1 file made by a separate implementation (Python: blake3, PyNaCl,
    /// BIP-39), with every fingerprint field set and a field this version
    /// does not know. If this fails, the
    /// format or `key_fingerprint` changed and every v1 backup broke.
    #[test]
    fn fixed_v1_file_still_opens() {
        let text = include_str!("../tests/fixtures/key-backup-v1.yipkeys");
        let phrase = "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rhythm alien crouch range attend journey unaware";
        let backup = SealedKeyBackup::from_text(text).unwrap();
        assert_eq!(backup.fingerprint, "071dd2e5c1553b893af0d6b0abb34ee4");
        let (profile, unknown) = open_key_backup_detailed(&backup, phrase, "fixture").unwrap();
        assert_eq!(profile.id, "fixture-profile-v1");
        assert_eq!(
            profile.local_private_hex.as_deref(),
            Some("11".repeat(32).as_str())
        );
        assert_eq!(
            key_fingerprint(&profile).unwrap(),
            "071dd2e5c1553b893af0d6b0abb34ee4"
        );
        assert_eq!(unknown, vec!["future_setting".to_string()]);
        // All ten hashed fields are set, each to a different value, so a
        // reordering of the list (say control_ticket and control_mesh_id)
        // changes the fingerprint and fails here.
        assert_eq!(profile.control_ticket.as_deref(), Some("ticket-0001"));
        assert_eq!(profile.control_mesh_id.as_deref(), Some("mesh-0002"));
        assert_eq!(profile.control_node_id.as_deref(), Some("node-0003"));
        assert_eq!(
            extra_secrets(&profile),
            vec![
                "obfuscation key".to_string(),
                "control ticket".to_string(),
                "control signing key".to_string()
            ]
        );
        assert!(open_key_backup(&backup, phrase, "wrong").is_err());
    }

    #[test]
    fn long_values_have_a_full_form_and_errors_are_escaped() {
        let mut p = Profile::new("x".into(), "y".into(), crate::profile::RouteMode::MeshOnly);
        p.relays = (0..40).map(|i| format!("relay-{i}:443")).collect();
        p.device_name = Some("d".repeat(300));
        let settings = trust_settings(&p);
        let relays = settings.iter().find(|s| s.field == "relays").unwrap();
        assert!(relays.value.contains("(+8 more)"));
        let full = relays.full_value.as_deref().unwrap();
        assert_eq!(full.lines().count(), 40);
        let name = settings.iter().find(|s| s.field == "device_name").unwrap();
        assert_eq!(name.full_value.as_deref(), Some("d".repeat(300).as_str()));
        let short = settings.iter().find(|s| s.field == "name").unwrap();
        assert!(short.full_value.is_none());

        let mut q = p.clone();
        q.relays.push("extra:1".into());
        let d = profile_differences(&p, &q);
        let r = d.iter().find(|d| d.field == "relays").unwrap();
        assert_eq!(r.full_backup.as_deref().unwrap().lines().count(), 41);

        let err = SealedKeyBackup::from_text("{\"format\": \"x\u{202e}\", \"version\": 1}")
            .unwrap_err()
            .to_string();
        assert!(!err.contains('\u{202e}'), "{err}");
        let bad_format = r#"{"format":"evil\u202e","version":1,"profile_id":"a","profile_name":"a","network_id":"a","fingerprint":"a","created_at":"a","nonce_hex":"","ciphertext_hex":""}"#;
        let err = SealedKeyBackup::from_text(bad_format)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("\\u{202e}") && !err.contains('\u{202e}'),
            "{err}"
        );
    }

    #[test]
    fn directory_node_id_is_sealed_and_kept() {
        let phrase = crate::mnemonic::generate_mnemonic_phrase()
            .unwrap()
            .to_string();
        let mut p = Profile::new(
            "phone".into(),
            "net".into(),
            crate::profile::RouteMode::MeshOnly,
        );
        p.local_private_hex = Some("11".repeat(32));
        p.member_sign_private_hex = Some("22".repeat(32));
        p.directory_node_id = Some("node-7".into());
        let text = seal_profile_keys(&p, &phrase, "")
            .unwrap()
            .to_text()
            .unwrap();
        assert!(!text.contains("node-7"), "sealed with the rest");
        let opened =
            open_key_backup(&SealedKeyBackup::from_text(&text).unwrap(), &phrase, "").unwrap();
        assert_eq!(opened.directory_node_id.as_deref(), Some("node-7"));
        // Through the desktop's JSON (profiles.json, the UI) unchanged.
        let json = serde_json::to_string(&opened).unwrap();
        let back: Profile = serde_json::from_str(&json).unwrap();
        assert_eq!(back.directory_node_id.as_deref(), Some("node-7"));
        // Older profiles without it still load.
        let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
        v.as_object_mut().unwrap().remove("directory_node_id");
        let old: Profile = serde_json::from_value(v).unwrap();
        assert_eq!(old.directory_node_id, None);
    }
}
