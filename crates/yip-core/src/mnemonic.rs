use crate::errors::YipError;
pub use bip39;
use bip39::{Language, Mnemonic};
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;

/// Number of bytes of entropy for a 24-word (256-bit) BIP-39 mnemonic.
pub const BIP39_24_WORDS_ENTROPY_BYTES: usize = 32;
/// Number of bytes of entropy for a 12-word (128-bit) BIP-39 mnemonic.
pub const BIP39_12_WORDS_ENTROPY_BYTES: usize = 16;

/// Detailed result of generating a BIP-39 mnemonic secret phrase.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MnemonicGenerationResult {
    pub phrase: String,
    pub words: Vec<String>,
    pub word_count: usize,
    pub entropy_hex: String,
    pub node_ed25519_pubkey: String,
    pub node_mlkem768_pubkey_fingerprint: String,
    pub overlay_ipv6: String,
    pub checksum_valid: bool,
}

/// Verification result for a mnemonic phrase.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MnemonicValidationResult {
    pub valid: bool,
    pub word_count: usize,
    pub error: Option<String>,
    pub checksum_valid: bool,
    pub derived_ipv6: Option<String>,
    pub derived_pubkey: Option<String>,
}

/// A randomized question in the paper backup verification quiz.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuizQuestion {
    /// 1-based index of the word in the mnemonic (1..=24).
    pub slot: usize,
    /// 4 multiple choice options (one correct, 3 distractors).
    pub options: Vec<String>,
    /// The correct answer word.
    pub correct_word: String,
}

/// Interactive quiz to ensure the user actually wrote down their recovery phrase.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupQuiz {
    pub questions: Vec<QuizQuestion>,
}

/// Status of the mnemonic backup for a node identity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MnemonicBackupStatus {
    pub profile_id: String,
    pub backed_up: bool,
    pub verified_at: Option<String>,
    pub fingerprint: String,
}

/// Result of restoring a profile from a sealed key backup and its phrase.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeRestoreResult {
    pub success: bool,
    pub profile_id: String,
    pub profile_name: String,
    pub network_id: String,
    pub overlay_ipv6: String,
    /// [`crate::key_backup::key_fingerprint`] of the restored keys.
    pub fingerprint: String,
    /// Settings sections that were invalid and reset to defaults so the
    /// keys could still be restored. Display-safe.
    #[serde(default)]
    pub reset_settings: Vec<String>,
}

/// One setting that affects traffic or trust, as shown to the user.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileSetting {
    pub field: String,
    pub value: String,
    /// The whole value, escaped but not cut, when `value` was cut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_value: Option<String>,
}

/// A setting whose value differs between the existing profile and a backup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileDifference {
    pub field: String,
    pub current: String,
    pub backup: String,
    /// The whole values, escaped but not cut, when either side was cut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_current: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_backup: Option<String>,
}

/// What a backup holds, shown before anything is restored. `existing` is set
/// when a profile with the same id is already present.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyBackupPreview {
    pub profile_id: String,
    pub profile_name: String,
    pub network_id: String,
    pub fingerprint: String,
    pub created_at: String,
    /// Everything in the backup that affects traffic or trust.
    pub settings: Vec<ProfileSetting>,
    /// Hash of the exact backup file text: the restore must present it.
    pub backup_hash: String,
    pub existing: Option<ExistingProfileInfo>,
    /// Other profiles (different id) with the same name or network ID: the
    /// backup may be posing as one of them.
    #[serde(default)]
    pub similar_profiles: Vec<SimilarProfile>,
    /// Settings sections that are invalid and will be reset to defaults on
    /// restore; the keys are restored regardless. Display-safe.
    #[serde(default)]
    pub reset_settings: Vec<String>,
    /// Sealed fields this version does not know and will drop (written by
    /// a newer app). Display-safe.
    #[serde(default)]
    pub unknown_fields: Vec<String>,
    /// Secrets in the backup besides the two private keys (obfuscation key,
    /// control ticket, control signing key), named, never shown.
    #[serde(default)]
    pub extra_secrets: Vec<String>,
}

/// A profile with a different id that shares the backup's name or network.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimilarProfile {
    /// Display-safe (escaped) name of the other profile.
    pub profile_name: String,
    pub same_name: bool,
    pub same_network: bool,
}

/// The profile a restore would replace.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExistingProfileInfo {
    pub profile_name: String,
    /// Empty when the existing profile holds no keys.
    pub fingerprint: String,
    /// True when the existing profile already holds exactly these keys.
    pub same_keys: bool,
    /// Settings that differ from the backup's.
    pub differences: Vec<ProfileDifference>,
    /// Hash of the existing profile as previewed: the restore must present
    /// it, so a profile changed since the preview is not silently replaced.
    pub profile_hash: String,
    /// True when restoring needs the user's explicit confirmation: the keys
    /// or any setting differ.
    pub needs_confirmation: bool,
}

/// A sealed key backup file, ready to save.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyBackupFile {
    pub file_name: String,
    pub contents: String,
    pub fingerprint: String,
    pub network_id: String,
}

/// Generate a cryptographically secure 24-word (256-bit entropy) BIP-39 mnemonic.
pub fn generate_mnemonic_phrase() -> Result<Mnemonic, YipError> {
    let mut entropy = [0u8; BIP39_24_WORDS_ENTROPY_BYTES];
    getrandom::fill(&mut entropy)
        .map_err(|e| YipError::Crypto(format!("Failed to sample entropy: {e}")))?;
    Mnemonic::from_entropy(&entropy)
        .map_err(|e| YipError::Crypto(format!("Failed to generate mnemonic: {e}")))
}

/// Validate a BIP-39 mnemonic phrase against the English dictionary and checksum.
pub fn validate_mnemonic_phrase(phrase: &str) -> MnemonicValidationResult {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    let word_count = words.len();
    if word_count != 12 && word_count != 18 && word_count != 24 {
        return MnemonicValidationResult {
            valid: false,
            word_count,
            error: Some(format!(
                "Invalid word count ({word_count}): BIP-39 requires exactly 12, 18, or 24 words"
            )),
            checksum_valid: false,
            derived_ipv6: None,
            derived_pubkey: None,
        };
    }

    match Mnemonic::parse_in_normalized(Language::English, phrase) {
        Ok(m) => {
            let (ipv6, pubkey, _) = derive_node_credentials(&m, "");
            MnemonicValidationResult {
                valid: true,
                word_count,
                error: None,
                checksum_valid: true,
                derived_ipv6: Some(ipv6.to_string()),
                derived_pubkey: Some(hex::encode(pubkey)),
            }
        }
        Err(e) => MnemonicValidationResult {
            valid: false,
            word_count,
            error: Some(format!("BIP-39 checksum or word validation failed: {e}")),
            checksum_valid: false,
            derived_ipv6: None,
            derived_pubkey: None,
        },
    }
}

/// Derive deterministic node identity (Ed25519 + ML-KEM-768 seed + IPv6) from a validated mnemonic.
pub fn derive_node_credentials(
    mnemonic: &Mnemonic,
    passphrase: &str,
) -> (Ipv6Addr, [u8; 32], [u8; 32]) {
    let seed = mnemonic.to_seed(passphrase);

    // Domain separation using Blake3
    let ed25519_seed = blake3::derive_key("yip-node-identity-ed25519-v1", &seed);
    let mlkem_seed = blake3::derive_key("yip-node-kem768-seed-v1", &seed);

    let signing_key = ed25519_dalek::SigningKey::from_bytes(&ed25519_seed);
    let verifying_key = signing_key.verifying_key();
    let ed25519_pub = *verifying_key.as_bytes();

    // Derive self-certifying IPv6 from Ed25519 public key
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"yip-self-certifying-ipv6-v1");
    hasher.update(&ed25519_pub);
    let hash = hasher.finalize();

    let mut ip_bytes = [0u8; 16];
    ip_bytes[0] = 0xfd;
    ip_bytes[1] = 0x00;
    ip_bytes[2] = 0x79; // 'y'
    ip_bytes[3] = 0x69; // 'i'
    ip_bytes[4] = 0x70; // 'p'
    ip_bytes[5..16].copy_from_slice(&hash.as_bytes()[0..11]);
    let ipv6 = Ipv6Addr::from(ip_bytes);

    (ipv6, ed25519_pub, mlkem_seed)
}

/// Restore node identity credentials directly from a mnemonic phrase string.
pub fn restore_node_identity(
    phrase: &str,
    passphrase: Option<&str>,
) -> Result<(Ipv6Addr, [u8; 32], [u8; 32]), YipError> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
        .map_err(|e| YipError::Crypto(format!("Invalid mnemonic: {e}")))?;
    let pass = passphrase.unwrap_or("");
    Ok(derive_node_credentials(&mnemonic, pass))
}

/// Create a 3-question verification quiz from a mnemonic phrase.
pub fn create_backup_quiz(phrase: &str, num_questions: usize) -> Result<BackupQuiz, YipError> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
        .map_err(|e| YipError::Crypto(format!("Invalid mnemonic: {e}")))?;

    let words: Vec<&str> = mnemonic.words().collect();
    let total_words = words.len();
    if total_words == 0 {
        return Err(YipError::Crypto("Empty mnemonic".into()));
    }

    let num_q = num_questions.clamp(1, total_words.min(6));

    // Pick unique slots
    let mut slots = Vec::new();
    while slots.len() < num_q {
        let mut r = [0u8; 2];
        let _ = getrandom::fill(&mut r);
        let slot = (u16::from_le_bytes(r) as usize % total_words) + 1;
        if !slots.contains(&slot) {
            slots.push(slot);
        }
    }
    slots.sort_unstable();

    let all_bip39 = Language::English.word_list();
    let mut questions = Vec::new();

    for slot in slots {
        let correct_word = words[slot - 1].to_string();
        let mut options = vec![correct_word.clone()];

        // Pick 3 random distractors from BIP-39 word list
        while options.len() < 4 {
            let mut r = [0u8; 2];
            let _ = getrandom::fill(&mut r);
            let idx = u16::from_le_bytes(r) as usize % all_bip39.len();
            let distractor = all_bip39[idx].to_string();
            if !options.contains(&distractor) {
                options.push(distractor);
            }
        }

        // Shuffle options pseudo-randomly
        for i in (1..options.len()).rev() {
            let mut r = [0u8; 1];
            let _ = getrandom::fill(&mut r);
            let j = r[0] as usize % (i + 1);
            options.swap(i, j);
        }

        questions.push(QuizQuestion {
            slot,
            options,
            correct_word,
        });
    }

    Ok(BackupQuiz { questions })
}

/// Verify answers submitted by user for a backup quiz.
pub fn verify_quiz_answers(phrase: &str, answers: &[(usize, &str)]) -> bool {
    let Ok(mnemonic) = Mnemonic::parse_in_normalized(Language::English, phrase) else {
        return false;
    };
    let words: Vec<&str> = mnemonic.words().collect();
    if answers.is_empty() {
        return false;
    }

    for &(slot, ans) in answers {
        if slot == 0 || slot > words.len() {
            return false;
        }
        if words[slot - 1] != ans.trim().to_lowercase() {
            return false;
        }
    }
    true
}

/// Generate full generation result including keys, fingerprints, and IPv6.
pub fn generate_node_mnemonic_full(
    passphrase: Option<&str>,
) -> Result<MnemonicGenerationResult, YipError> {
    let mnemonic = generate_mnemonic_phrase()?;
    let words: Vec<String> = mnemonic.words().map(|s| s.to_string()).collect();
    let word_count = words.len();
    let phrase = words.join(" ");

    let pass = passphrase.unwrap_or("");
    let (ipv6, ed25519_pub, mlkem_seed) = derive_node_credentials(&mnemonic, pass);

    let entropy = mnemonic.to_entropy();
    let entropy_hex = hex::encode(entropy);
    let node_ed25519_pubkey = hex::encode(ed25519_pub);
    let node_mlkem768_pubkey_fingerprint = hex::encode(&mlkem_seed[0..8]);

    Ok(MnemonicGenerationResult {
        phrase,
        words,
        word_count,
        entropy_hex,
        node_ed25519_pubkey,
        node_mlkem768_pubkey_fingerprint,
        overlay_ipv6: ipv6.to_string(),
        checksum_valid: true,
    })
}

mod hex {
    pub fn encode<T: AsRef<[u8]>>(data: T) -> String {
        let bytes = data.as_ref();
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }
}
