use crate::errors::YipError;
use ed25519_dalek::{SigningKey, VerifyingKey};
use getrandom::SysRng;
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport};
use ml_kem::ml_kem_1024::{self, MlKem1024};
use ml_kem::ml_kem_512::{self, MlKem512};
use ml_kem::ml_kem_768::{self, MlKem768};
use rand_core::UnwrapErr;
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

/// ML-KEM-512 encapsulation key length in bytes (FIPS 203 §7.1).
pub const MLKEM512_EK_LEN: usize = 800;
/// ML-KEM-512 decapsulation key length in bytes (FIPS 203 §7.1).
pub const MLKEM512_DK_LEN: usize = 1632;
/// ML-KEM-512 ciphertext length in bytes (FIPS 203 §7.2).
pub const MLKEM512_CIPHERTEXT_LEN: usize = 768;

/// ML-KEM-768 encapsulation key length in bytes (FIPS 203 §7.1).
pub const MLKEM768_EK_LEN: usize = 1184;
/// ML-KEM-768 decapsulation key length in bytes (FIPS 203 §7.1).
pub const MLKEM768_DK_LEN: usize = 2400;
/// ML-KEM-768 ciphertext length in bytes (FIPS 203 §7.2).
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

/// ML-KEM-1024 encapsulation key length in bytes (FIPS 203 §7.1).
pub const MLKEM1024_EK_LEN: usize = 1568;
/// ML-KEM-1024 decapsulation key length in bytes (FIPS 203 §7.1).
pub const MLKEM1024_DK_LEN: usize = 3168;
/// ML-KEM-1024 ciphertext length in bytes (FIPS 203 §7.2).
pub const MLKEM1024_CIPHERTEXT_LEN: usize = 1568;

/// ML-KEM shared secret length in bytes (FIPS 203).
pub const MLKEM_SHARED_SECRET_LEN: usize = 32;

/// Default protocol identifier string (ML-KEM-768).
pub const PROTOCOL_NAME: &[u8] = b"PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3";
/// Protocol identifier string for ML-KEM-768.
pub const PROTOCOL_NAME_MLKEM768: &[u8] = b"PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3";
/// Protocol identifier string for ML-KEM-1024.
pub const PROTOCOL_NAME_MLKEM1024: &[u8] = b"PQNoise_IKpsk2_25519_MLKEM1024_ChaChaPoly_BLAKE3";
/// Protocol identifier string for ML-KEM-512.
pub const PROTOCOL_NAME_MLKEM512: &[u8] = b"PQNoise_IKpsk2_25519_MLKEM512_ChaChaPoly_BLAKE3";

/// Classical X25519 public key and shared secret length in bytes (RFC 7748).
pub const X25519_KEY_LEN: usize = 32;
/// Concatenated post-quantum + classical hybrid shared secret length in bytes.
pub const HYBRID_SHARED_SECRET_LEN: usize = 64;

/// Supported Post-Quantum Key Encapsulation Mechanism (KEM) algorithms (FIPS 203).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum KemAlgorithm {
    #[serde(rename = "ML-KEM-512")]
    MlKem512,
    #[default]
    #[serde(rename = "ML-KEM-768")]
    MlKem768,
    #[serde(rename = "ML-KEM-1024")]
    MlKem1024,
}

impl KemAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            KemAlgorithm::MlKem512 => "ML-KEM-512",
            KemAlgorithm::MlKem768 => "ML-KEM-768",
            KemAlgorithm::MlKem1024 => "ML-KEM-1024",
        }
    }

    pub fn ek_len(&self) -> usize {
        match self {
            KemAlgorithm::MlKem512 => MLKEM512_EK_LEN,
            KemAlgorithm::MlKem768 => MLKEM768_EK_LEN,
            KemAlgorithm::MlKem1024 => MLKEM1024_EK_LEN,
        }
    }

    pub fn ct_len(&self) -> usize {
        match self {
            KemAlgorithm::MlKem512 => MLKEM512_CIPHERTEXT_LEN,
            KemAlgorithm::MlKem768 => MLKEM768_CIPHERTEXT_LEN,
            KemAlgorithm::MlKem1024 => MLKEM1024_CIPHERTEXT_LEN,
        }
    }

    pub fn security_category(&self) -> &'static str {
        match self {
            KemAlgorithm::MlKem512 => "NIST Level 1 (AES-128 equivalent)",
            KemAlgorithm::MlKem768 => "NIST Level 3 (AES-192 equivalent)",
            KemAlgorithm::MlKem1024 => "NIST Level 5 (AES-256 equivalent)",
        }
    }

    pub fn total_security_bits(&self) -> u32 {
        match self {
            // Classical X25519 (128-bit) + PQC Level 1 (128-bit)
            KemAlgorithm::MlKem512 => 256,
            // Classical X25519 (128-bit) + PQC Level 3 (192-bit) = 320 bits hybrid security margin
            KemAlgorithm::MlKem768 => 320,
            // Classical X25519 (128-bit) + PQC Level 5 (256-bit) = 384 bits hybrid security margin
            KemAlgorithm::MlKem1024 => 384,
        }
    }
}

/// An ML-KEM-768 public encapsulation key (1,184 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem768EncapsKey(pub [u8; MLKEM768_EK_LEN]);

impl std::fmt::Debug for MlKem768EncapsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlKem768EncapsKey([{:02x}{:02x}...{:02x}{:02x}])",
            self.0[0],
            self.0[1],
            self.0[MLKEM768_EK_LEN - 2],
            self.0[MLKEM768_EK_LEN - 1]
        )
    }
}

impl MlKem768EncapsKey {
    pub fn as_bytes(&self) -> &[u8; MLKEM768_EK_LEN] {
        &self.0
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, YipError> {
        if bytes.len() != MLKEM768_EK_LEN {
            return Err(YipError::Crypto(format!(
                "Invalid ML-KEM-768 encapsulation key length: expected {}, got {}",
                MLKEM768_EK_LEN,
                bytes.len()
            )));
        }
        let mut arr = [0u8; MLKEM768_EK_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }
}

/// An ML-KEM-768 private decapsulation key wrapped in zeroizing memory.
pub struct MlKem768DecapsKey(pub Box<ml_kem_768::DecapsulationKey>);

impl std::fmt::Debug for MlKem768DecapsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlKem768DecapsKey([REDACTED])")
    }
}

/// An ML-KEM-768 ciphertext (1,088 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem768Ciphertext(pub [u8; MLKEM768_CIPHERTEXT_LEN]);

impl std::fmt::Debug for MlKem768Ciphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlKem768Ciphertext([{:02x}{:02x}...{:02x}{:02x}])",
            self.0[0],
            self.0[1],
            self.0[MLKEM768_CIPHERTEXT_LEN - 2],
            self.0[MLKEM768_CIPHERTEXT_LEN - 1]
        )
    }
}

impl MlKem768Ciphertext {
    pub fn as_bytes(&self) -> &[u8; MLKEM768_CIPHERTEXT_LEN] {
        &self.0
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, YipError> {
        if bytes.len() != MLKEM768_CIPHERTEXT_LEN {
            return Err(YipError::Crypto(format!(
                "Invalid ML-KEM-768 ciphertext length: expected {}, got {}",
                MLKEM768_CIPHERTEXT_LEN,
                bytes.len()
            )));
        }
        let mut arr = [0u8; MLKEM768_CIPHERTEXT_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }
}

/// Generate a fresh ML-KEM-768 keypair using the operating system entropy source.
pub fn generate_mlkem768_keypair() -> Result<(MlKem768EncapsKey, MlKem768DecapsKey), YipError> {
    let mut rng = UnwrapErr(SysRng);
    let (dk, ek) = MlKem768::generate_keypair_from_rng(&mut rng);
    let ek_bytes = ek.to_bytes();
    let mut ek_arr = [0u8; MLKEM768_EK_LEN];
    ek_arr.copy_from_slice(ek_bytes.as_slice());
    Ok((MlKem768EncapsKey(ek_arr), MlKem768DecapsKey(Box::new(dk))))
}

/// Encapsulate a 32-byte shared secret toward the given `ek`, returning `(ciphertext, shared_secret)`.
///
/// Validates FIPS 203 Section 7.2 ByteDecode_12 (all 12-bit coefficients < 3329) across
/// the 1,152 polynomial coefficient bytes prior to encapsulation.
pub fn mlkem768_encapsulate(
    ek: &MlKem768EncapsKey,
) -> Result<(MlKem768Ciphertext, [u8; MLKEM_SHARED_SECRET_LEN]), YipError> {
    // FIPS 203 §7.2 ByteDecode_12: Verify all 12-bit coefficients are strictly < 3329 (q)
    for chunk in ek.0[..1152].as_chunks::<3>().0 {
        let d0 = u16::from(chunk[0]) | ((u16::from(chunk[1]) & 0x0F) << 8);
        let d1 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        if d0 >= 3329 || d1 >= 3329 {
            return Err(YipError::Crypto(
                "Invalid FIPS 203 ML-KEM-768 coefficient modulus in encapsulation key".to_string(),
            ));
        }
    }

    let ek_arr = Array::from(ek.0);
    let key = ml_kem_768::EncapsulationKey::new(&ek_arr)
        .map_err(|e| YipError::Crypto(format!("Failed to parse ML-KEM-768 key: {e}")))?;
    let (ct, ss) = key.encapsulate();

    let mut ct_arr = [0u8; MLKEM768_CIPHERTEXT_LEN];
    ct_arr.copy_from_slice(ct.as_slice());

    let mut ss_arr = [0u8; MLKEM_SHARED_SECRET_LEN];
    ss_arr.copy_from_slice(ss.as_slice());

    Ok((MlKem768Ciphertext(ct_arr), ss_arr))
}

/// Decapsulate `ct` using `dk`, recovering the 32-byte shared secret.
///
/// Implements FIPS 203 implicit rejection: modified or bit-tampered ciphertexts
/// deterministically return a pseudo-random secret without oracle leakage.
pub fn mlkem768_decapsulate(
    dk: &MlKem768DecapsKey,
    ct: &MlKem768Ciphertext,
) -> Result<[u8; MLKEM_SHARED_SECRET_LEN], YipError> {
    let ct_arr = Array::from(ct.0);
    let ss = dk.0.decapsulate(&ct_arr);
    let mut ss_arr = [0u8; MLKEM_SHARED_SECRET_LEN];
    ss_arr.copy_from_slice(ss.as_slice());
    Ok(ss_arr)
}

/// An ML-KEM-1024 public encapsulation key (1,568 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem1024EncapsKey(pub [u8; MLKEM1024_EK_LEN]);

impl std::fmt::Debug for MlKem1024EncapsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlKem1024EncapsKey([{:02x}{:02x}...{:02x}{:02x}])",
            self.0[0],
            self.0[1],
            self.0[MLKEM1024_EK_LEN - 2],
            self.0[MLKEM1024_EK_LEN - 1]
        )
    }
}

impl MlKem1024EncapsKey {
    pub fn as_bytes(&self) -> &[u8; MLKEM1024_EK_LEN] {
        &self.0
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, YipError> {
        if bytes.len() != MLKEM1024_EK_LEN {
            return Err(YipError::Crypto(format!(
                "Invalid ML-KEM-1024 encapsulation key length: expected {}, got {}",
                MLKEM1024_EK_LEN,
                bytes.len()
            )));
        }
        let mut arr = [0u8; MLKEM1024_EK_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }
}

/// An ML-KEM-1024 private decapsulation key wrapped in zeroizing memory.
pub struct MlKem1024DecapsKey(pub Box<ml_kem_1024::DecapsulationKey>);

impl std::fmt::Debug for MlKem1024DecapsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlKem1024DecapsKey([REDACTED])")
    }
}

/// An ML-KEM-1024 ciphertext (1,568 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem1024Ciphertext(pub [u8; MLKEM1024_CIPHERTEXT_LEN]);

impl std::fmt::Debug for MlKem1024Ciphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlKem1024Ciphertext([{:02x}{:02x}...{:02x}{:02x}])",
            self.0[0],
            self.0[1],
            self.0[MLKEM1024_CIPHERTEXT_LEN - 2],
            self.0[MLKEM1024_CIPHERTEXT_LEN - 1]
        )
    }
}

impl MlKem1024Ciphertext {
    pub fn as_bytes(&self) -> &[u8; MLKEM1024_CIPHERTEXT_LEN] {
        &self.0
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, YipError> {
        if bytes.len() != MLKEM1024_CIPHERTEXT_LEN {
            return Err(YipError::Crypto(format!(
                "Invalid ML-KEM-1024 ciphertext length: expected {}, got {}",
                MLKEM1024_CIPHERTEXT_LEN,
                bytes.len()
            )));
        }
        let mut arr = [0u8; MLKEM1024_CIPHERTEXT_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }
}

/// Generate a fresh ML-KEM-1024 keypair using the operating system entropy source.
pub fn generate_mlkem1024_keypair() -> Result<(MlKem1024EncapsKey, MlKem1024DecapsKey), YipError> {
    let mut rng = UnwrapErr(SysRng);
    let (dk, ek) = MlKem1024::generate_keypair_from_rng(&mut rng);
    let ek_bytes = ek.to_bytes();
    let mut ek_arr = [0u8; MLKEM1024_EK_LEN];
    ek_arr.copy_from_slice(ek_bytes.as_slice());
    Ok((MlKem1024EncapsKey(ek_arr), MlKem1024DecapsKey(Box::new(dk))))
}

/// Encapsulate a 32-byte shared secret toward the given ML-KEM-1024 `ek`, returning `(ciphertext, shared_secret)`.
///
/// Validates FIPS 203 Section 7.2 ByteDecode_12 (all 12-bit coefficients < 3329) across
/// the 1,536 polynomial coefficient bytes prior to encapsulation.
pub fn mlkem1024_encapsulate(
    ek: &MlKem1024EncapsKey,
) -> Result<(MlKem1024Ciphertext, [u8; MLKEM_SHARED_SECRET_LEN]), YipError> {
    for chunk in ek.0[..1536].as_chunks::<3>().0 {
        let d0 = u16::from(chunk[0]) | ((u16::from(chunk[1]) & 0x0F) << 8);
        let d1 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        if d0 >= 3329 || d1 >= 3329 {
            return Err(YipError::Crypto(
                "Invalid FIPS 203 ML-KEM-1024 coefficient modulus in encapsulation key".to_string(),
            ));
        }
    }

    let ek_arr = Array::from(ek.0);
    let key = ml_kem_1024::EncapsulationKey::new(&ek_arr)
        .map_err(|e| YipError::Crypto(format!("Failed to parse ML-KEM-1024 key: {e}")))?;
    let (ct, ss) = key.encapsulate();

    let mut ct_arr = [0u8; MLKEM1024_CIPHERTEXT_LEN];
    ct_arr.copy_from_slice(ct.as_slice());

    let mut ss_arr = [0u8; MLKEM_SHARED_SECRET_LEN];
    ss_arr.copy_from_slice(ss.as_slice());

    Ok((MlKem1024Ciphertext(ct_arr), ss_arr))
}

/// Decapsulate `ct` using `dk`, recovering the 32-byte shared secret.
///
/// Implements FIPS 203 implicit rejection: modified or bit-tampered ciphertexts
/// deterministically return a pseudo-random secret without oracle leakage.
pub fn mlkem1024_decapsulate(
    dk: &MlKem1024DecapsKey,
    ct: &MlKem1024Ciphertext,
) -> Result<[u8; MLKEM_SHARED_SECRET_LEN], YipError> {
    let ct_arr = Array::from(ct.0);
    let ss = dk.0.decapsulate(&ct_arr);
    let mut ss_arr = [0u8; MLKEM_SHARED_SECRET_LEN];
    ss_arr.copy_from_slice(ss.as_slice());
    Ok(ss_arr)
}

/// Combines a 32-byte post-quantum shared secret and 32-byte classical X25519 shared secret
/// into a standard 64-byte hybrid secret (`ss_pqc ‖ ss_x25519`) following draft-kwiatkowski-tls-ecdhe-mlkem.
pub fn combine_hybrid_secrets(
    pqc_ss: &[u8; MLKEM_SHARED_SECRET_LEN],
    x25519_ss: &[u8; X25519_KEY_LEN],
) -> [u8; HYBRID_SHARED_SECRET_LEN] {
    let mut combined = [0u8; HYBRID_SHARED_SECRET_LEN];
    combined[..32].copy_from_slice(pqc_ss);
    combined[32..].copy_from_slice(x25519_ss);
    combined
}

/// Derives a cryptographically strong 32-byte symmetric session key from the hybrid shared secret
/// using BLAKE3 keyed derivation with domain separation.
pub fn derive_hybrid_session_key(
    pqc_ss: &[u8; MLKEM_SHARED_SECRET_LEN],
    x25519_ss: &[u8; X25519_KEY_LEN],
    context: &str,
) -> [u8; 32] {
    let combined = combine_hybrid_secrets(pqc_ss, x25519_ss);
    let mut hasher = blake3::Hasher::new_derive_key(&format!("yip-hybrid-session-v1-{context}"));
    hasher.update(&combined);
    *hasher.finalize().as_bytes()
}

/// Represents the client's initial wire message initiating a hybrid post-quantum handshake.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandshakeInitMessage {
    pub client_x25519_public: [u8; X25519_KEY_LEN],
    pub kem_algorithm: KemAlgorithm,
    pub kem_encaps_key: Vec<u8>,
}

/// Represents the server/peer's response completing the hybrid post-quantum handshake.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandshakeResponseMessage {
    pub peer_x25519_public: [u8; X25519_KEY_LEN],
    pub negotiated_kem: KemAlgorithm,
    pub kem_ciphertext: Vec<u8>,
}

/// Active pending state retained by the initiator awaiting peer response.
pub struct HandshakeInitiatorPending {
    pub client_secret: X25519Secret,
    pub kem_algorithm: KemAlgorithm,
    pub mlkem768_decap: Option<MlKem768DecapsKey>,
    pub mlkem1024_decap: Option<MlKem1024DecapsKey>,
    pub mlkem512_decap: Option<ml_kem_512::DecapsulationKey>,
}

/// Outcome of a successfully negotiated post-quantum hybrid wire handshake.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridHandshakeResult {
    pub negotiated_kem: KemAlgorithm,
    pub session_key: [u8; 32],
    pub session_fingerprint: String,
    pub security_bits: u32,
}

/// Hybrid Post-Quantum Handshake Coordinator simulating client and peer wire negotiation.
pub struct HybridHandshakeNegotiator;

impl HybridHandshakeNegotiator {
    /// Initiate a hybrid client handshake proposing the given KEM algorithm (defaults to ML-KEM-768).
    pub fn initiate(
        preferred_kem: KemAlgorithm,
    ) -> Result<(HandshakeInitMessage, HandshakeInitiatorPending), YipError> {
        let mut rng = UnwrapErr(SysRng);
        let client_secret = X25519Secret::from(SigningKey::generate(&mut rng).to_bytes());
        let client_x25519_public = X25519Public::from(&client_secret).to_bytes();

        match preferred_kem {
            KemAlgorithm::MlKem768 => {
                let (ek, dk) = generate_mlkem768_keypair()?;
                let init = HandshakeInitMessage {
                    client_x25519_public,
                    kem_algorithm: KemAlgorithm::MlKem768,
                    kem_encaps_key: ek.to_vec(),
                };
                let pending = HandshakeInitiatorPending {
                    client_secret,
                    kem_algorithm: KemAlgorithm::MlKem768,
                    mlkem768_decap: Some(dk),
                    mlkem1024_decap: None,
                    mlkem512_decap: None,
                };
                Ok((init, pending))
            }
            KemAlgorithm::MlKem1024 => {
                let (ek, dk) = generate_mlkem1024_keypair()?;
                let init = HandshakeInitMessage {
                    client_x25519_public,
                    kem_algorithm: KemAlgorithm::MlKem1024,
                    kem_encaps_key: ek.to_vec(),
                };
                let pending = HandshakeInitiatorPending {
                    client_secret,
                    kem_algorithm: KemAlgorithm::MlKem1024,
                    mlkem768_decap: None,
                    mlkem1024_decap: Some(dk),
                    mlkem512_decap: None,
                };
                Ok((init, pending))
            }
            KemAlgorithm::MlKem512 => {
                let (dk, ek) = MlKem512::generate_keypair_from_rng(&mut rng);
                let init = HandshakeInitMessage {
                    client_x25519_public,
                    kem_algorithm: KemAlgorithm::MlKem512,
                    kem_encaps_key: ek.to_bytes().to_vec(),
                };
                let pending = HandshakeInitiatorPending {
                    client_secret,
                    kem_algorithm: KemAlgorithm::MlKem512,
                    mlkem768_decap: None,
                    mlkem1024_decap: None,
                    mlkem512_decap: Some(dk),
                };
                Ok((init, pending))
            }
        }
    }

    /// Peer processes the init message, encapsulates the post-quantum secret, completes ECDH,
    /// and generates the response message alongside its own derived session key.
    pub fn respond(
        init: &HandshakeInitMessage,
    ) -> Result<(HandshakeResponseMessage, [u8; 32]), YipError> {
        let mut rng = UnwrapErr(SysRng);
        let peer_secret = X25519Secret::from(SigningKey::generate(&mut rng).to_bytes());
        let peer_x25519_public = X25519Public::from(&peer_secret).to_bytes();

        // Perform X25519 Diffie-Hellman
        let client_x25519_pub = X25519Public::from(init.client_x25519_public);
        let x25519_ss = peer_secret.diffie_hellman(&client_x25519_pub).to_bytes();

        match init.kem_algorithm {
            KemAlgorithm::MlKem768 => {
                let ek = MlKem768EncapsKey::from_bytes(&init.kem_encaps_key)?;
                let (ct, pqc_ss) = mlkem768_encapsulate(&ek)?;
                let session_key = derive_hybrid_session_key(&pqc_ss, &x25519_ss, "wire-handshake");

                let resp = HandshakeResponseMessage {
                    peer_x25519_public,
                    negotiated_kem: KemAlgorithm::MlKem768,
                    kem_ciphertext: ct.to_vec(),
                };
                Ok((resp, session_key))
            }
            KemAlgorithm::MlKem1024 => {
                let ek = MlKem1024EncapsKey::from_bytes(&init.kem_encaps_key)?;
                let (ct, pqc_ss) = mlkem1024_encapsulate(&ek)?;
                let session_key = derive_hybrid_session_key(&pqc_ss, &x25519_ss, "wire-handshake");

                let resp = HandshakeResponseMessage {
                    peer_x25519_public,
                    negotiated_kem: KemAlgorithm::MlKem1024,
                    kem_ciphertext: ct.to_vec(),
                };
                Ok((resp, session_key))
            }
            KemAlgorithm::MlKem512 => {
                let ek_arr = Array::from(
                    <[u8; MLKEM512_EK_LEN]>::try_from(init.kem_encaps_key.as_slice()).map_err(
                        |_| {
                            YipError::Crypto(
                                "Invalid ML-KEM-512 encapsulation key slice length".to_string(),
                            )
                        },
                    )?,
                );
                let ek = ml_kem_512::EncapsulationKey::new(&ek_arr).map_err(|e| {
                    YipError::Crypto(format!("Failed to parse ML-KEM-512 encaps key: {e}"))
                })?;
                let (ct, pqc_ss) = ek.encapsulate();
                let mut pqc_ss_arr = [0u8; 32];
                pqc_ss_arr.copy_from_slice(pqc_ss.as_slice());
                let session_key =
                    derive_hybrid_session_key(&pqc_ss_arr, &x25519_ss, "wire-handshake");

                let resp = HandshakeResponseMessage {
                    peer_x25519_public,
                    negotiated_kem: KemAlgorithm::MlKem512,
                    kem_ciphertext: ct.as_slice().to_vec(),
                };
                Ok((resp, session_key))
            }
        }
    }

    /// Initiator completes the handshake upon receiving the peer's response.
    pub fn complete(
        pending: HandshakeInitiatorPending,
        resp: &HandshakeResponseMessage,
    ) -> Result<HybridHandshakeResult, YipError> {
        let peer_x25519_pub = X25519Public::from(resp.peer_x25519_public);
        let x25519_ss = pending
            .client_secret
            .diffie_hellman(&peer_x25519_pub)
            .to_bytes();

        let pqc_ss = match resp.negotiated_kem {
            KemAlgorithm::MlKem768 => {
                let dk = pending.mlkem768_decap.ok_or_else(|| {
                    YipError::Crypto("Missing ML-KEM-768 decapsulation key".to_string())
                })?;
                let ct = MlKem768Ciphertext::from_bytes(&resp.kem_ciphertext)?;
                mlkem768_decapsulate(&dk, &ct)?
            }
            KemAlgorithm::MlKem1024 => {
                let dk = pending.mlkem1024_decap.ok_or_else(|| {
                    YipError::Crypto("Missing ML-KEM-1024 decapsulation key".to_string())
                })?;
                let ct = MlKem1024Ciphertext::from_bytes(&resp.kem_ciphertext)?;
                mlkem1024_decapsulate(&dk, &ct)?
            }
            KemAlgorithm::MlKem512 => {
                let dk = pending.mlkem512_decap.ok_or_else(|| {
                    YipError::Crypto("Missing ML-KEM-512 decapsulation key".to_string())
                })?;
                let ct_arr = Array::from(
                    <[u8; MLKEM512_CIPHERTEXT_LEN]>::try_from(resp.kem_ciphertext.as_slice())
                        .map_err(|_| {
                            YipError::Crypto(
                                "Invalid ML-KEM-512 ciphertext slice length".to_string(),
                            )
                        })?,
                );
                let ss = dk.decapsulate(&ct_arr);
                let mut ss_arr = [0u8; 32];
                ss_arr.copy_from_slice(ss.as_slice());
                ss_arr
            }
        };

        let session_key = derive_hybrid_session_key(&pqc_ss, &x25519_ss, "wire-handshake");
        let session_fingerprint = format!(
            "{:02x}{:02x}{:02x}{:02x}...{:02x}{:02x}",
            session_key[0],
            session_key[1],
            session_key[2],
            session_key[3],
            session_key[30],
            session_key[31]
        );

        Ok(HybridHandshakeResult {
            negotiated_kem: resp.negotiated_kem,
            session_key,
            session_fingerprint,
            security_bits: resp.negotiated_kem.total_security_bits(),
        })
    }
}

/// Cryptographic identity combining signing, verification, and quantum encapsulation capabilities.
pub struct HybridKeyPair {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    decap_key: ml_kem_512::DecapsulationKey,
    encap_key: ml_kem_512::EncapsulationKey,
}

pub const OVERLAY_ADDR_CONTEXT_V2: &str = "yip-v2-overlay-ipv6-addr";
pub const MESH_PREFIX_LEN: u8 = 8;

/// Derive a node's inner IPv6 address from its public key:
/// `0xfd || BLAKE3-KDF(OVERLAY_ADDR_CONTEXT_V2, pubkey)[0..15]` (occupying fd00::/8).
pub fn derive_overlay_ipv6(public_key: &[u8; 32]) -> Ipv6Addr {
    let digest = blake3::derive_key(OVERLAY_ADDR_CONTEXT_V2, public_key);
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    octets[1..16].copy_from_slice(&digest[0..15]);
    Ipv6Addr::from(octets)
}

/// Derive a node's inner IPv6 address from its public key (alias for `derive_overlay_ipv6`).
pub fn node_addr(pubkey: &[u8; 32]) -> Ipv6Addr {
    derive_overlay_ipv6(pubkey)
}

/// True iff `addr` is the address `pubkey` derives to (self-certification check).
pub fn verify_addr(addr: Ipv6Addr, pubkey: &[u8; 32]) -> bool {
    derive_overlay_ipv6(pubkey) == addr
}

impl HybridKeyPair {
    pub fn ed25519_public_bytes(&self) -> [u8; 32] {
        *self.verifying_key.as_bytes()
    }

    pub fn ed25519_secret_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn ml_kem_public_bytes(&self) -> Vec<u8> {
        self.encap_key.to_bytes().to_vec()
    }

    pub fn ml_kem_secret_bytes(&self) -> Vec<u8> {
        self.decap_key.to_bytes().to_vec()
    }

    pub fn overlay_ipv6_address(&self) -> Ipv6Addr {
        node_addr(self.verifying_key.as_bytes())
    }
}

pub fn generate_hybrid_identity() -> Result<HybridKeyPair, YipError> {
    let mut rng = UnwrapErr(SysRng);
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();
    let (decap_key, encap_key) = ml_kem::MlKem512::generate_keypair_from_rng(&mut rng);

    Ok(HybridKeyPair {
        signing_key,
        verifying_key,
        decap_key,
        encap_key,
    })
}
