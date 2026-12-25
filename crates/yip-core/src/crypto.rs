//! KEM names and sizes for display and configuration, from `yip-crypto`.
//!
//! yip-core has no handshake or cipher of its own here: on the desktop
//! `yipd` runs every handshake (see [`crate::control`]); the mobile engine
//! drives `yip_crypto::Handshake`.

use serde::{Deserialize, Serialize};
use yip_crypto::PqKemAlgorithm;

pub use yip_crypto::{
    MLKEM1024_CIPHERTEXT_LEN, MLKEM1024_DECAPS_KEY_LEN as MLKEM1024_DK_LEN,
    MLKEM1024_ENCAPS_KEY_LEN as MLKEM1024_EK_LEN, MLKEM512_CIPHERTEXT_LEN,
    MLKEM512_DECAPS_KEY_LEN as MLKEM512_DK_LEN, MLKEM512_ENCAPS_KEY_LEN as MLKEM512_EK_LEN,
    MLKEM768_CIPHERTEXT_LEN, MLKEM768_DECAPS_KEY_LEN as MLKEM768_DK_LEN,
    MLKEM768_ENCAPS_KEY_LEN as MLKEM768_EK_LEN, PQ_SHARED_SECRET_LEN as MLKEM_SHARED_SECRET_LEN,
    PROTOCOL_NAME, PROTOCOL_NAME_MLKEM1024, PROTOCOL_NAME_MLKEM512, PROTOCOL_NAME_MLKEM768,
    X25519_PUBLIC_KEY_LEN as X25519_KEY_LEN,
};
pub use yip_proto::addr::{
    derive_overlay_ipv6, node_addr, verify_addr, MESH_PREFIX_LEN, OVERLAY_ADDR_CONTEXT_V2,
};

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

impl From<KemAlgorithm> for PqKemAlgorithm {
    fn from(algo: KemAlgorithm) -> Self {
        match algo {
            KemAlgorithm::MlKem512 => PqKemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768 => PqKemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024 => PqKemAlgorithm::MlKem1024,
        }
    }
}

impl From<PqKemAlgorithm> for KemAlgorithm {
    fn from(algo: PqKemAlgorithm) -> Self {
        match algo {
            PqKemAlgorithm::MlKem512 => KemAlgorithm::MlKem512,
            PqKemAlgorithm::MlKem768 => KemAlgorithm::MlKem768,
            PqKemAlgorithm::MlKem1024 => KemAlgorithm::MlKem1024,
        }
    }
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
        PqKemAlgorithm::from(*self).encaps_key_len()
    }

    pub fn ct_len(&self) -> usize {
        PqKemAlgorithm::from(*self).ciphertext_len()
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
            KemAlgorithm::MlKem512 => 256,
            KemAlgorithm::MlKem768 => 320,
            KemAlgorithm::MlKem1024 => 384,
        }
    }
}
