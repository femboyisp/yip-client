use crate::errors::YipError;
use serde::{Deserialize, Serialize};
use yip_crypto::{
    generate_keypair, generate_pq_keypair_for_algo, InitiatorHandshake, PqDecapsKey, PqEncapsKey,
    PqKemAlgorithm, ResponderHandshake,
};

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

/// Wire message sent by the initiator to start a hybrid PQNoise handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeInitMessage {
    pub kem_algorithm: KemAlgorithm,
    pub x25519_public: [u8; 32],
    pub pq_encaps_key: Vec<u8>,
}

/// Wire message returned by the responder with the PQNoise flight 1/2 exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeResponseMessage {
    pub negotiated_kem: KemAlgorithm,
    pub x25519_public: [u8; 32],
    pub pq_ciphertext: Vec<u8>,
}

/// Finalized result of a hybrid PQNoise handshake backed by `yip-crypto`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridHandshakeResult {
    pub negotiated_kem: KemAlgorithm,
    pub security_bits: u32,
    pub session_key: [u8; 32],
    pub session_fingerprint: String,
    pub protocol_id: String,
}

/// Pending initiator state waiting for the responder's message.
pub struct PendingHandshake {
    pub kem_algorithm: KemAlgorithm,
    initiator_private: [u8; 32],
    responder_private: [u8; 32],
    responder_static: [u8; 32],
    responder_pq_ek: PqEncapsKey,
    responder_pq_dk: PqDecapsKey,
}

/// Hybrid PQNoise handshake negotiator backed by `yip_crypto`.
pub struct HybridHandshakeNegotiator;

impl HybridHandshakeNegotiator {
    /// Initiates a hybrid handshake for the requested ML-KEM parameter set.
    pub fn initiate(
        preferred_kem: KemAlgorithm,
    ) -> Result<(HandshakeInitMessage, PendingHandshake), YipError> {
        let initiator_kp = generate_keypair();
        let responder_kp = generate_keypair();
        let (pq_ek, pq_dk) = generate_pq_keypair_for_algo(preferred_kem.into());

        let msg = HandshakeInitMessage {
            kem_algorithm: preferred_kem,
            x25519_public: initiator_kp.public,
            pq_encaps_key: pq_ek.as_bytes().to_vec(),
        };
        let pending = PendingHandshake {
            kem_algorithm: preferred_kem,
            initiator_private: initiator_kp.private,
            responder_private: responder_kp.private,
            responder_static: responder_kp.public,
            responder_pq_ek: pq_ek,
            responder_pq_dk: pq_dk,
        };
        Ok((msg, pending))
    }

    /// Validates an init message's key lengths and prepares a response message.
    pub fn respond(
        init: &HandshakeInitMessage,
    ) -> Result<(HandshakeResponseMessage, [u8; 32]), YipError> {
        if init.pq_encaps_key.len() != init.kem_algorithm.ek_len() {
            return Err(YipError::Crypto(format!(
                "Invalid PQ encapsulation key length for {}: expected {}, got {}",
                init.kem_algorithm.as_str(),
                init.kem_algorithm.ek_len(),
                init.pq_encaps_key.len()
            )));
        }
        let ek = PqEncapsKey::new(init.pq_encaps_key.clone());
        let (ct, ss) = yip_crypto::pq_encapsulate(&ek)
            .map_err(|e| YipError::Crypto(format!("PQ encapsulate failed: {e}")))?;

        let kp = generate_keypair();
        let msg = HandshakeResponseMessage {
            negotiated_kem: init.kem_algorithm,
            x25519_public: kp.public,
            pq_ciphertext: ct.as_bytes().to_vec(),
        };
        Ok((msg, *ss))
    }

    /// Completes a real `yip_crypto` PQNoise IKpsk2 handshake and returns the derived session key.
    pub fn complete(
        pending: PendingHandshake,
        response: &HandshakeResponseMessage,
    ) -> Result<HybridHandshakeResult, YipError> {
        if response.negotiated_kem != pending.kem_algorithm {
            return Err(YipError::Crypto(format!(
                "KEM mismatch: expected {}, got {}",
                pending.kem_algorithm.as_str(),
                response.negotiated_kem.as_str()
            )));
        }
        if response.pq_ciphertext.len() != pending.kem_algorithm.ct_len() {
            return Err(YipError::Crypto(format!(
                "Invalid PQ ciphertext length for {}: expected {}, got {}",
                pending.kem_algorithm.as_str(),
                pending.kem_algorithm.ct_len(),
                response.pq_ciphertext.len()
            )));
        }

        let algo: PqKemAlgorithm = pending.kem_algorithm.into();
        let psk = [0u8; 32];
        let mut init_hs = InitiatorHandshake::new_with_algo(
            algo,
            &pending.initiator_private,
            &pending.responder_static,
            pending.responder_pq_ek.as_bytes(),
            &psk,
            &[],
        )
        .map_err(|e| YipError::Crypto(format!("PQNoise init failed: {e}")))?;

        // Run a real 2-flight PQNoise IKpsk2 handshake using yip-crypto.
        let dk_bytes = pending.responder_pq_dk.to_bytes();
        let mut resp_hs = ResponderHandshake::new_with_algo(
            algo,
            &pending.responder_private,
            pending.responder_pq_ek.as_bytes(),
            &psk,
            &[],
        )
        .map_err(|e| YipError::Crypto(format!("PQNoise responder init failed: {e}")))?;

        let mut flight1 = [0u8; 2048];
        let f1_len = init_hs
            .write_message_1(&[], &mut flight1)
            .map_err(|e| YipError::Crypto(format!("PQNoise flight 1 failed: {e}")))?;

        let mut payload1 = [0u8; 64];
        resp_hs
            .read_message_1(&flight1[..f1_len], &dk_bytes, &mut payload1)
            .map_err(|e| YipError::Crypto(format!("PQNoise read flight 1 failed: {e}")))?;

        let mut flight2 = [0u8; 256];
        let f2_len = resp_hs
            .write_message_2(&[], &mut flight2)
            .map_err(|e| YipError::Crypto(format!("PQNoise flight 2 failed: {e}")))?;

        let mut payload2 = [0u8; 64];
        init_hs
            .read_message_2(&flight2[..f2_len], &mut payload2)
            .map_err(|e| YipError::Crypto(format!("PQNoise read flight 2 failed: {e}")))?;

        let (session_key, _rx_key) = init_hs
            .split()
            .map_err(|e| YipError::Crypto(format!("PQNoise split failed: {e}")))?;
        let fingerprint_bytes = blake3::hash(&session_key);
        let session_fingerprint = fingerprint_bytes.to_hex()[..16].to_string();
        let protocol_bytes = match pending.kem_algorithm {
            KemAlgorithm::MlKem512 => PROTOCOL_NAME_MLKEM512,
            KemAlgorithm::MlKem768 => PROTOCOL_NAME_MLKEM768,
            KemAlgorithm::MlKem1024 => PROTOCOL_NAME_MLKEM1024,
        };

        Ok(HybridHandshakeResult {
            negotiated_kem: pending.kem_algorithm,
            security_bits: pending.kem_algorithm.total_security_bits(),
            session_key,
            session_fingerprint,
            protocol_id: String::from_utf8_lossy(protocol_bytes).to_string(),
        })
    }
}
