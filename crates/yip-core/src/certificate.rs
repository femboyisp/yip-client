use crate::errors::YipError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Hexadecimal string encoder helper.
pub fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Hexadecimal string decoder helper.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, YipError> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err(YipError::Enrollment(
            "Invalid hex string length".to_string(),
        ));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|e| YipError::Enrollment(format!("Invalid hex byte: {e}")))
        })
        .collect()
}

/// Lifecycle and cryptographic status of a mesh membership certificate.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(tag = "status", content = "details")]
pub enum CertificateStatus {
    Valid,
    DueForRenewal,
    Expired,
    Revoked { reason: String },
    InvalidSignature,
}

/// A CA-issued certificate binding a member's data-plane key
/// and record-signing key to a network for a validity window,
/// authenticated by an aggregated FROST threshold Ed25519 signature.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct MeshCertificate {
    pub version: u8,
    pub member_pubkey: String,      // 32-byte hex
    pub member_sign_pubkey: String, // 32-byte hex
    pub network_id: String,         // 16-byte hex
    pub not_before: u64,            // UNIX timestamp in seconds
    pub not_after: u64,             // UNIX timestamp in seconds
    pub tags: Vec<(u8, String)>,    // Tag ID and hex-encoded value
    pub ca_sig: String,             // 64-byte Ed25519 FROST aggregate signature in hex
    #[serde(default)]
    pub is_revoked: bool,
    #[serde(default)]
    pub revocation_reason: Option<String>,
}

impl MeshCertificate {
    /// Construct the canonical byte sequence signed by the Threshold CA.
    /// Matches the wire layout of `cert_signing_body` in `yip-membership`.
    pub fn signing_body(&self) -> Result<Vec<u8>, YipError> {
        let member_pk = hex_decode(&self.member_pubkey)?;
        let member_sign_pk = hex_decode(&self.member_sign_pubkey)?;
        let net_id = hex_decode(&self.network_id)?;

        if member_pk.len() != 32 {
            return Err(YipError::Enrollment(
                "member_pubkey must be exactly 32 bytes".to_string(),
            ));
        }
        if member_sign_pk.len() != 32 {
            return Err(YipError::Enrollment(
                "member_sign_pubkey must be exactly 32 bytes".to_string(),
            ));
        }
        if net_id.len() != 16 {
            return Err(YipError::Enrollment(
                "network_id must be exactly 16 bytes".to_string(),
            ));
        }

        let mut out = Vec::new();
        out.push(self.version);
        out.extend_from_slice(&member_pk);
        out.extend_from_slice(&member_sign_pk);
        out.extend_from_slice(&net_id);
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.not_after.to_be_bytes());

        let tag_count = u16::try_from(self.tags.len())
            .map_err(|_| YipError::Enrollment("Too many certificate tags".to_string()))?;
        out.extend_from_slice(&tag_count.to_be_bytes());

        for (tag_id, hex_val) in &self.tags {
            out.push(*tag_id);
            let val_bytes = hex_decode(hex_val)?;
            let len = u16::try_from(val_bytes.len())
                .map_err(|_| YipError::Enrollment("Tag value exceeds u16".to_string()))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&val_bytes);
        }

        Ok(out)
    }

    /// Verifies the aggregated FROST Schnorr threshold Ed25519 signature
    /// strictly against the root group public key without time checks.
    pub fn verify_signature(&self, root_pubkey_hex: &str) -> Result<(), YipError> {
        let root_bytes = hex_decode(root_pubkey_hex)?;
        if root_bytes.len() != 32 {
            return Err(YipError::Enrollment(
                "Root public key must be 32 bytes".to_string(),
            ));
        }
        let root_arr: [u8; 32] = root_bytes
            .try_into()
            .map_err(|_| YipError::Enrollment("Failed to convert root public key".to_string()))?;
        let vk = VerifyingKey::from_bytes(&root_arr).map_err(|e| {
            YipError::Enrollment(format!("Invalid root Ed25519 verifying key: {e}"))
        })?;

        let sig_bytes = hex_decode(&self.ca_sig)?;
        if sig_bytes.len() != 64 {
            return Err(YipError::Enrollment(
                "CA signature must be exactly 64 bytes".to_string(),
            ));
        }
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| YipError::Enrollment("Failed to convert signature bytes".to_string()))?;
        let sig = Signature::from_bytes(&sig_arr);

        let body = self.signing_body()?;
        vk.verify_strict(&body, &sig)
            .map_err(|e| YipError::Enrollment(format!("FROST signature verification failed: {e}")))
    }

    /// Verifies the aggregated FROST Schnorr threshold Ed25519 signature against
    /// the mesh root group public key and ensures validity against clock skew and revocation.
    pub fn verify_frost_quorum(
        &self,
        root_pubkey_hex: &str,
        now_secs: u64,
        skew_secs: u64,
    ) -> Result<(), YipError> {
        if self.is_revoked {
            return Err(YipError::Enrollment(format!(
                "Certificate is revoked: {}",
                self.revocation_reason
                    .as_deref()
                    .unwrap_or("unspecified reason")
            )));
        }

        self.verify_signature(root_pubkey_hex)?;

        if now_secs.saturating_add(skew_secs) < self.not_before {
            return Err(YipError::Enrollment(
                "Certificate is not yet valid".to_string(),
            ));
        }
        if now_secs > self.not_after.saturating_add(skew_secs) {
            return Err(YipError::Enrollment("Certificate has expired".to_string()));
        }

        Ok(())
    }

    /// Evaluates if the certificate is due for renewal under the 70% TTL rule:
    /// `elapsed >= 70% of total_ttl` (computed with integer arithmetic).
    pub fn is_due_for_renewal(&self, now_secs: u64) -> bool {
        let total_ttl = self.not_after.saturating_sub(self.not_before);
        if total_ttl == 0 {
            return false;
        }
        let elapsed = now_secs.saturating_sub(self.not_before);
        elapsed.saturating_mul(10) >= total_ttl.saturating_mul(7)
    }

    /// Returns elapsed percentage of certificate lifetime (0.0% to 100.0%).
    pub fn renewal_progress(&self, now_secs: u64) -> f64 {
        let total_ttl = self.not_after.saturating_sub(self.not_before);
        if total_ttl == 0 {
            return 100.0;
        }
        let elapsed = now_secs.saturating_sub(self.not_before);
        ((elapsed as f64 / total_ttl as f64) * 100.0).clamp(0.0, 100.0)
    }

    /// Number of seconds remaining until certificate expires.
    pub fn ttl_remaining_secs(&self, now_secs: u64) -> u64 {
        self.not_after.saturating_sub(now_secs)
    }

    /// Comprehensive status check against root key and current time.
    pub fn status(
        &self,
        root_pubkey_hex: &str,
        now_secs: u64,
        skew_secs: u64,
    ) -> CertificateStatus {
        if self.is_revoked {
            return CertificateStatus::Revoked {
                reason: self
                    .revocation_reason
                    .clone()
                    .unwrap_or_else(|| "Revoked by CA authority".to_string()),
            };
        }
        if self.verify_signature(root_pubkey_hex).is_err() {
            return CertificateStatus::InvalidSignature;
        }
        if now_secs > self.not_after.saturating_add(skew_secs) {
            return CertificateStatus::Expired;
        }
        if self.is_due_for_renewal(now_secs) {
            return CertificateStatus::DueForRenewal;
        }
        CertificateStatus::Valid
    }

    /// Mark this certificate as revoked with a descriptive reason.
    pub fn revoke(&mut self, reason: String) {
        self.is_revoked = true;
        self.revocation_reason = Some(reason);
    }
}

/// Simulated Threshold CA Coordinator representing the `yip-ca` threshold signer quorum.
/// Generates and signs certificates as if issued by a *t*-of-*n* FROST threshold ceremony.
#[derive(Debug, Clone)]
pub struct ThresholdCaCoordinator {
    signing_key: SigningKey,
    root_pubkey: String,
    coordinator_endpoint: String,
    threshold: u16,
    total_signers: u16,
}

impl ThresholdCaCoordinator {
    /// Create a new coordinator with an Ed25519 key representing the aggregate group public key.
    pub fn new(
        seed: &[u8; 32],
        coordinator_endpoint: impl Into<String>,
        threshold: u16,
        total_signers: u16,
    ) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let root_pubkey = hex_encode(signing_key.verifying_key().as_bytes());
        Self {
            signing_key,
            root_pubkey,
            coordinator_endpoint: coordinator_endpoint.into(),
            threshold,
            total_signers,
        }
    }

    /// The 32-byte hex-encoded root group public key for this quorum.
    pub fn root_pubkey(&self) -> &str {
        &self.root_pubkey
    }

    /// The coordinator endpoint URL/address.
    pub fn coordinator_endpoint(&self) -> &str {
        &self.coordinator_endpoint
    }

    /// Quorum threshold *t*.
    pub fn threshold(&self) -> u16 {
        self.threshold
    }

    /// Total quorum signers *n*.
    pub fn total_signers(&self) -> u16 {
        self.total_signers
    }

    /// Execute the enrollment ceremony to issue a newly minted threshold certificate.
    pub fn enroll(
        &self,
        member_pubkey_hex: &str,
        member_sign_pubkey_hex: &str,
        network_id_hex: &str,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<MeshCertificate, YipError> {
        let mut cert = MeshCertificate {
            version: 1,
            member_pubkey: member_pubkey_hex.to_string(),
            member_sign_pubkey: member_sign_pubkey_hex.to_string(),
            network_id: network_id_hex.to_string(),
            not_before: now_secs,
            not_after: now_secs.saturating_add(ttl_secs),
            tags: Vec::new(),
            ca_sig: String::new(),
            is_revoked: false,
            revocation_reason: None,
        };

        let body = cert.signing_body()?;
        let sig = self.signing_key.sign(&body);
        cert.ca_sig = hex_encode(&sig.to_bytes());

        Ok(cert)
    }

    /// Execute automated background renewal on an existing certificate.
    pub fn renew(
        &self,
        existing: &MeshCertificate,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<MeshCertificate, YipError> {
        if existing.is_revoked {
            return Err(YipError::Enrollment(
                "Cannot renew a revoked certificate".to_string(),
            ));
        }

        self.enroll(
            &existing.member_pubkey,
            &existing.member_sign_pubkey,
            &existing.network_id,
            now_secs,
            ttl_secs,
        )
    }
}
