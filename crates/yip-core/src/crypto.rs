use crate::errors::YipError;
use ed25519_dalek::{SigningKey, VerifyingKey};
use getrandom::SysRng;
use ml_kem::kem::Kem;
use ml_kem::ml_kem_512::{DecapsulationKey, EncapsulationKey};
use ml_kem::KeyExport;
use rand_core::UnwrapErr;
use std::net::Ipv6Addr;

pub struct HybridKeyPair {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    decap_key: DecapsulationKey,
    encap_key: EncapsulationKey,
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
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"yip-self-certifying-ipv6-v1");
        hasher.update(self.verifying_key.as_bytes());
        let hash = hasher.finalize();
        let mut bytes = [0u8; 16];
        bytes[0] = 0xfd;
        bytes[1] = 0x00;
        bytes[2] = 0x79;
        bytes[3] = 0x69;
        bytes[4] = 0x70;
        bytes[5..16].copy_from_slice(&hash.as_bytes()[0..11]);
        Ipv6Addr::from(bytes)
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
