#![deny(unsafe_code)]

//! Real `yip` data-plane session backed by `yip-crypto` (`PQNoise` + `ChaCha20Poly1305` +
//! `ReplayWindow`), `yip-wire` (`Codec` header protection + SipHash coverage auth), and
//! `yip-transport` (`RttEstimator`).

use crate::errors::YipError;
use crate::mobile::handshake::{conn_tag_from_keys, derive_wire_keys, YipPacketType};
use yip_crypto::session::{Session, SessionPair};
use yip_crypto::{Handshake, InitiatorHandshake, PqKemAlgorithm, ResponderHandshake};
use yip_transport::fec::SINGLE_SYMBOL_PAYLOAD_ID;
use yip_transport::RttEstimator;
use yip_wire::{Codec, Frame, FrameRef};

/// Flag bit marking a `yip-wire` data frame carrying a `Session::seal` payload.
pub const WIRE_FLAG_DATA: u8 = 0x01;
/// `yipd` `FlowClass::Default` flags byte (`wire_glue::class_to_flags`).
pub const YIPD_FLAG_DEFAULT_CLASS: u8 = 0x02;

/// Responder key material for [`YipWireSession::establish_pqnoise_pair`].
pub struct PqNoiseResponderKeys<'a> {
    pub static_priv: &'a [u8; 32],
    pub static_pub: &'a [u8; 32],
    pub pq_ek: &'a [u8],
    pub pq_dk: &'a [u8],
}

/// Real `yip` peer session combining `yip_crypto::Session`, `yip_wire::Codec`,
/// and `yip_transport::RttEstimator`.
pub struct YipWireSession {
    pub conn_tag: u64,
    session: Session,
    codec: Codec,
    pub rtt: RttEstimator,
    next_object_id: u16,
}

impl std::fmt::Debug for YipWireSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YipWireSession")
            .field("conn_tag", &self.conn_tag)
            .field("next_object_id", &self.next_object_id)
            .finish_non_exhaustive()
    }
}

impl YipWireSession {
    /// Construct a `YipWireSession` from directional 32-byte transport keys.
    ///
    /// Wire header-protection and SipHash coverage-auth keys are derived from
    /// `conn_tag` and `wire_secret` via keyed BLAKE3.
    pub fn from_transport_keys(
        conn_tag: u64,
        tx_key: [u8; 32],
        rx_key: [u8; 32],
        wire_secret: &[u8; 32],
    ) -> Self {
        let hp_digest = blake3::derive_key("yip-v2-wire-hp-key", wire_secret);
        let auth_digest = blake3::derive_key("yip-v2-wire-auth-key", wire_secret);
        let mut hp_key = [0u8; 16];
        let mut auth_key = [0u8; 16];
        hp_key.copy_from_slice(&hp_digest[..16]);
        auth_key.copy_from_slice(&auth_digest[..16]);

        let session = SessionPair::new(tx_key, rx_key).into_session(1, 1);
        let codec = Codec::new(auth_key, hp_key);
        Self {
            conn_tag,
            session,
            codec,
            rtt: RttEstimator::new(),
            next_object_id: 1,
        }
    }

    /// Construct a `YipWireSession` directly from a completed `yip_crypto::Handshake`,
    /// deriving `auth_key`, `hp_key`, and `conn_tag` from the Noise channel binding hash
    /// identically to `yipd`'s `wire_glue::derive_wire_keys`.
    pub fn from_yip_handshake(handshake: Handshake) -> Result<Self, YipError> {
        let channel_binding = handshake.channel_binding();
        let (auth_key, hp_key) = derive_wire_keys(&channel_binding);
        let conn_tag = conn_tag_from_keys(&auth_key, &hp_key);
        let session = handshake
            .into_session()
            .map_err(|e| YipError::Crypto(format!("Handshake into_session failed: {e}")))?;
        let codec = Codec::new(auth_key, hp_key);
        Ok(Self {
            conn_tag,
            session,
            codec,
            rtt: RttEstimator::new(),
            next_object_id: 1,
        })
    }

    /// Establish a paired `(initiator, responder)` session over a real 2-flight
    /// `PQNoise_IKpsk2` handshake using `yip-crypto`.
    pub fn establish_pqnoise_pair(
        algo: PqKemAlgorithm,
        initiator_static_priv: &[u8; 32],
        responder: PqNoiseResponderKeys<'_>,
        psk: &[u8; 32],
        conn_tag: u64,
    ) -> Result<(Self, Self), YipError> {
        let mut init_hs = InitiatorHandshake::new_with_algo(
            algo,
            initiator_static_priv,
            responder.static_pub,
            responder.pq_ek,
            psk,
            &[],
        )
        .map_err(|e| YipError::Crypto(format!("PQNoise init failed: {e}")))?;

        let mut resp_hs = ResponderHandshake::new_with_algo(
            algo,
            responder.static_priv,
            responder.pq_ek,
            psk,
            &[],
        )
        .map_err(|e| YipError::Crypto(format!("PQNoise responder init failed: {e}")))?;

        let mut flight1 = [0u8; 2048];
        let f1_len = init_hs
            .write_message_1(&[], &mut flight1)
            .map_err(|e| YipError::Crypto(format!("PQNoise flight 1 failed: {e}")))?;

        let mut p1 = [0u8; 64];
        resp_hs
            .read_message_1(&flight1[..f1_len], responder.pq_dk, &mut p1)
            .map_err(|e| YipError::Crypto(format!("PQNoise read flight 1 failed: {e}")))?;

        let mut flight2 = [0u8; 256];
        let f2_len = resp_hs
            .write_message_2(&[], &mut flight2)
            .map_err(|e| YipError::Crypto(format!("PQNoise flight 2 failed: {e}")))?;

        let mut p2 = [0u8; 64];
        init_hs
            .read_message_2(&flight2[..f2_len], &mut p2)
            .map_err(|e| YipError::Crypto(format!("PQNoise read flight 2 failed: {e}")))?;

        let (init_tx, init_rx) = init_hs
            .split()
            .map_err(|e| YipError::Crypto(format!("PQNoise initiator split failed: {e}")))?;
        let (resp_rx, resp_tx) = resp_hs
            .split()
            .map_err(|e| YipError::Crypto(format!("PQNoise responder split failed: {e}")))?;

        let wire_secret = blake3::derive_key("yip-v2-wire-shared", psk);
        Ok((
            Self::from_transport_keys(conn_tag, init_tx, init_rx, &wire_secret),
            Self::from_transport_keys(conn_tag, resp_tx, resp_rx, &wire_secret),
        ))
    }

    /// Seal `plaintext` with `yip_crypto::Session` and frame it into a header-protected
    /// `yip_wire` datagram.
    pub fn seal_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, YipError> {
        let sealed = self
            .session
            .seal(plaintext)
            .map_err(|e| YipError::Crypto(format!("Session seal failed: {e}")))?;

        let object_id = self.next_object_id;
        self.next_object_id = self.next_object_id.wrapping_add(1).max(1);

        let mut payload = Vec::with_capacity(8 + sealed.ciphertext.len());
        payload.extend_from_slice(&sealed.counter.to_be_bytes());
        payload.extend_from_slice(&sealed.ciphertext);

        let frame = Frame {
            conn_tag: self.conn_tag,
            object_id,
            payload_id: [0, 0, 0, 1],
            flags: WIRE_FLAG_DATA,
            payload,
        };
        let mut out =
            Vec::with_capacity(yip_wire::HEADER_LEN + frame.payload.len() + yip_wire::TAG_LEN);
        self.codec.frame_into(&frame, &mut out);
        Ok(out)
    }

    /// Authenticate, deprotect, anti-replay check, and decrypt a `yip_wire` datagram.
    pub fn open_frame(&mut self, datagram: &[u8]) -> Result<Vec<u8>, YipError> {
        let frame: FrameRef<'_> = self
            .codec
            .deframe_borrowed(datagram)
            .map_err(|e| YipError::Crypto(format!("Wire deframe failed: {e}")))?;

        if frame.conn_tag != self.conn_tag {
            return Err(YipError::Crypto("Wire conn_tag mismatch".to_string()));
        }
        if frame.payload.len() < 8 {
            return Err(YipError::Crypto("Wire payload missing counter".to_string()));
        }

        let counter = u64::from_be_bytes(
            frame.payload[..8]
                .try_into()
                .map_err(|_| YipError::Crypto("Invalid counter slice".to_string()))?,
        );
        let ciphertext = &frame.payload[8..];
        self.session
            .open(counter, ciphertext)
            .map_err(|e| YipError::Crypto(format!("Session open/replay failed: {e}")))
    }

    /// Seal `plaintext` into a `yipd`-framed data datagram: `[PacketType::Data] || wire_frame`
    /// where `frame.payload = [counter (8 B BE) || object_size (4 B BE) || ciphertext]`.
    pub fn seal_yipd_data(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, YipError> {
        let sealed = self
            .session
            .seal(plaintext)
            .map_err(|e| YipError::Crypto(format!("Session seal failed: {e}")))?;

        let object_id = self.next_object_id;
        self.next_object_id = self.next_object_id.wrapping_add(1).max(1);
        let obj_size = u32::try_from(sealed.ciphertext.len())
            .map_err(|_| YipError::Crypto("Ciphertext exceeds u32 length".to_string()))?;

        let mut payload = Vec::with_capacity(12 + sealed.ciphertext.len());
        payload.extend_from_slice(&sealed.counter.to_be_bytes());
        payload.extend_from_slice(&obj_size.to_be_bytes());
        payload.extend_from_slice(&sealed.ciphertext);

        let frame = Frame {
            conn_tag: self.conn_tag,
            object_id,
            payload_id: SINGLE_SYMBOL_PAYLOAD_ID,
            flags: YIPD_FLAG_DEFAULT_CLASS,
            payload,
        };
        let mut out =
            Vec::with_capacity(1 + yip_wire::HEADER_LEN + frame.payload.len() + yip_wire::TAG_LEN);
        out.push(YipPacketType::Data as u8);
        self.codec.frame_into(&frame, &mut out);
        Ok(out)
    }

    /// Authenticate, deprotect, anti-replay check, and decrypt a `yipd`-framed `[PacketType::Data] || wire_frame`.
    pub fn open_yipd_data(&mut self, datagram: &[u8]) -> Result<Vec<u8>, YipError> {
        if datagram.is_empty() || datagram[0] != YipPacketType::Data as u8 {
            return Err(YipError::Crypto("Expected yipd Data packet".to_string()));
        }
        let frame: FrameRef<'_> = self
            .codec
            .deframe_borrowed(&datagram[1..])
            .map_err(|e| YipError::Crypto(format!("Wire deframe failed: {e}")))?;
        if frame.conn_tag != self.conn_tag {
            return Err(YipError::Crypto("Wire conn_tag mismatch".to_string()));
        }
        if frame.payload.len() < 12 {
            return Err(YipError::Crypto(
                "Wire payload missing counter/object_size".to_string(),
            ));
        }
        let wire_counter = u64::from_be_bytes(
            frame.payload[..8]
                .try_into()
                .map_err(|_| YipError::Crypto("Invalid counter slice".to_string()))?,
        );
        // Bit 63 carries the yipd key-rotation phase bit; mask to extract the 63-bit counter.
        let counter = wire_counter & !(1u64 << 63);
        let ciphertext = &frame.payload[12..];
        self.session
            .open(counter, ciphertext)
            .map_err(|e| YipError::Crypto(format!("Session open/replay failed: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yip_crypto::{generate_keypair, generate_pq_keypair_for_algo};

    #[test]
    fn test_yip_wire_session_pqnoise_and_replay_protection() {
        let init_kp = generate_keypair();
        let resp_kp = generate_keypair();
        let (pq_ek, pq_dk) = generate_pq_keypair_for_algo(PqKemAlgorithm::MlKem768);
        let psk = [0x5Au8; 32];

        let (mut initiator, mut responder) = YipWireSession::establish_pqnoise_pair(
            PqKemAlgorithm::MlKem768,
            &init_kp.private,
            PqNoiseResponderKeys {
                static_priv: &resp_kp.private,
                static_pub: &resp_kp.public,
                pq_ek: pq_ek.as_bytes(),
                pq_dk: &pq_dk.to_bytes(),
            },
            &psk,
            0xDEAD_BEEF_CAFE_BABE,
        )
        .expect("establish PQNoise wire session");

        let datagram = initiator.seal_frame(b"hello real yip wire").unwrap();
        let plain = responder.open_frame(&datagram).unwrap();
        assert_eq!(plain, b"hello real yip wire");

        // Replay of the exact same datagram must be rejected by ReplayWindow
        assert!(responder.open_frame(&datagram).is_err());

        // Reverse direction
        let reply = responder.seal_frame(b"pong").unwrap();
        assert_eq!(initiator.open_frame(&reply).unwrap(), b"pong");
    }
}
