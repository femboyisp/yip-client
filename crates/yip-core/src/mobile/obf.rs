#![deny(unsafe_code)]

//! The network's obfuscation envelope (`obf_psk`), as yipd 0.3.0 applies it.
//!
//! With a key set, no datagram leaves without an envelope and none without one
//! is taken in:
//!
//! - a message to a relay is wrapped whole, under the network key;
//! - a handshake datagram is wrapped under the network key;
//! - a session's datagrams are wrapped under a key of that session.
//!
//! What a relay forwards between two peers is inside the relay's envelope and
//! has none of its own.

use crate::errors::YipError;
use crate::mobile::ctrl::hex_decode_32;
use crate::mobile::handshake::{MTU_BUDGET, REPLY_PAD_LIMIT};
use std::borrow::Cow;
use yip_obf::{JUNK_TYPE, MIN_ENVELOPE, RDV_TYPE};
use zeroize::Zeroize;

pub type ObfKey = [u8; 16];

/// Maximum padding on a session datagram.
const DATA_PAD_MAX: usize = 64;

/// Handshake datagrams: Init, Resp, Frag, Cookie and InitCookie.
fn is_handshake_type(ptype: u8) -> bool {
    matches!(ptype, 0 | 1 | 5 | 10 | 11)
}

/// Session datagrams: Data, Control, Gossip, EncryptedControl, SteeredData.
fn is_session_type(ptype: u8) -> bool {
    matches!(ptype, 2 | 3 | 4 | 6 | 9)
}

fn random_pad(ptype: u8, body: usize) -> usize {
    let limit = if is_handshake_type(ptype) || ptype == RDV_TYPE {
        MTU_BUDGET
    } else {
        DATA_PAD_MAX
    };
    padding_up_to(body, limit)
}

fn padding_up_to(body: usize, limit: usize) -> usize {
    let max = MTU_BUDGET.saturating_sub(body + MIN_ENVELOPE).min(limit);
    let mut r = [0u8; 4];
    // Without randomness the padding is only guessable; the envelope's own
    // nonce comes from `yip_obf`.
    let _ = getrandom::fill(&mut r);
    u32::from_le_bytes(r) as usize % (max + 1)
}

/// The network's obfuscation key, or none.
#[derive(Clone, Default)]
pub struct Obfuscation(Option<ObfKey>);

impl Drop for Obfuscation {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Obfuscation {
    /// From the config's `obf_psk` (64 hex characters, or empty for none).
    /// Anything else is an error: without the envelope the traffic would be
    /// readable as yip's and no peer would answer it.
    pub fn from_config(obf_psk: &str) -> Result<Self, YipError> {
        if obf_psk.trim().is_empty() {
            return Ok(Self(None));
        }
        let mut psk = hex_decode_32(obf_psk)
            .map_err(|_| YipError::Crypto("Invalid obf_psk: expected 64 hex characters".into()))?;
        let key = yip_obf::derive_key(&psk);
        psk.zeroize();
        Ok(Self(Some(key)))
    }

    pub fn is_on(&self) -> bool {
        self.0.is_some()
    }

    /// Handshake replies use the network key. Bound padding per fragment
    /// so the whole flight stays within the budget checked by `reply_fits`.
    pub(super) fn wrap_reply<'a>(&self, msg: &'a [u8], relayed: bool) -> Option<Cow<'a, [u8]>> {
        let Some(key) = self.0 else {
            return Some(msg.into());
        };
        let (ptype, body) = if relayed {
            (RDV_TYPE, msg)
        } else {
            let (&ptype, body) = msg.split_first()?;
            (ptype, body)
        };
        let pad = padding_up_to(body.len(), REPLY_PAD_LIMIT);
        yip_obf::obfuscate(&key, ptype, body, pad).map(Cow::Owned)
    }

    /// `msg`, an encoded relay message, as it goes on the wire.
    pub fn wrap_relay<'a>(&self, msg: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        match self.0 {
            None => Some(msg.into()),
            Some(key) => yip_obf::obfuscate(&key, RDV_TYPE, msg, random_pad(RDV_TYPE, msg.len()))
                .map(Cow::Owned),
        }
    }

    pub fn unwrap_relay<'a>(&self, dg: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        match self.0 {
            None => Some(dg.into()),
            Some(key) => yip_obf::deobfuscate(&key, dg)
                .filter(|(ptype, _)| *ptype == RDV_TYPE)
                .map(|(_, body)| body.into()),
        }
    }

    /// `dg`, a tunnel datagram, as it goes to a peer. `session` is the key of
    /// the session it belongs to.
    pub fn wrap_peer<'a>(&self, session: Option<ObfKey>, dg: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        let Some(network) = self.0 else {
            return Some(dg.into());
        };
        let (&ptype, body) = dg.split_first()?;
        let key = if is_handshake_type(ptype) {
            network
        } else {
            session.unwrap_or(network)
        };
        yip_obf::obfuscate(&key, ptype, body, random_pad(ptype, body.len())).map(Cow::Owned)
    }

    /// The tunnel datagram in `dg`, with the session key that opened it (none
    /// for a handshake). `sessions` are the keys to try, those of the peers
    /// known at the sender's address first; `at_source` says how many those
    /// are. A new peer's handshake is looked for before the rest, as yipd does.
    pub fn unwrap_peer<'a>(
        &self,
        sessions: &[ObfKey],
        at_source: usize,
        dg: &'a [u8],
    ) -> Option<(Cow<'a, [u8]>, Option<ObfKey>)> {
        let Some(network) = self.0 else {
            return Some((dg.into(), None));
        };
        let handshake = yip_obf::peek_strict(&network, dg)
            .filter(|(ptype, ..)| *ptype == JUNK_TYPE || is_handshake_type(*ptype));
        let session = |keys: &[ObfKey]| {
            keys.iter().copied().find(|key| {
                yip_obf::peek_strict(key, dg).is_some_and(|(ptype, _, pad)| {
                    (ptype == JUNK_TYPE || is_session_type(ptype))
                        // Zero padding is what tells the right key from a
                        // wrong one; without any, a padded handshake wins.
                        && (pad > 0 || !handshake.is_some_and(|(.., p)| p > 0))
                })
            })
        };
        let (near, far) = sessions.split_at(at_source.min(sessions.len()));
        let key = match session(near) {
            Some(key) => Some(key),
            None if handshake.is_some() => None,
            None => Some(session(far)?),
        };
        let (ptype, body) = yip_obf::deobfuscate(&key.unwrap_or(network), dg)?;
        if ptype == JUNK_TYPE {
            return None;
        }
        let mut plain = Vec::with_capacity(1 + body.len());
        plain.push(ptype);
        plain.extend_from_slice(&body);
        Some((plain.into(), key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> Obfuscation {
        Obfuscation::from_config(&"ab".repeat(32)).unwrap()
    }

    #[test]
    fn without_a_key_nothing_changes() {
        let off = Obfuscation::from_config(" ").unwrap();
        assert!(!off.is_on());
        assert_eq!(off.wrap_peer(None, &[2, 7]), Some(Cow::from(vec![2, 7])));
        assert_eq!(off.wrap_relay(&[9, 9]), Some(Cow::from(vec![9, 9])));
        assert_eq!(
            off.unwrap_peer(&[], 0, &[2, 7]),
            Some((vec![2, 7].into(), None))
        );
        assert_eq!(off.unwrap_relay(&[9, 9]), Some(Cow::from(vec![9, 9])));
    }

    #[test]
    fn handshake_reply_padding_is_bounded_on_both_paths() {
        let o = on();
        let msg = [5u8, 1, 2, 3];
        for _ in 0..128 {
            let direct = o.wrap_reply(&msg, false).unwrap();
            assert!(direct.len() <= msg.len() - 1 + MIN_ENVELOPE + REPLY_PAD_LIMIT);
            assert_eq!(o.unwrap_peer(&[], 0, &direct).unwrap().0.as_ref(), msg);
            let relay = o.wrap_reply(&msg, true).unwrap();
            assert!(relay.len() <= msg.len() + MIN_ENVELOPE + REPLY_PAD_LIMIT);
            assert_eq!(o.unwrap_relay(&relay).unwrap().as_ref(), msg);
        }
    }

    #[test]
    fn a_bad_key_is_refused() {
        for bad in ["zz", "ab", &"g".repeat(64), &"ab".repeat(33)] {
            assert!(Obfuscation::from_config(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn each_kind_opens_under_its_own_key_only() {
        let (o, mine, other) = (on(), [1u8; 16], [2u8; 16]);
        for _ in 0..200 {
            let init = o.wrap_peer(Some(mine), &[0, 1, 2, 3]).unwrap();
            assert!(init.len() <= MTU_BUDGET);
            // A handshake never goes under the session's key.
            if init.len() > 15 + 8 {
                let got = o.unwrap_peer(&[mine, other], 1, &init);
                assert_eq!(got, Some((vec![0, 1, 2, 3].into(), None)));
            }
            let mut data = vec![2u8];
            data.extend_from_slice(&[7; 100]);
            let wrapped = o.wrap_peer(Some(mine), &data).unwrap();
            let (plain, key) = o.unwrap_peer(&[mine], 1, &wrapped).unwrap();
            assert_eq!((&plain[..], key), (&data[..], Some(mine)));
        }
        let relay = o.wrap_relay(&[5; 40]).unwrap();
        assert_eq!(o.unwrap_relay(&relay), Some(vec![5; 40].into()));
    }

    #[test]
    fn a_peer_that_moved_is_found_among_the_others() {
        let (o, mine, other) = (on(), [1u8; 16], [2u8; 16]);
        let found = (0..200)
            .filter(|_| {
                let dg = o.wrap_peer(Some(mine), &[2; 300]).unwrap();
                o.unwrap_peer(&[other, mine], 1, &dg) == Some((vec![2; 300].into(), Some(mine)))
            })
            .count();
        // An unpadded datagram can be misread; the session then rejects it.
        assert!(found >= 190, "{found} of 200");
    }

    #[test]
    fn junk_plain_and_short_datagrams_are_dropped() {
        let o = on();
        let key = yip_obf::derive_key(&[0xab; 32]);
        let junk = yip_obf::obfuscate(&key, JUNK_TYPE, &[3; 80], 20).unwrap();
        assert_eq!(o.unwrap_peer(&[], 0, &junk), None);
        assert_eq!(o.unwrap_peer(&[[1; 16]], 1, &[2; 5]), None);
        assert_eq!(o.unwrap_peer(&[], 0, &[]), None);
        assert_eq!(o.wrap_peer(None, &[]), None);
        assert_eq!(o.unwrap_relay(&junk), None);
    }

    #[test]
    fn a_full_size_packet_still_fits() {
        assert_eq!(random_pad(2, MTU_BUDGET), 0);
        assert!(random_pad(2, 100) <= DATA_PAD_MAX);
    }
}
