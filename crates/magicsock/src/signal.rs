//! End-to-end sealing of the candidate list carried in relay `Signal` frames, so the relay can
//! neither read nor inject direct-path addresses. The key comes from the per-send secret both
//! peers already hold; the relay never sees it.

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305, NONCE_LEN};
use zeroize::Zeroizing;

use keyp_wire::relay::Role;

/// KDF context and AAD prefix. Bump on any incompatible change.
const CONTEXT: &str = "keyp signal v1";
const VERSION: u8 = 0x01;
const HEADER_LEN: usize = 1 + NONCE_LEN;

/// Key for sealing candidate lists, derived from the per-send secret. Zeroized on drop.
pub struct SignalKey(Zeroizing<[u8; 32]>);

impl SignalKey {
    pub fn derive(secret: &[u8; 32]) -> Self {
        Self(Zeroizing::new(blake3::derive_key(CONTEXT, secret)))
    }

    fn aead(&self) -> LessSafeKey {
        LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, self.0.as_ref()).expect("32-byte key"))
    }

    /// Seal `plaintext` as `from` (our own role): `version || nonce || ciphertext+tag`.
    /// `None` if the OS cannot supply a nonce (never panic: release builds abort on panic).
    pub fn seal(&self, session_id: [u8; 16], from: Role, plaintext: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).ok()?;
        let mut out =
            Vec::with_capacity(HEADER_LEN + plaintext.len() + CHACHA20_POLY1305.tag_len());
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(plaintext);
        let tag = self
            .aead()
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(session_id, from)),
                &mut out[HEADER_LEN..],
            )
            .ok()?;
        out.extend_from_slice(tag.as_ref());
        Some(out)
    }

    /// Open a payload sealed by `from` (the peer's role). `None` on any failure.
    pub fn open(&self, session_id: [u8; 16], from: Role, sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < HEADER_LEN + CHACHA20_POLY1305.tag_len() || sealed[0] != VERSION {
            return None;
        }
        let nonce: [u8; NONCE_LEN] = sealed[1..HEADER_LEN].try_into().ok()?;
        let mut body = sealed[HEADER_LEN..].to_vec();
        let plaintext = self
            .aead()
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(session_id, from)),
                &mut body,
            )
            .ok()?;
        Some(plaintext.to_vec())
    }
}

fn aad(session_id: [u8; 16], from: Role) -> [u8; CONTEXT.len() + 16 + 1] {
    let mut aad = [0u8; CONTEXT.len() + 16 + 1];
    aad[..CONTEXT.len()].copy_from_slice(CONTEXT.as_bytes());
    aad[CONTEXT.len()..CONTEXT.len() + 16].copy_from_slice(&session_id);
    aad[CONTEXT.len() + 16] = match from {
        Role::A => 0,
        Role::B => 1,
    };
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyp_wire::ice::{encode_candidate_list, Candidate, CandidateKind, CandidateList};
    use keyp_wire::WireAddr;

    const SID: [u8; 16] = [3u8; 16];

    fn key() -> SignalKey {
        SignalKey::derive(&[9u8; 32])
    }

    #[test]
    fn round_trip() {
        let k = key();
        let sealed = k.seal(SID, Role::A, b"candidates").unwrap();
        assert_eq!(
            k.open(SID, Role::A, &sealed).as_deref(),
            Some(&b"candidates"[..])
        );
    }

    #[test]
    fn wrong_key_rejected() {
        let sealed = key().seal(SID, Role::A, b"candidates").unwrap();
        assert!(SignalKey::derive(&[8u8; 32])
            .open(SID, Role::A, &sealed)
            .is_none());
    }

    #[test]
    fn wrong_session_rejected() {
        let k = key();
        let sealed = k.seal(SID, Role::A, b"candidates").unwrap();
        assert!(k.open([4u8; 16], Role::A, &sealed).is_none());
    }

    #[test]
    fn own_role_reflection_rejected() {
        // B opens with the peer role (A); a list B itself sealed and the relay echoed back must fail.
        let k = key();
        let own = k.seal(SID, Role::B, b"candidates").unwrap();
        assert!(k.open(SID, Role::A, &own).is_none());
        let from_a = k.seal(SID, Role::A, b"candidates").unwrap();
        assert!(k.open(SID, Role::B, &from_a).is_none());
    }

    #[test]
    fn truncated_rejected() {
        let k = key();
        let sealed = k.seal(SID, Role::A, b"").unwrap();
        assert_eq!(sealed.len(), 1 + 12 + 16);
        for len in 0..sealed.len() {
            assert!(k.open(SID, Role::A, &sealed[..len]).is_none(), "len {len}");
        }
    }

    #[test]
    fn bad_version_rejected() {
        let k = key();
        let mut sealed = k.seal(SID, Role::A, b"candidates").unwrap();
        sealed[0] = 0x02;
        assert!(k.open(SID, Role::A, &sealed).is_none());
    }

    fn list(n: u8) -> CandidateList {
        CandidateList {
            session_id: SID,
            candidates: (0..n)
                .map(|i| {
                    Candidate::new(
                        CandidateKind::Host,
                        WireAddr::V4([192, 168, 1, i], 40_000 + u16::from(i)),
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn plaintext_list_rejected() {
        let k = key();
        for session_id in [SID, [1u8; 16]] {
            let plain = encode_candidate_list(&CandidateList {
                session_id,
                ..list(4)
            })
            .unwrap();
            assert!(k.open(session_id, Role::A, &plain).is_none());
        }
    }

    #[test]
    fn sealed_16_candidates_fits() {
        let plain = encode_candidate_list(&list(16)).unwrap();
        let sealed = key().seal(SID, Role::A, &plain).unwrap();
        assert!(
            sealed.len() <= 1200,
            "sealed list is {} bytes",
            sealed.len()
        );
    }

    #[test]
    fn nonces_differ() {
        let k = key();
        let a = k.seal(SID, Role::A, b"candidates").unwrap();
        let b = k.seal(SID, Role::A, b"candidates").unwrap();
        assert_ne!(a[1..13], b[1..13]);
    }
}
