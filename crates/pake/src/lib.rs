//! keyp PAKE: the short-code format + wordlist, a SPAKE2 wrapper, and AEAD-sealed connection info.
//! The cryptographic primitive is the vetted `spake2` crate; the code/handshake plumbing is ours.

use anyhow::{anyhow, Result};

mod wordlist;

/// SPAKE2 application identity (domain separation). Bump the suffix on any incompatible change.
pub const APPID: &[u8] = b"keyp pake v1";

/// A short human-shareable code: `<nameplate>-<word>-<word>`. The whole string is the SPAKE2
/// password; `nameplate` is also parsed out for mailbox routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    pub nameplate: u64,
    full: String,
}

impl Code {
    /// Generate a code for an allocated `nameplate`, with two random words from the wordlist.
    pub fn generate(nameplate: u64) -> Result<Self> {
        let mut idx = [0u8; 2];
        getrandom::getrandom(&mut idx).map_err(|e| anyhow!("getrandom: {e}"))?;
        let w1 = wordlist::WORDS[idx[0] as usize];
        let w2 = wordlist::WORDS[idx[1] as usize];
        Ok(Self {
            nameplate,
            full: format!("{nameplate}-{w1}-{w2}"),
        })
    }

    /// Parse `<nameplate>-<word>-<word>`, normalizing user input (whitespace, case, leading
    /// zeros) into the canonical form. Normalization matters: the nameplate routes the mailbox
    /// while the WHOLE string is the SPAKE2 password — if `"007-x-y"` routed to cell 7 but kept
    /// a non-canonical password, the PAKE would fail like a wrong code AND burn the single-use
    /// cell. Errors on a missing/non-numeric nameplate or fewer than two words.
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim().to_ascii_lowercase();
        let (np, rest) = s
            .split_once('-')
            .ok_or_else(|| anyhow!("code must look like <number>-word-word"))?;
        // Digits only: `u64::from_str` would also accept a leading `+`, splitting routing from
        // the password.
        if np.is_empty() || !np.bytes().all(|b| b.is_ascii_digit()) {
            return Err(anyhow!("code must start with a numeric nameplate"));
        }
        let nameplate: u64 = np
            .parse()
            .map_err(|_| anyhow!("nameplate is out of range"))?;
        let words: Vec<&str> = rest.split('-').collect();
        if words.len() < 2 || words.iter().any(|w| w.is_empty()) {
            return Err(anyhow!(
                "code must have at least two words after the nameplate"
            ));
        }
        Ok(Self {
            nameplate,
            full: format!("{nameplate}-{}", words.join("-")),
        })
    }

    /// The SPAKE2 password — the entire code string.
    pub fn password(&self) -> &[u8] {
        self.full.as_bytes()
    }
}

impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.full)
    }
}

use spake2::{Ed25519Group, Identity, Password, Spake2};

/// Which side a confirmation tag is *from* (domain separation, not authorization).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

/// In-progress PAKE state after `start`; call `finish` with the peer's message.
pub struct PakeState {
    inner: Spake2<Ed25519Group>,
}

/// Begin a PAKE for `code`; returns the state and the outbound message to send to the peer.
pub fn start(code: &Code) -> (PakeState, Vec<u8>) {
    let (inner, msg) = Spake2::<Ed25519Group>::start_symmetric(
        &Password::new(code.password()),
        &Identity::new(APPID),
    );
    (PakeState { inner }, msg)
}

impl PakeState {
    /// Finish the exchange with the peer's message, deriving the shared session key.
    pub fn finish(self, peer_msg: &[u8]) -> Result<SessionKey> {
        let shared = self
            .inner
            .finish(peer_msg)
            .map_err(|e| anyhow!("PAKE failed: {e:?}"))?;
        Ok(SessionKey { shared })
    }
}

/// A derived shared key with helpers for key confirmation and AEAD of connection info.
pub struct SessionKey {
    shared: Vec<u8>,
}

impl SessionKey {
    /// A confirmation tag *from* `side`, derived from the shared key (direction-separated).
    pub fn confirmation(&self, side: Side) -> blake3::Hash {
        let ctx = match side {
            Side::A => "keyp pake v1 confirm A",
            Side::B => "keyp pake v1 confirm B",
        };
        blake3::Hash::from(blake3::derive_key(ctx, &self.shared))
    }

    /// Verify the peer's confirmation tag (the peer is `side`). Constant-time (blake3::Hash::eq).
    pub fn verify_peer_confirmation(&self, side: Side, tag: &blake3::Hash) -> bool {
        self.confirmation(side) == *tag
    }

    /// AEAD key for blobs sealed *by* `from`. Direction separation makes the fixed nonce safe
    /// even if the protocol later adds a B->A sealed message: A->B and B->A use distinct keys, so
    /// (key, nonce) pairs can never repeat across directions. Same pattern as `confirmation`.
    fn aead_key(&self, from: Side) -> ring::aead::LessSafeKey {
        let ctx = match from {
            Side::A => "keyp pake v1 seal A->B",
            Side::B => "keyp pake v1 seal B->A",
        };
        let k = zeroize::Zeroizing::new(blake3::derive_key(ctx, &self.shared));
        ring::aead::LessSafeKey::new(
            ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, k.as_ref())
                .expect("32-byte key"),
        )
    }

    /// Seal `plaintext` (the connection-info blob) as `from` — the caller's OWN side. Consumes
    /// `self`: the fixed nonce is safe because each session-key instance seals once, under a
    /// direction-specific key.
    pub fn seal(self, from: Side, plaintext: &[u8]) -> Vec<u8> {
        let mut buf = plaintext.to_vec();
        self.aead_key(from)
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key([0u8; 12]),
                ring::aead::Aad::empty(),
                &mut buf,
            )
            .expect("seal");
        buf
    }

    /// Open a blob sealed by the peer; `from` is the PEER's side. Errors on tamper, wrong key,
    /// or wrong direction.
    pub fn open(&self, from: Side, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut buf = ciphertext.to_vec();
        let plaintext = self
            .aead_key(from)
            .open_in_place(
                ring::aead::Nonce::assume_unique_for_key([0u8; 12]),
                ring::aead::Aad::empty(),
                &mut buf,
            )
            .map_err(|_| anyhow!("connection info failed to decrypt (wrong code or tampered)"))?;
        Ok(plaintext.to_vec())
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.shared.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_round_trips_and_parses_nameplate() {
        let code = Code::generate(7).unwrap();
        assert_eq!(code.nameplate, 7);
        let s = code.to_string();
        assert!(s.starts_with("7-"));
        let parsed = Code::parse(&s).unwrap();
        assert_eq!(parsed.nameplate, 7);
        assert_eq!(parsed.password(), code.password());
    }

    #[test]
    fn parse_rejects_malformed_codes() {
        assert!(Code::parse("nodash").is_err());
        assert!(Code::parse("x-foo-bar").is_err());
        assert!(Code::parse("7").is_err());
    }

    fn run_pake(code_a: &Code, code_b: &Code) -> (SessionKey, SessionKey) {
        let (state_a, msg_a) = start(code_a);
        let (state_b, msg_b) = start(code_b);
        let key_a = state_a.finish(&msg_b).unwrap();
        let key_b = state_b.finish(&msg_a).unwrap();
        (key_a, key_b)
    }

    #[test]
    fn equal_codes_derive_equal_key_and_confirm() {
        let code = Code::generate(3).unwrap();
        let (a, b) = run_pake(&code, &code);
        assert!(b.verify_peer_confirmation(Side::A, &a.confirmation(Side::A)));
        assert!(a.verify_peer_confirmation(Side::B, &b.confirmation(Side::B)));
    }

    #[test]
    fn different_codes_fail_confirmation() {
        let (a, b) = run_pake(
            &Code::generate(3).unwrap(),
            &Code::parse("3-other-words").unwrap(),
        );
        assert!(!b.verify_peer_confirmation(Side::A, &a.confirmation(Side::A)));
    }

    #[test]
    fn aead_seal_open_round_trips_and_detects_tamper() {
        let code = Code::generate(5).unwrap();
        let (a, b) = run_pake(&code, &code);
        let mut sealed = a.seal(Side::A, b"connection info");
        assert_eq!(b.open(Side::A, &sealed).unwrap(), b"connection info");
        sealed[0] ^= 0xff;
        assert!(b.open(Side::A, &sealed).is_err());
    }

    #[test]
    fn seal_is_direction_separated() {
        let code = Code::generate(5).unwrap();
        let (a, b) = run_pake(&code, &code);
        let sealed = a.seal(Side::A, b"connection info");
        // Opening with the wrong direction must fail: the A->B and B->A keys are distinct, so a
        // future B->A message can never collide nonces with an A->B one.
        assert!(b.open(Side::B, &sealed).is_err());
    }

    #[test]
    fn parse_rejects_a_single_word() {
        assert!(Code::parse("7-oneword").is_err());
    }

    #[test]
    fn parse_normalizes_case_whitespace_and_leading_zeros() {
        let c = Code::parse("  007-Apple-BRAVE \n").unwrap();
        assert_eq!(c.nameplate, 7);
        assert_eq!(c.to_string(), "7-apple-brave");
        assert_eq!(c.password(), b"7-apple-brave");
    }

    #[test]
    fn parse_rejects_a_plus_prefixed_nameplate() {
        // u64::from_str would accept "+7"; routing and password must never diverge.
        assert!(Code::parse("+7-apple-brave").is_err());
    }

    #[test]
    fn parse_rejects_empty_word_parts() {
        assert!(Code::parse("7-apple--brave").is_err());
        assert!(Code::parse("7--apple-brave").is_err());
    }

    #[test]
    fn reflected_message_and_tag_do_not_authenticate() {
        // An attacker without the code echoes A's own PAKE message back, then echoes A's own
        // confirmation tag. Symmetric-mode SPAKE2 may or may not derive a key from a reflected
        // message; either way the direction-separated confirmation contexts must reject the
        // echoed tag, so the handshake can never "confirm" against a mirror.
        let code = Code::generate(4).unwrap();
        let (state_a, msg_a) = start(&code);
        match state_a.finish(&msg_a) {
            Err(_) => {} // rejected outright — also fine
            Ok(key) => {
                let own_tag = key.confirmation(Side::A);
                assert!(
                    !key.verify_peer_confirmation(Side::B, &own_tag),
                    "an echoed own-tag must not verify as the peer's"
                );
            }
        }
    }

    #[test]
    fn different_codes_cannot_open_each_others_seal() {
        let (a, b) = run_pake(
            &Code::generate(3).unwrap(),
            &Code::parse("3-other-words").unwrap(),
        );
        let sealed = a.seal(Side::A, b"data");
        assert!(
            b.open(Side::A, &sealed).is_err(),
            "a divergent key must not open the blob"
        );
    }
}
