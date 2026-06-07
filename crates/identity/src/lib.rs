//! Ed25519 node identity, peer fingerprints, and QUIC certificate generation.
//!
//! A node's identity is an Ed25519 keypair; its public key identifies the node, and a self-signed
//! QUIC certificate is bound to that key so a peer's identity can be verified cryptographically.

use anyhow::Result;
use ed25519_dalek::pkcs8::DecodePrivateKey;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rcgen::KeyPair;
use std::path::Path;

/// DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410); the 32-byte key follows it.
pub const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// BLAKE3 fingerprint of an Ed25519 key, computed over its reconstructed SPKI DER so it matches
/// [`Identity::id_fingerprint`]. Used to bind a signed record to a pinned identity.
pub fn fingerprint_from_ed25519_key(key: &[u8; 32]) -> [u8; 32] {
    let mut spki = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + 32);
    spki.extend_from_slice(&ED25519_SPKI_PREFIX);
    spki.extend_from_slice(key);
    *blake3::hash(&spki).as_bytes()
}

/// Verify an Ed25519 `signature` over `message` by the raw `verifying_key`. Returns false on any
/// malformed input or signature mismatch.
pub fn verify_signature(verifying_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(verifying_key) else {
        return false;
    };
    key.verify_strict(message, &Signature::from_bytes(signature))
        .is_ok()
}

/// A node's cryptographic identity: an Ed25519 keypair.
pub struct Identity {
    key_pair: KeyPair,
}

impl Identity {
    /// Generate a fresh random Ed25519 identity.
    pub fn generate() -> Result<Self> {
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        Ok(Self { key_pair })
    }

    /// Raw 32-byte fingerprint of the public key (BLAKE3 of the SPKI DER).
    pub fn id_fingerprint(&self) -> [u8; 32] {
        *blake3::hash(&self.key_pair.public_key_der()).as_bytes()
    }

    /// Human-readable fingerprint: the hex of [`Identity::id_fingerprint`].
    pub fn fingerprint(&self) -> String {
        blake3::Hash::from(self.id_fingerprint())
            .to_hex()
            .to_string()
    }

    /// The raw 32-byte Ed25519 public (verifying) key, taken from the tail of the SPKI DER.
    pub fn verifying_key(&self) -> [u8; 32] {
        let der = self.key_pair.public_key_der();
        der[der.len() - 32..]
            .try_into()
            .expect("ed25519 SPKI ends with a 32-byte key")
    }

    /// Persist the private key as PKCS#8 PEM at `path`.
    pub fn save(&self, path: &Path) -> Result<()> {
        std::fs::write(path, self.key_pair.serialize_pem())?;
        Ok(())
    }

    /// Load an identity previously written with [`Identity::save`].
    pub fn load(path: &Path) -> Result<Self> {
        let pem = std::fs::read_to_string(path)?;
        let key_pair = KeyPair::from_pem(&pem)?;
        Ok(Self { key_pair })
    }

    /// Sign `message` with this identity's Ed25519 key.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        let signing = SigningKey::from_pkcs8_der(&self.key_pair.serialize_der())?;
        Ok(signing.sign(message).to_bytes())
    }

    /// Build a self-signed QUIC certificate bound to this identity's key.
    ///
    /// Returns `(certificate_der, private_key_der)` in DER form, ready to hand to rustls/quinn.
    /// Peers verify identity by pinning the public-key fingerprint, not a certificate authority.
    pub fn quic_certificate(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let params = rcgen::CertificateParams::new(vec!["keyp".to_string()])?;
        let cert = params.self_signed(&self.key_pair)?;
        Ok((cert.der().to_vec(), self.key_pair.serialize_der()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_identities_have_different_fingerprints() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn fingerprint_is_stable_for_the_same_identity() {
        let id = Identity::generate().unwrap();
        assert_eq!(id.fingerprint(), id.fingerprint());
    }

    #[test]
    fn saving_and_loading_preserves_the_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");

        let original = Identity::generate().unwrap();
        original.save(&path).unwrap();
        let loaded = Identity::load(&path).unwrap();

        assert_eq!(original.fingerprint(), loaded.fingerprint());
    }

    #[test]
    fn produces_a_non_empty_quic_certificate() {
        let id = Identity::generate().unwrap();
        let (cert_der, key_der) = id.quic_certificate().unwrap();
        assert!(!cert_der.is_empty());
        assert!(!key_der.is_empty());
    }

    #[test]
    fn verifying_key_round_trips_to_fingerprint() {
        let id = Identity::generate().unwrap();
        let key = id.verifying_key();
        assert_eq!(fingerprint_from_ed25519_key(&key), id.id_fingerprint());
    }

    #[test]
    fn signs_and_verifies_with_its_own_key() {
        let id = Identity::generate().unwrap();
        let sig = id.sign(b"discovery record").unwrap();
        assert!(verify_signature(
            &id.verifying_key(),
            b"discovery record",
            &sig
        ));
    }

    #[test]
    fn rejects_a_tampered_message_or_wrong_key() {
        let id = Identity::generate().unwrap();
        let sig = id.sign(b"original").unwrap();
        assert!(!verify_signature(&id.verifying_key(), b"tampered", &sig));
        let other = Identity::generate().unwrap();
        assert!(!verify_signature(&other.verifying_key(), b"original", &sig));
    }

    #[test]
    fn hex_fingerprint_is_64_lowercase_hex_chars() {
        let id = Identity::generate().unwrap();
        let hex = id.fingerprint();
        assert_eq!(hex.len(), 64);
        assert!(hex
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }
}
