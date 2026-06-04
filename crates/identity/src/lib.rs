//! Ed25519 node identity, peer fingerprints, and QUIC certificate generation.
//!
//! A node's identity is an Ed25519 keypair; its public key identifies the node, and a self-signed
//! QUIC certificate is bound to that key so a peer's identity can be verified cryptographically.

use anyhow::Result;
use rcgen::KeyPair;
use std::path::Path;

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

    /// Human-readable fingerprint of the public key (BLAKE3 hash, hex-encoded).
    pub fn fingerprint(&self) -> String {
        let spki = self.key_pair.public_key_der();
        blake3::hash(&spki).to_hex().to_string()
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
}
