//! Contact exchange: after a transfer the receiver may prove its identity to the sender over a
//! dedicated stream. The proof is a signature over a TLS-exporter value unique to the connection.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_big_array::BigArray;

/// Contact stream version, the first byte of every encoded message.
pub const CONTACT_VERSION: u8 = 1;

const PROOF_CONTEXT: &[u8] = b"keyp identity proof v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContactMessage {
    /// The receiver has not decided yet.
    Pending,
    /// The receiver shares its identity, signed over the connection binding.
    Share {
        verifying_key: [u8; 32],
        #[serde(with = "BigArray")]
        signature: [u8; 64],
    },
    Decline,
}

/// Encode as `[CONTACT_VERSION, postcard…]`.
pub fn encode_contact(msg: &ContactMessage) -> Result<Vec<u8>> {
    let mut out = vec![CONTACT_VERSION];
    out.extend(postcard::to_allocvec(msg)?);
    Ok(out)
}

/// Decode a message, rejecting any other version.
pub fn decode_contact(bytes: &[u8]) -> Result<ContactMessage> {
    match bytes {
        [CONTACT_VERSION, payload @ ..] => {
            let (msg, rest) = postcard::take_from_bytes(payload)?;
            if !rest.is_empty() {
                bail!("trailing bytes after contact message");
            }
            Ok(msg)
        }
        [v, ..] => bail!("unsupported contact version {v}"),
        [] => bail!("empty contact message"),
    }
}

/// The exact bytes signed to prove identity on the connection with this `binding`.
pub fn proof_message(binding: &[u8; 32]) -> Vec<u8> {
    let mut m = PROOF_CONTEXT.to_vec();
    m.extend_from_slice(binding);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_round_trips() {
        for msg in [
            ContactMessage::Pending,
            ContactMessage::Share {
                verifying_key: [3; 32],
                signature: [9; 64],
            },
            ContactMessage::Decline,
        ] {
            let bytes = encode_contact(&msg).unwrap();
            assert_eq!(bytes[0], CONTACT_VERSION);
            assert_eq!(decode_contact(&bytes).unwrap(), msg);
        }
    }

    #[test]
    fn contact_rejects_unknown_version() {
        let mut bytes = encode_contact(&ContactMessage::Decline).unwrap();
        bytes[0] = 2;
        assert!(decode_contact(&bytes).is_err());
        assert!(decode_contact(&[]).is_err());
    }

    #[test]
    fn contact_rejects_trailing_bytes() {
        let mut bytes = encode_contact(&ContactMessage::Decline).unwrap();
        bytes.push(0);
        assert!(decode_contact(&bytes).is_err());
    }

    #[test]
    fn proof_message_is_domain_separated() {
        let m = proof_message(&[5; 32]);
        assert!(m.starts_with(b"keyp identity proof v1\0"));
        assert_eq!(m.len(), 23 + 32);
        assert_eq!(&m[23..], &[5; 32]);
    }
}
