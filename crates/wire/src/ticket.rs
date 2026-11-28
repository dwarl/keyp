//! The shareable key ("ticket"): `kp_<base32(postcard(Ticket))>`. Encodes the sender's identity
//! fingerprint and the relay session id — never an IP. See spec §4.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

/// Ticket format version. Bump on any incompatible change to the fields below.
pub const TICKET_VERSION: u16 = 2;

const TICKET_PREFIX: &str = "kp_";

/// Shown when a ticket was minted by an older keyp.
pub const OLD_TICKET_MSG: &str = "this key is from an older keyp; ask the sender for a new one";

/// The decoded contents of a `kp_…` key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ticket {
    pub version: u16,
    /// BLAKE3-SPKI fingerprint of the sender's identity (what the receiver pins). See spec §7.
    pub id_fingerprint: [u8; 32],
    /// Opaque 128-bit relay routing token.
    pub session_id: [u8; 16],
    /// Per-send secret the receiver must prove to the sender. Never logged or sent to a server.
    pub auth_secret: [u8; 32],
    /// Optional content hash for pre-verification; omitted by default (see spec §4 leak note).
    pub content_hash: Option<[u8; 32]>,
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticket")
            .field("version", &self.version)
            .field("id_fingerprint", &self.id_fingerprint)
            .field("session_id", &self.session_id)
            .field("auth_secret", &format_args!("<redacted>"))
            .field("content_hash", &self.content_hash)
            .finish()
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.auth_secret);
    }
}

impl Ticket {
    /// Render as a `kp_…` string.
    pub fn encode(&self) -> Result<String> {
        let bytes = postcard::to_allocvec(self)?;
        let body = data_encoding::BASE32_NOPAD
            .encode(&bytes)
            .to_ascii_lowercase();
        Ok(format!("{TICKET_PREFIX}{body}"))
    }

    /// Parse a `kp_…` string. Errors on a missing prefix, bad base32, malformed contents, or a
    /// ticket from an incompatible keyp version (postcard is not self-describing, so decoding a
    /// future layout against this one would misparse silently rather than fail).
    pub fn decode(s: &str) -> Result<Ticket> {
        let body = s
            .strip_prefix(TICKET_PREFIX)
            .ok_or_else(|| anyhow!("not a keyp ticket: missing `{TICKET_PREFIX}` prefix"))?;
        let bytes = data_encoding::BASE32_NOPAD.decode(body.to_ascii_uppercase().as_bytes())?;
        // The version is the leading varint; check it before parsing the rest, whose layout
        // differs between versions.
        let (version, _) = postcard::take_from_bytes::<u16>(&bytes)?;
        if version < TICKET_VERSION {
            return Err(anyhow!(OLD_TICKET_MSG));
        }
        let ticket: Ticket = postcard::from_bytes(&bytes)?;
        if ticket.version != TICKET_VERSION {
            return Err(anyhow!(
                "unsupported ticket version {} (this keyp speaks {TICKET_VERSION})",
                ticket.version
            ));
        }
        Ok(ticket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Ticket {
        Ticket {
            version: TICKET_VERSION,
            id_fingerprint: [3u8; 32],
            session_id: [9u8; 16],
            auth_secret: [7u8; 32],
            content_hash: None,
        }
    }

    #[test]
    fn ticket_v2_round_trips_with_secret() {
        let t = sample();
        let back = Ticket::decode(&t.encode().unwrap()).unwrap();
        assert_eq!(back.auth_secret, [7u8; 32]);
        assert_eq!(back, t);
    }

    #[test]
    fn v1_ticket_reports_older_keyp() {
        let bytes = postcard::to_allocvec(&(1u16, [3u8; 32], [9u8; 16], None::<[u8; 32]>)).unwrap();
        let s = format!(
            "kp_{}",
            data_encoding::BASE32_NOPAD
                .encode(&bytes)
                .to_ascii_lowercase()
        );
        let err = Ticket::decode(&s).unwrap_err().to_string();
        assert_eq!(err, OLD_TICKET_MSG);
    }

    #[test]
    fn debug_redacts_auth_secret() {
        let t = sample();
        let out = format!("{t:?}");
        assert!(out.contains("<redacted>"));
        assert!(!out.contains("[7, 7"));
        assert!(!out.contains("0707"));
    }

    #[test]
    fn round_trips_through_the_string_form() {
        let t = sample();
        let s = t.encode().unwrap();
        assert!(s.starts_with("kp_"));
        assert_eq!(Ticket::decode(&s).unwrap(), t);
    }

    #[test]
    fn round_trips_with_a_content_hash() {
        let mut t = sample();
        t.content_hash = Some([1u8; 32]);
        let s = t.encode().unwrap();
        assert_eq!(Ticket::decode(&s).unwrap(), t);
    }

    #[test]
    fn rejects_a_mismatched_version() {
        let mut t = sample();
        t.version = TICKET_VERSION + 1;
        let s = t.encode().unwrap();
        let err = Ticket::decode(&s).unwrap_err().to_string();
        assert!(
            err.contains("version"),
            "error should mention the version: {err}"
        );
        t.version = 1;
        assert_eq!(
            Ticket::decode(&t.encode().unwrap())
                .unwrap_err()
                .to_string(),
            OLD_TICKET_MSG
        );
        t.version = 0;
        assert!(Ticket::decode(&t.encode().unwrap()).is_err());
    }

    #[test]
    fn rejects_a_missing_prefix() {
        assert!(Ticket::decode("abc123").is_err());
    }

    #[test]
    fn rejects_invalid_base32() {
        assert!(Ticket::decode("kp_not!valid!base32").is_err());
    }

    #[test]
    fn rejects_truncated_contents() {
        let s = sample().encode().unwrap();
        let truncated = &s[..s.len() - 4];
        assert!(Ticket::decode(truncated).is_err());
    }
}
