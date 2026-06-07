//! Protocol message types and their serialization, shared by client and servers.
//!
//! Control messages drive a transfer (handshake, offer, accept/reject, completion). They are
//! versioned via [`PROTOCOL_VERSION`] so incompatible peers can be rejected explicitly. Messages
//! are encoded with postcard, a compact binary format.

use anyhow::Result;
use serde::{Deserialize, Serialize};

pub mod discovery;
pub mod relay;
pub mod ticket;

/// Wire protocol version. Bump on any incompatible change to the message formats.
pub const PROTOCOL_VERSION: u16 = 1;

/// Metadata describing one file being offered for transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub size: u64,
    /// BLAKE3 hash of the file contents.
    pub hash: [u8; 32],
}

/// Control-channel messages exchanged over the QUIC control stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMessage {
    /// First message from the connecting peer, announcing its protocol version.
    Hello { protocol_version: u16 },
    /// Sender's description of the file on offer.
    Offer { entry: FileEntry },
    /// Receiver accepts the offer.
    Accept,
    /// Receiver declines the offer.
    Reject { reason: String },
    /// Sent once the transfer has finished successfully.
    Complete,
    /// An error terminating the session.
    Error { message: String },
}

/// Whether a peer announcing `peer_version` is compatible with us.
///
/// Exact match for now; this is the single place to relax the policy (e.g. accept a range) later.
pub fn is_compatible(peer_version: u16) -> bool {
    peer_version == PROTOCOL_VERSION
}

/// Serialize a control message to bytes.
pub fn encode(message: &ControlMessage) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(message)?)
}

/// Deserialize a control message from bytes.
pub fn decode(bytes: &[u8]) -> Result<ControlMessage> {
    Ok(postcard::from_bytes(bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_round_trips() {
        let msg = ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
        };
        let bytes = encode(&msg).unwrap();
        assert_eq!(decode(&bytes).unwrap(), msg);
    }

    #[test]
    fn offer_round_trips_with_file_entry() {
        let msg = ControlMessage::Offer {
            entry: FileEntry {
                name: "video.mp4".to_string(),
                size: 1024,
                hash: [7u8; 32],
            },
        };
        let bytes = encode(&msg).unwrap();
        assert_eq!(decode(&bytes).unwrap(), msg);
    }

    #[test]
    fn decoding_garbage_fails() {
        assert!(decode(&[0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn version_compatibility_is_exact_for_now() {
        assert!(is_compatible(PROTOCOL_VERSION));
        assert!(!is_compatible(PROTOCOL_VERSION + 1));
    }
}
