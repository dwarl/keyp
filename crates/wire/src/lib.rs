//! Protocol message types and their serialization, shared by client and servers.
//!
//! Control messages drive a transfer (handshake, offer, accept/reject, completion). They are
//! versioned via [`PROTOCOL_VERSION`] so incompatible peers can be rejected explicitly. Messages
//! are encoded with postcard, a compact binary format.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::Result;
use serde::{Deserialize, Serialize};

pub mod discovery;
pub mod ice;
pub mod relay;
pub mod ticket;

/// Wire protocol version. Bump on any incompatible change to the message formats.
pub const PROTOCOL_VERSION: u16 = 1;

/// A socket address in an explicit, version-stable wire form.
///
/// `std::net::SocketAddr` does serialize under postcard, but its binary shape is an internal serde
/// detail; for a wire protocol we encode the bytes ourselves (same rationale as the hand-framed
/// relay `Data` frame).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireAddr {
    V4([u8; 4], u16),
    V6([u8; 16], u16),
}

impl From<SocketAddr> for WireAddr {
    fn from(a: SocketAddr) -> Self {
        match a {
            SocketAddr::V4(v4) => WireAddr::V4(v4.ip().octets(), v4.port()),
            SocketAddr::V6(v6) => WireAddr::V6(v6.ip().octets(), v6.port()),
        }
    }
}

impl From<WireAddr> for SocketAddr {
    fn from(w: WireAddr) -> Self {
        match w {
            WireAddr::V4(ip, port) => SocketAddr::from((Ipv4Addr::from(ip), port)),
            WireAddr::V6(ip, port) => SocketAddr::from((Ipv6Addr::from(ip), port)),
        }
    }
}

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

    #[test]
    fn wire_addr_round_trips_v4_through_socketaddr() {
        let sa: std::net::SocketAddr = "203.0.113.7:7824".parse().unwrap();
        let w: WireAddr = sa.into();
        assert_eq!(std::net::SocketAddr::from(w), sa);
        let bytes = postcard::to_allocvec(&w).unwrap();
        assert_eq!(postcard::from_bytes::<WireAddr>(&bytes).unwrap(), w);
    }

    #[test]
    fn wire_addr_round_trips_v6_through_socketaddr() {
        let sa: std::net::SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let w: WireAddr = sa.into();
        assert_eq!(std::net::SocketAddr::from(w), sa);
        let bytes = postcard::to_allocvec(&w).unwrap();
        assert_eq!(postcard::from_bytes::<WireAddr>(&bytes).unwrap(), w);
    }
}
