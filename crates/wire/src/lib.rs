//! Protocol message types and their serialization, shared by client and servers.
//!
//! Control messages drive a transfer (handshake, offer, accept/reject, completion). They are
//! versioned via [`PROTOCOL_VERSION`] so incompatible peers can be rejected explicitly. Messages
//! are encoded with postcard, a compact binary format.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::Result;
use serde::{Deserialize, Serialize};

pub mod contact;
pub mod discovery;
pub mod ice;
pub mod mailbox;
pub mod net;
pub mod relay;
pub mod ticket;

/// Wire protocol version. Bump on any incompatible change to the message formats.
pub const PROTOCOL_VERSION: u16 = 3;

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
    /// Path relative to the destination, with `/` separators.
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
    /// Announces an offer; followed by `dirs` [`Self::Dir`] and then `files` [`Self::File`]
    /// messages, so the manifest is not bounded by the size of one control message.
    Offer { files: u32, dirs: u32 },
    /// An empty directory in the offer.
    Dir { path: String },
    /// One file in the offer. The file bytes follow later, in this order.
    File { entry: FileEntry },
    /// Receiver accepts the offer; followed by `partial` [`Self::Have`] messages.
    Accept { partial: u32 },
    /// The receiver already has the first `bytes` of the offered file number `index`.
    Have { index: u32, bytes: u64 },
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

// Protocol tags multiplexed on the discovery server's QUIC endpoint (S5). Every request to that
// endpoint is framed as `[tag, version, payload…]` so the server can route it to the directory or
// the rendezvous mailbox AND reject incompatible protocol revisions explicitly (postcard is not
// self-describing, so an unversioned schema change would misparse rather than fail cleanly).
// Responses are sent unframed: the client already knows which protocol and version it spoke.
// Version-mismatch errors are encoded with the server's current response schema; keep the
// `Error` variants' enum positions stable across versions so those replies stay decodable.

/// Tag for directory requests (publish / resolve / unpublish).
pub const TAG_DISCOVERY: u8 = 0;
/// Tag for PAKE rendezvous mailbox requests (claim / open / add / fetch).
pub const TAG_MAILBOX: u8 = 1;

/// Frame an encoded request `payload` with its protocol `tag` and `version` for the discovery
/// endpoint. Pass the protocol's version constant (`discovery::DISCOVERY_VERSION` /
/// `mailbox::MAILBOX_VERSION`).
#[must_use]
pub fn frame(tag: u8, version: u8, payload: &[u8]) -> Vec<u8> {
    debug_assert!(
        tag == TAG_DISCOVERY || tag == TAG_MAILBOX,
        "unknown protocol tag {tag}"
    );
    let mut out = Vec::with_capacity(payload.len() + 2);
    out.push(tag);
    out.push(version);
    out.extend_from_slice(payload);
    out
}

/// Split a framed request into `(tag, version, payload)`. Errors on input shorter than the
/// two-byte header.
pub fn split_frame(bytes: &[u8]) -> Result<(u8, u8, &[u8])> {
    match bytes {
        [tag, version, payload @ ..] => Ok((*tag, *version, payload)),
        _ => Err(anyhow::anyhow!("framed request shorter than tag + version")),
    }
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
    fn file_round_trips_with_file_entry() {
        let msg = ControlMessage::File {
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

    #[test]
    fn frame_then_split_frame_round_trips() {
        let framed = frame(TAG_MAILBOX, 9, &[1, 2, 3]);
        assert_eq!(framed, vec![TAG_MAILBOX, 9, 1, 2, 3]);
        let (tag, version, payload) = split_frame(&framed).unwrap();
        assert_eq!(tag, TAG_MAILBOX);
        assert_eq!(version, 9);
        assert_eq!(payload, &[1, 2, 3]);
    }

    #[test]
    fn split_frame_allows_empty_payload() {
        let framed = frame(TAG_DISCOVERY, 2, &[]);
        let (tag, version, payload) = split_frame(&framed).unwrap();
        assert_eq!(tag, TAG_DISCOVERY);
        assert_eq!(version, 2);
        assert!(payload.is_empty());
    }

    #[test]
    fn split_frame_rejects_input_shorter_than_the_header() {
        assert!(split_frame(&[]).is_err());
        assert!(split_frame(&[TAG_DISCOVERY]).is_err());
    }
}
