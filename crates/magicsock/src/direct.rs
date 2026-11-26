//! The direct (peer-to-peer) path envelope: a 1-byte tag + payload. Distinct namespace from the
//! relay `RelayFrame` tags — demux keys on the source address first (relay vs peer), then this tag.

use anyhow::{anyhow, Result};

const TAG_DATA: u8 = 0x01;
const TAG_PING: u8 = 0x02;
const TAG_PONG: u8 = 0x03;

/// Length of the direct `Data` header (the tag byte).
pub const DATA_HEADER_LEN: usize = 1;

/// Whether `bytes` is a direct `Data` frame (payload at `bytes[DATA_HEADER_LEN..]`).
pub fn is_data(bytes: &[u8]) -> bool {
    bytes.first() == Some(&TAG_DATA)
}

/// A datagram received on the direct path, classified by its 1-byte tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectFrame {
    /// An opaque (encrypted) QUIC datagram.
    Data(Vec<u8>),
    /// A connectivity-check request; `body` is a postcard `keyp_wire::ice::Probe`.
    Ping(Vec<u8>),
    /// A connectivity-check response; `body` is a postcard `keyp_wire::ice::Probe`.
    Pong(Vec<u8>),
}

/// Prepend the `Data` tag to a QUIC datagram for the direct path.
pub fn encode_data(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(TAG_DATA);
    out.extend_from_slice(payload);
    out
}

/// Prepend the `Ping` tag to a probe body.
pub fn encode_ping(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(TAG_PING);
    out.extend_from_slice(body);
    out
}

/// Prepend the `Pong` tag to a probe body.
pub fn encode_pong(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(TAG_PONG);
    out.extend_from_slice(body);
    out
}

/// Classify a direct-path datagram by its tag.
pub fn decode(bytes: &[u8]) -> Result<DirectFrame> {
    let (&tag, rest) = bytes
        .split_first()
        .ok_or_else(|| anyhow!("empty direct frame"))?;
    match tag {
        TAG_DATA => Ok(DirectFrame::Data(rest.to_vec())),
        TAG_PING => Ok(DirectFrame::Ping(rest.to_vec())),
        TAG_PONG => Ok(DirectFrame::Pong(rest.to_vec())),
        other => Err(anyhow!("unknown direct frame tag {other:#x}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_round_trips() {
        assert_eq!(
            decode(&encode_data(&[1, 2, 3])).unwrap(),
            DirectFrame::Data(vec![1, 2, 3])
        );
    }

    #[test]
    fn ping_and_pong_round_trip() {
        assert_eq!(
            decode(&encode_ping(&[9])).unwrap(),
            DirectFrame::Ping(vec![9])
        );
        assert_eq!(
            decode(&encode_pong(&[9])).unwrap(),
            DirectFrame::Pong(vec![9])
        );
    }

    #[test]
    fn is_data_matches_decode() {
        assert!(is_data(&encode_data(&[1, 2])));
        assert!(is_data(&encode_data(&[])));
        assert!(!is_data(&encode_ping(&[1])));
        assert!(!is_data(&encode_pong(&[1])));
        assert!(!is_data(&[]));
    }

    #[test]
    fn empty_is_rejected() {
        assert!(decode(&[]).is_err());
    }

    #[test]
    fn unknown_tag_is_rejected() {
        assert!(decode(&[0x7f, 1, 2]).is_err());
    }
}
