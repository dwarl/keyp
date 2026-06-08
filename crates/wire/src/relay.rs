//! Relay framing — sits *below* QUIC on the raw UDP path to the relay. `Data` uses a fixed
//! 1-byte tag + 16-byte session id header (hot path, hand-stable); `Register` uses postcard.
//! See spec §5.2.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

use crate::WireAddr;

/// Relay protocol version. Bump on any incompatible change below.
pub const RELAY_VERSION: u16 = 2;

const TAG_DATA: u8 = 0x01;
const TAG_REGISTER: u8 = 0x02;
const TAG_REFLEXIVE: u8 = 0x03;
const TAG_SIGNAL: u8 = 0x04;

/// Which of a session's two slots a peer occupies. Slot key only — never an authorization. §6.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    A,
    B,
}

/// Body of a `Register` frame (encoded with postcard after the tag byte).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterBody {
    pub version: u16,
    pub session_id: [u8; 16],
    pub role: Role,
}

/// A frame on the peer↔relay UDP path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayFrame {
    /// An opaque (encrypted) QUIC datagram to be forwarded within `session_id`.
    Data {
        session_id: [u8; 16],
        payload: Vec<u8>,
    },
    /// A peer announcing/refreshing its presence in a session slot.
    Register(RegisterBody),
    /// Relay → peer: the external address the relay observed for the peer (server-reflexive).
    Reflexive { observed: WireAddr },
    /// Peer → relay → other peer: opaque signaling bytes (a postcard `CandidateList`).
    Signal {
        session_id: [u8; 16],
        payload: Vec<u8>,
    },
}

impl RelayFrame {
    /// Serialize the frame to its on-the-wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        match self {
            RelayFrame::Data {
                session_id,
                payload,
            } => {
                let mut out = Vec::with_capacity(1 + 16 + payload.len());
                out.push(TAG_DATA);
                out.extend_from_slice(session_id);
                out.extend_from_slice(payload);
                Ok(out)
            }
            RelayFrame::Register(body) => {
                let mut out = Vec::new();
                out.push(TAG_REGISTER);
                out.extend_from_slice(&postcard::to_allocvec(body)?);
                Ok(out)
            }
            RelayFrame::Reflexive { observed } => {
                let mut out = Vec::new();
                out.push(TAG_REFLEXIVE);
                out.extend_from_slice(&postcard::to_allocvec(observed)?);
                Ok(out)
            }
            RelayFrame::Signal {
                session_id,
                payload,
            } => {
                let mut out = Vec::with_capacity(1 + 16 + payload.len());
                out.push(TAG_SIGNAL);
                out.extend_from_slice(session_id);
                out.extend_from_slice(payload);
                Ok(out)
            }
        }
    }

    /// Parse a frame from its on-the-wire bytes; errors on an empty, short, or unknown frame.
    pub fn decode(bytes: &[u8]) -> Result<RelayFrame> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| anyhow!("empty relay frame"))?;
        match tag {
            TAG_DATA => {
                if rest.len() < 16 {
                    return Err(anyhow!("relay Data frame too short for a session id"));
                }
                let (sid, payload) = rest.split_at(16);
                Ok(RelayFrame::Data {
                    session_id: sid.try_into().expect("split_at(16) yields 16 bytes"),
                    payload: payload.to_vec(),
                })
            }
            TAG_REGISTER => Ok(RelayFrame::Register(postcard::from_bytes(rest)?)),
            TAG_REFLEXIVE => Ok(RelayFrame::Reflexive {
                observed: postcard::from_bytes(rest)?,
            }),
            TAG_SIGNAL => {
                if rest.len() < 16 {
                    return Err(anyhow!("relay Signal frame too short for a session id"));
                }
                let (sid, payload) = rest.split_at(16);
                Ok(RelayFrame::Signal {
                    session_id: sid.try_into().expect("split_at(16) yields 16 bytes"),
                    payload: payload.to_vec(),
                })
            }
            other => Err(anyhow!("unknown relay frame tag {other:#x}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_frame_round_trips() {
        let frame = RelayFrame::Data {
            session_id: [4u8; 16],
            payload: vec![1, 2, 3, 4, 5],
        };
        assert_eq!(RelayFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }

    #[test]
    fn data_frame_round_trips_with_empty_payload() {
        let frame = RelayFrame::Data {
            session_id: [0u8; 16],
            payload: vec![],
        };
        assert_eq!(RelayFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }

    #[test]
    fn register_frame_round_trips() {
        let frame = RelayFrame::Register(RegisterBody {
            version: RELAY_VERSION,
            session_id: [2u8; 16],
            role: Role::B,
        });
        assert_eq!(RelayFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }

    #[test]
    fn empty_input_is_rejected() {
        assert!(RelayFrame::decode(&[]).is_err());
    }

    #[test]
    fn unknown_tag_is_rejected() {
        assert!(RelayFrame::decode(&[0x09, 1, 2, 3]).is_err());
    }

    #[test]
    fn short_data_frame_is_rejected() {
        // tag + only 4 bytes (< 16-byte session id)
        assert!(RelayFrame::decode(&[TAG_DATA, 1, 2, 3, 4]).is_err());
    }

    #[test]
    fn reflexive_frame_round_trips() {
        let observed: crate::WireAddr = "198.51.100.4:50000"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();
        let frame = RelayFrame::Reflexive { observed };
        assert_eq!(RelayFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }

    #[test]
    fn signal_frame_round_trips() {
        let frame = RelayFrame::Signal {
            session_id: [7u8; 16],
            payload: vec![10, 20, 30],
        };
        assert_eq!(RelayFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }

    #[test]
    fn signal_frame_round_trips_with_empty_payload() {
        let frame = RelayFrame::Signal {
            session_id: [0u8; 16],
            payload: vec![],
        };
        assert_eq!(RelayFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }

    #[test]
    fn short_signal_frame_is_rejected() {
        // tag + only 4 bytes (< 16-byte session id)
        assert!(RelayFrame::decode(&[TAG_SIGNAL, 1, 2, 3, 4]).is_err());
    }

    #[test]
    fn relay_version_is_two() {
        assert_eq!(RELAY_VERSION, 2);
    }
}
