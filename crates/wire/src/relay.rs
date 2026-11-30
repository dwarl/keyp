//! Relay framing — sits *below* QUIC on the raw UDP path to the relay. `Data` uses a fixed
//! 1-byte tag + 16-byte session id header (hot path, hand-stable); `Register` uses postcard.
//! See spec §5.2.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

use crate::WireAddr;

/// Relay protocol version. Bump on any incompatible change below.
/// v3: per-slot capability tokens — `RegisterBody.token` + the `RegisterAck` reply (which
/// replaces the v2 `Reflexive` frame).
/// v4: stateless cookie challenge (`RegisterBody.cookie`, `Challenge`), `Evict`,
/// `VersionMismatch`, and Register padding.
pub const RELAY_VERSION: u16 = 4;

/// A `Register` datagram is padded to at least this many bytes so no reply can amplify it.
pub const MIN_REGISTER_LEN: usize = 64;

const TAG_DATA: u8 = 0x01;
const TAG_REGISTER: u8 = 0x02;
// 0x03 was `Reflexive` in v2 — retired, never reuse.
const TAG_SIGNAL: u8 = 0x04;
const TAG_REGISTER_ACK: u8 = 0x05;
const TAG_CHALLENGE: u8 = 0x06;
const TAG_EVICT: u8 = 0x07;
const TAG_VERSION_MISMATCH: u8 = 0x08;

/// Length of the fixed `Data` header: tag byte + 16-byte session id.
pub const DATA_HEADER_LEN: usize = 1 + 16;

/// Encode a `Data` frame straight from a borrowed payload (one allocation, no intermediate copy).
/// Byte-identical to `RelayFrame::Data { .. }.encode()`.
pub fn encode_data(session_id: &[u8; 16], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DATA_HEADER_LEN + payload.len());
    out.push(TAG_DATA);
    out.extend_from_slice(session_id);
    out.extend_from_slice(payload);
    out
}

/// Zero-copy view of a `Data` frame: `Some((session_id, payload))` where `payload` borrows
/// `bytes[DATA_HEADER_LEN..]`; `None` for any other or malformed frame.
pub fn decode_data(bytes: &[u8]) -> Option<([u8; 16], &[u8])> {
    if bytes.len() < DATA_HEADER_LEN || bytes[0] != TAG_DATA {
        return None;
    }
    let sid = bytes[1..DATA_HEADER_LEN]
        .try_into()
        .expect("slice is 16 bytes");
    Some((sid, &bytes[DATA_HEADER_LEN..]))
}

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
    /// `None` on the first registration; the slot token from the ack on every re-registration
    /// (keepalive / NAT rebind). The relay refuses a re-register for an occupied slot without
    /// the right token — an observer who learns the session id can no longer steal the slot.
    pub token: Option<[u8; 16]>,
    /// Cookie echoed from a `Challenge`; `None` on the first attempt.
    pub cookie: Option<[u8; 16]>,
}

/// Body of a `RegisterAck` frame (postcard after the tag byte): relay → registrant reply
/// carrying the slot's capability token and the address the relay observed (server-reflexive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterAckBody {
    pub token: [u8; 16],
    pub observed: WireAddr,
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
    /// Relay → peer: registration accepted; carries the slot token + the observed address.
    RegisterAck(RegisterAckBody),
    /// Peer → relay → other peer: opaque signaling bytes (a postcard `CandidateList`).
    Signal {
        session_id: [u8; 16],
        payload: Vec<u8>,
    },
    /// Relay → registrant: echo `cookie` in a new Register to prove the source address.
    Challenge {
        session_id: [u8; 16],
        cookie: [u8; 16],
    },
    /// Slot owner (proved by its `token`) asks the relay to free the other slot and ban its address.
    Evict {
        session_id: [u8; 16],
        token: [u8; 16],
    },
    /// Relay → registrant: the Register carried an unsupported protocol version.
    VersionMismatch { server_version: u16 },
}

/// Version field of any Register-tag datagram, even when the rest of the body uses an older
/// format (the version is always the first field).
pub fn peek_register_version(bytes: &[u8]) -> Option<u16> {
    match bytes.split_first() {
        Some((&TAG_REGISTER, rest)) => postcard::take_from_bytes::<u16>(rest).ok().map(|(v, _)| v),
        _ => None,
    }
}

impl RelayFrame {
    /// Serialize the frame to its on-the-wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        match self {
            RelayFrame::Data {
                session_id,
                payload,
            } => Ok(encode_data(session_id, payload)),
            RelayFrame::Register(body) => {
                let mut out = Vec::new();
                out.push(TAG_REGISTER);
                out.extend_from_slice(&postcard::to_allocvec(body)?);
                if out.len() < MIN_REGISTER_LEN {
                    out.resize(MIN_REGISTER_LEN, 0);
                }
                Ok(out)
            }
            RelayFrame::RegisterAck(body) => {
                let mut out = Vec::new();
                out.push(TAG_REGISTER_ACK);
                out.extend_from_slice(&postcard::to_allocvec(body)?);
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
            RelayFrame::Challenge { session_id, cookie } => {
                let mut out = Vec::with_capacity(33);
                out.push(TAG_CHALLENGE);
                out.extend_from_slice(session_id);
                out.extend_from_slice(cookie);
                Ok(out)
            }
            RelayFrame::Evict { session_id, token } => {
                let mut out = Vec::with_capacity(33);
                out.push(TAG_EVICT);
                out.extend_from_slice(session_id);
                out.extend_from_slice(token);
                Ok(out)
            }
            RelayFrame::VersionMismatch { server_version } => {
                let mut out = vec![TAG_VERSION_MISMATCH];
                out.extend_from_slice(&server_version.to_be_bytes());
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
            TAG_REGISTER => {
                if bytes.len() < MIN_REGISTER_LEN {
                    return Err(anyhow!(
                        "relay Register frame shorter than the padded minimum"
                    ));
                }
                // Trailing padding after the postcard body is ignored.
                let (body, _padding) = postcard::take_from_bytes(rest)?;
                Ok(RelayFrame::Register(body))
            }
            TAG_REGISTER_ACK => Ok(RelayFrame::RegisterAck(postcard::from_bytes(rest)?)),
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
            TAG_CHALLENGE | TAG_EVICT => {
                if rest.len() != 32 {
                    return Err(anyhow!("relay frame {tag:#x} has the wrong length"));
                }
                let a = rest[..16].try_into().expect("16 bytes");
                let b = rest[16..].try_into().expect("16 bytes");
                Ok(if tag == TAG_CHALLENGE {
                    RelayFrame::Challenge {
                        session_id: a,
                        cookie: b,
                    }
                } else {
                    RelayFrame::Evict {
                        session_id: a,
                        token: b,
                    }
                })
            }
            TAG_VERSION_MISMATCH => {
                let v: [u8; 2] = rest
                    .try_into()
                    .map_err(|_| anyhow!("relay VersionMismatch frame has the wrong length"))?;
                Ok(RelayFrame::VersionMismatch {
                    server_version: u16::from_be_bytes(v),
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
            token: Some([7u8; 16]),
            cookie: Some([3u8; 16]),
        });
        assert_eq!(RelayFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }

    #[test]
    fn register_frame_round_trips_without_a_token() {
        let frame = RelayFrame::Register(RegisterBody {
            version: RELAY_VERSION,
            session_id: [2u8; 16],
            role: Role::A,
            token: None,
            cookie: None,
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
    fn register_ack_round_trips() {
        let frame = RelayFrame::RegisterAck(RegisterAckBody {
            token: [9u8; 16],
            observed: "198.51.100.4:50000"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
        });
        assert_eq!(RelayFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }

    #[test]
    fn retired_reflexive_tag_is_rejected() {
        assert!(RelayFrame::decode(&[0x03, 0, 0]).is_err());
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

    /// The pre-B2 `Data` encoder, kept verbatim as the wire-compat oracle.
    fn legacy_encode_data(session_id: &[u8; 16], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 16 + payload.len());
        out.push(TAG_DATA);
        out.extend_from_slice(session_id);
        out.extend_from_slice(payload);
        out
    }

    fn sample_payloads() -> Vec<Vec<u8>> {
        vec![
            vec![],
            vec![0xAB],
            (0..=255u8).collect(),
            vec![0x5A; 1200],
            vec![0xFF; 65535 - DATA_HEADER_LEN],
        ]
    }

    #[test]
    fn encode_data_matches_golden_bytes() {
        let sid: [u8; 16] = core::array::from_fn(|i| i as u8);
        let expected: Vec<u8> = [
            &[0x01][..],
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            &[0xDE, 0xAD, 0xBE, 0xEF],
        ]
        .concat();
        assert_eq!(encode_data(&sid, &[0xDE, 0xAD, 0xBE, 0xEF]), expected);
    }

    #[test]
    fn encode_data_matches_legacy_encoder() {
        for sid in [
            [0u8; 16],
            [0xFF; 16],
            core::array::from_fn(|i| (i * 7) as u8),
        ] {
            for payload in sample_payloads() {
                let legacy = legacy_encode_data(&sid, &payload);
                assert_eq!(encode_data(&sid, &payload), legacy);
                let via_enum = RelayFrame::Data {
                    session_id: sid,
                    payload: payload.clone(),
                }
                .encode()
                .unwrap();
                assert_eq!(via_enum, legacy);
            }
        }
    }

    #[test]
    fn decode_data_borrows_the_payload_and_agrees_with_decode() {
        let sid = [3u8; 16];
        for payload in sample_payloads() {
            let bytes = encode_data(&sid, &payload);
            let (got_sid, got_payload) = decode_data(&bytes).expect("a Data frame");
            assert_eq!(got_sid, sid);
            assert_eq!(got_payload, &payload[..]);
            // The payload is a view into the input, starting right after the header.
            assert_eq!(got_payload.as_ptr(), bytes[DATA_HEADER_LEN..].as_ptr());
            assert_eq!(
                RelayFrame::decode(&bytes).unwrap(),
                RelayFrame::Data {
                    session_id: sid,
                    payload
                }
            );
        }
    }

    #[test]
    fn decode_data_rejects_non_data_and_short_frames() {
        assert!(decode_data(&[]).is_none());
        assert!(decode_data(&[TAG_DATA, 1, 2, 3]).is_none());
        assert!(decode_data(&[TAG_SIGNAL; 20]).is_none());
        let register = RelayFrame::Register(RegisterBody {
            version: RELAY_VERSION,
            session_id: [1u8; 16],
            role: Role::A,
            token: None,
            cookie: None,
        })
        .encode()
        .unwrap();
        assert!(decode_data(&register).is_none());
    }

    #[test]
    fn relay_version_is_four() {
        assert_eq!(RELAY_VERSION, 4);
    }

    fn sample_register() -> RegisterBody {
        RegisterBody {
            version: RELAY_VERSION,
            session_id: [2u8; 16],
            role: Role::A,
            token: None,
            cookie: None,
        }
    }

    #[test]
    fn challenge_round_trips() {
        let frame = RelayFrame::Challenge {
            session_id: [1u8; 16],
            cookie: [2u8; 16],
        };
        assert_eq!(RelayFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }

    #[test]
    fn evict_round_trips() {
        let frame = RelayFrame::Evict {
            session_id: [1u8; 16],
            token: [9u8; 16],
        };
        assert_eq!(RelayFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }

    #[test]
    fn version_mismatch_round_trips() {
        let frame = RelayFrame::VersionMismatch { server_version: 4 };
        assert_eq!(RelayFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }

    #[test]
    fn register_is_padded_to_64() {
        let bytes = RelayFrame::Register(sample_register()).encode().unwrap();
        assert_eq!(bytes.len(), MIN_REGISTER_LEN);
        let full = RelayFrame::Register(RegisterBody {
            token: Some([1; 16]),
            cookie: Some([2; 16]),
            ..sample_register()
        })
        .encode()
        .unwrap();
        assert!(full.len() >= MIN_REGISTER_LEN);
    }

    #[test]
    fn short_register_rejected() {
        let bytes = RelayFrame::Register(sample_register()).encode().unwrap();
        assert!(RelayFrame::decode(&bytes[..MIN_REGISTER_LEN - 1]).is_err());
    }

    #[test]
    fn challenge_ack_mismatch_fit_in_64() {
        let sa: std::net::SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let frames = [
            RelayFrame::Challenge {
                session_id: [1; 16],
                cookie: [2; 16],
            },
            RelayFrame::RegisterAck(RegisterAckBody {
                token: [9; 16],
                observed: sa.into(),
            }),
            RelayFrame::VersionMismatch {
                server_version: u16::MAX,
            },
        ];
        for f in frames {
            assert!(f.encode().unwrap().len() <= 64, "{f:?}");
        }
    }

    #[test]
    fn peek_version_of_v3_register() {
        // v3 body: { version, session_id, role, token } — the version comes first.
        #[derive(Serialize)]
        struct V3 {
            version: u16,
            session_id: [u8; 16],
            role: Role,
            token: Option<[u8; 16]>,
        }
        let mut bytes = vec![TAG_REGISTER];
        bytes.extend(
            postcard::to_allocvec(&V3 {
                version: 3,
                session_id: [1; 16],
                role: Role::A,
                token: None,
            })
            .unwrap(),
        );
        assert_eq!(peek_register_version(&bytes), Some(3));
        assert_eq!(peek_register_version(&[TAG_DATA, 1, 2]), None);
        assert_eq!(peek_register_version(&[]), None);
    }
}
