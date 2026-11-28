//! Rendezvous mailbox protocol (S5): a sender claims a nameplate cell, a receiver opens it, and the
//! two exchange opaque SPAKE2 / key-confirmation / sealed-connection-info messages through per-slot
//! append-only mailslots. Each slot is guarded by a capability token issued at `Claim`/`Open` and
//! required on every later `Add`/`Fetch`. Carried over QUIC + postcard like the discovery messages.
//! The server (discovery-server) stores only opaque bytes and never learns the PAKE key, the code,
//! or the connection info. See spec §5–6.

use anyhow::Result;
use serde::{Deserialize, Serialize};

/// Mailbox protocol version, carried in the endpoint frame. Bump on any incompatible change.
pub const MAILBOX_VERSION: u8 = 1;

/// Which slot of a cell a message belongs to. `A` is the claimer (sender), `B` the opener
/// (receiver). Used only for mailbox routing; deliberately NOT named `Side` — `keyp-pake` has an
/// unrelated confirmation-direction `Side`, and the phase-4 CLI handles both in one function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Slot {
    A,
    B,
}

/// Per-slot capability token, issued by the server in `Claimed`/`Opened` and required on every
/// later `Add`/`Fetch` for that slot. A third party that guesses or observes a nameplate cannot
/// write to the cell or consume its messages without the 128-bit token.
pub type Token = [u8; 16];

// Kind prefix for the opaque bodies the CLIENTS exchange through a cell. The server never
// interprets bodies; this is a client-side convention. Delivery per slot is ordered, but one
// `Fetch` may return several bodies and an `Add` retry may duplicate one — a kind byte keeps the
// handshake robust without relying on positions.
/// Body kind: a SPAKE2 message.
pub const BODY_KIND_PAKE: u8 = 0;
/// Body kind: a key-confirmation tag (32 bytes).
pub const BODY_KIND_CONFIRM: u8 = 1;
/// Body kind: the AEAD-sealed `ConnectInfo` blob.
pub const BODY_KIND_CONNECT_INFO: u8 = 2;

/// Prefix `payload` with its body `kind`.
#[must_use]
pub fn frame_body(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 1);
    out.push(kind);
    out.extend_from_slice(payload);
    out
}

/// Split a body into `(kind, payload)`. Errors on an empty body.
pub fn split_body(body: &[u8]) -> Result<(u8, &[u8])> {
    body.split_first()
        .map(|(kind, payload)| (*kind, payload))
        .ok_or_else(|| anyhow::anyhow!("empty mailbox body"))
}

/// The sender's connection info — the plaintext the sender AEAD-seals under the PAKE key and
/// delivers through the mailbox. Holds exactly what a `kp_` ticket carries, so the receiver can
/// reuse the S2/S3 connect path verbatim (pin `id_fingerprint`, resolve `relay_addr`, present
/// `session_id`). This crate only defines the plaintext; sealing/opening lives in `keyp-pake`.
///
/// Unlike `discovery::Record` this carries no `issued_at`/`expires_at`: freshness is guaranteed by
/// the live PAKE handshake (the cell is single-use and TTL-evicted), so no timestamp is needed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectInfo {
    pub id_fingerprint: [u8; 32],
    pub session_id: [u8; 16],
    /// `host:port` of the relay the sender is reachable through.
    pub relay_addr: String,
    /// Per-send secret the receiver must prove to the sender. Never logged.
    pub auth_secret: [u8; 32],
}

impl std::fmt::Debug for ConnectInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectInfo")
            .field("id_fingerprint", &self.id_fingerprint)
            .field("session_id", &self.session_id)
            .field("relay_addr", &self.relay_addr)
            .field("auth_secret", &format_args!("<redacted>"))
            .finish()
    }
}

impl Drop for ConnectInfo {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.auth_secret);
    }
}

/// Encode `ConnectInfo` to the canonical bytes that get sealed under the PAKE key.
pub fn encode_connect_info(info: &ConnectInfo) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(info)?)
}

/// Decode `ConnectInfo` from the bytes recovered after opening the sealed blob.
pub fn decode_connect_info(bytes: &[u8]) -> Result<ConnectInfo> {
    Ok(postcard::from_bytes(bytes)?)
}

/// Client → mailbox (carried by the discovery-server). All bodies are opaque bytes; the server
/// never interprets them. See spec §5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MailboxRequest {
    /// Allocate a fresh nameplate and create its cell. The sender calls this; the response carries
    /// slot `A`'s token.
    Claim,
    /// Join an existing cell as slot `B`. The receiver calls this; the response carries `B`'s token.
    Open { nameplate: u64 },
    /// Append an opaque message to this `slot`'s mailslot in the cell. Requires the slot's token.
    Add {
        nameplate: u64,
        slot: Slot,
        token: Token,
        body: Vec<u8>,
    },
    /// Retrieve messages from the *other* slot that this `slot` has not yet consumed (the server
    /// tracks a per-slot read cursor). Requires the slot's token.
    Fetch {
        nameplate: u64,
        slot: Slot,
        token: Token,
    },
}

/// Serialize a mailbox request to bytes.
pub fn encode_request(req: &MailboxRequest) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(req)?)
}

/// Deserialize a mailbox request from bytes.
pub fn decode_request(bytes: &[u8]) -> Result<MailboxRequest> {
    Ok(postcard::from_bytes(bytes)?)
}

/// Mailbox → client. See spec §5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MailboxResponse {
    /// `Claim` succeeded; the allocated nameplate routes to the new cell. `token` authorizes slot
    /// `A`'s later `Add`/`Fetch` calls.
    Claimed { nameplate: u64, token: Token },
    /// `Open` succeeded; the caller joined the cell as slot `B`. `token` authorizes slot `B`.
    Opened { token: Token },
    /// `Add` succeeded; the message was appended.
    Added,
    /// `Fetch` result: messages from the other slot not yet seen by the caller (possibly empty).
    Messages { bodies: Vec<Vec<u8>> },
    /// The referenced nameplate/cell does not exist (or has expired).
    NotFound,
    /// The request was rejected (e.g. a cap was hit, or both slots are taken).
    Error { message: String },
}

/// Serialize a mailbox response to bytes.
pub fn encode_response(resp: &MailboxResponse) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(resp)?)
}

/// Deserialize a mailbox response from bytes.
pub fn decode_response(bytes: &[u8]) -> Result<MailboxResponse> {
    Ok(postcard::from_bytes(bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connect_info() -> ConnectInfo {
        ConnectInfo {
            id_fingerprint: [9u8; 32],
            session_id: [3u8; 16],
            relay_addr: "relay.example.com:7824".to_string(),
            auth_secret: [5u8; 32],
        }
    }

    #[test]
    fn connect_info_round_trips_with_secret() {
        let info = connect_info();
        let back = decode_connect_info(&encode_connect_info(&info).unwrap()).unwrap();
        assert_eq!(back.auth_secret, [5u8; 32]);
    }

    #[test]
    fn debug_redacts_auth_secret() {
        let out = format!("{:?}", connect_info());
        assert!(out.contains("<redacted>"));
        assert!(!out.contains("[5, 5"));
    }

    #[test]
    fn version_is_one() {
        assert_eq!(MAILBOX_VERSION, 1u8);
    }

    #[test]
    fn slot_round_trips() {
        for s in [Slot::A, Slot::B] {
            let bytes = postcard::to_allocvec(&s).unwrap();
            assert_eq!(postcard::from_bytes::<Slot>(&bytes).unwrap(), s);
        }
    }

    #[test]
    fn connect_info_round_trips() {
        let info = connect_info();
        let bytes = encode_connect_info(&info).unwrap();
        assert_eq!(decode_connect_info(&bytes).unwrap(), info);
    }

    #[test]
    fn decoding_garbage_connect_info_fails() {
        assert!(decode_connect_info(&[0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn claim_request_round_trips() {
        let req = MailboxRequest::Claim;
        assert_eq!(decode_request(&encode_request(&req).unwrap()).unwrap(), req);
    }

    #[test]
    fn open_request_round_trips() {
        let req = MailboxRequest::Open { nameplate: 7 };
        assert_eq!(decode_request(&encode_request(&req).unwrap()).unwrap(), req);
    }

    #[test]
    fn add_request_round_trips() {
        let req = MailboxRequest::Add {
            nameplate: 7,
            slot: Slot::A,
            token: [5u8; 16],
            body: vec![1, 2, 3, 4],
        };
        assert_eq!(decode_request(&encode_request(&req).unwrap()).unwrap(), req);
    }

    #[test]
    fn add_request_round_trips_empty_body() {
        let req = MailboxRequest::Add {
            nameplate: 7,
            slot: Slot::A,
            token: [5u8; 16],
            body: vec![],
        };
        assert_eq!(decode_request(&encode_request(&req).unwrap()).unwrap(), req);
    }

    #[test]
    fn fetch_request_round_trips() {
        let req = MailboxRequest::Fetch {
            nameplate: 7,
            slot: Slot::B,
            token: [6u8; 16],
        };
        assert_eq!(decode_request(&encode_request(&req).unwrap()).unwrap(), req);
    }

    #[test]
    fn decoding_garbage_request_fails() {
        assert!(decode_request(&[0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn claimed_response_round_trips() {
        let resp = MailboxResponse::Claimed {
            nameplate: 7,
            token: [9u8; 16],
        };
        assert_eq!(
            decode_response(&encode_response(&resp).unwrap()).unwrap(),
            resp
        );
    }

    #[test]
    fn opened_and_added_responses_round_trip() {
        for resp in [
            MailboxResponse::Opened { token: [4u8; 16] },
            MailboxResponse::Added,
        ] {
            assert_eq!(
                decode_response(&encode_response(&resp).unwrap()).unwrap(),
                resp
            );
        }
    }

    #[test]
    fn messages_response_round_trips() {
        let resp = MailboxResponse::Messages {
            bodies: vec![vec![1, 2, 3], vec![], vec![9, 9]],
        };
        assert_eq!(
            decode_response(&encode_response(&resp).unwrap()).unwrap(),
            resp
        );
    }

    #[test]
    fn empty_messages_response_round_trips() {
        let resp = MailboxResponse::Messages { bodies: vec![] };
        assert_eq!(
            decode_response(&encode_response(&resp).unwrap()).unwrap(),
            resp
        );
    }

    #[test]
    fn notfound_and_error_responses_round_trip() {
        for resp in [
            MailboxResponse::NotFound,
            MailboxResponse::Error {
                message: "cell full".to_string(),
            },
        ] {
            assert_eq!(
                decode_response(&encode_response(&resp).unwrap()).unwrap(),
                resp
            );
        }
    }

    #[test]
    fn decoding_garbage_response_fails() {
        assert!(decode_response(&[0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn body_framing_round_trips_and_kinds_are_distinct() {
        let body = frame_body(BODY_KIND_CONFIRM, &[7, 8]);
        assert_eq!(body, vec![BODY_KIND_CONFIRM, 7, 8]);
        let (kind, payload) = split_body(&body).unwrap();
        assert_eq!(kind, BODY_KIND_CONFIRM);
        assert_eq!(payload, &[7, 8]);
        assert!(split_body(&[]).is_err());
        let kinds = [BODY_KIND_PAKE, BODY_KIND_CONFIRM, BODY_KIND_CONNECT_INFO];
        for (i, a) in kinds.iter().enumerate() {
            for b in &kinds[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
