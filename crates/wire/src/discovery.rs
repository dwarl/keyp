//! Discovery protocol: a sender publishes a signed `Record` mapping its identity+session to a
//! relay; a receiver resolves it. Carried over QUIC + postcard. The canonical bytes that get
//! signed are defined here ([`record_signing_bytes`] / [`unpublish_signing_bytes`]); the actual
//! Ed25519 signing/verification lives in `keyp-identity`. See spec §5.1.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_big_array::BigArray;

/// Discovery protocol version. Bump on any incompatible change below.
pub const DISCOVERY_VERSION: u16 = 1;

/// The directory entry a sender publishes. Signed as `postcard(Record)` by the sender's key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub id_fingerprint: [u8; 32],
    pub session_id: [u8; 16],
    /// `host:port` of the relay the sender is reachable through.
    pub relay_addr: String,
    /// Unix seconds — anti-replay freshness.
    pub issued_at: u64,
    /// Unix seconds — the server rejects (never clamps, which would void the signature) a record
    /// whose expiry is already past or beyond its max TTL.
    pub expires_at: u64,
}

/// A `Record` plus the verifying key and signature needed to authenticate it (spec §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRecord {
    pub record: Record,
    /// Raw Ed25519 verifying key; must hash (via `fingerprint_from_ed25519_key`) to
    /// `record.id_fingerprint`.
    pub signing_key: [u8; 32],
    #[serde(with = "BigArray")]
    pub sig: [u8; 64],
}

/// Client → discovery server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoveryRequest {
    Publish {
        record: SignedRecord,
    },
    Resolve {
        id_fingerprint: [u8; 32],
        session_id: [u8; 16],
    },
    Unpublish {
        id_fingerprint: [u8; 32],
        session_id: [u8; 16],
        #[serde(with = "BigArray")]
        sig: [u8; 64],
    },
}

/// Discovery server → client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoveryResponse {
    PublishOk,
    Resolved { record: SignedRecord },
    NotFound,
    Error { message: String },
}

pub fn encode_request(req: &DiscoveryRequest) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(req)?)
}
pub fn decode_request(bytes: &[u8]) -> Result<DiscoveryRequest> {
    Ok(postcard::from_bytes(bytes)?)
}
pub fn encode_response(resp: &DiscoveryResponse) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(resp)?)
}
pub fn decode_response(bytes: &[u8]) -> Result<DiscoveryResponse> {
    Ok(postcard::from_bytes(bytes)?)
}

/// Canonical bytes a sender signs to authenticate a `Record` (and the server verifies).
pub fn record_signing_bytes(record: &Record) -> Vec<u8> {
    postcard::to_allocvec(record).expect("Record always encodes")
}

/// Canonical bytes signed to authorize an `Unpublish` for a given key.
pub fn unpublish_signing_bytes(id_fingerprint: &[u8; 32], session_id: &[u8; 16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(48);
    bytes.extend_from_slice(id_fingerprint);
    bytes.extend_from_slice(session_id);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_record() -> SignedRecord {
        SignedRecord {
            record: Record {
                id_fingerprint: [5u8; 32],
                session_id: [6u8; 16],
                relay_addr: "relay.example.com:7824".to_string(),
                issued_at: 1_000,
                expires_at: 1_600,
            },
            signing_key: [7u8; 32],
            sig: [8u8; 64],
        }
    }

    #[test]
    fn publish_request_round_trips() {
        let req = DiscoveryRequest::Publish {
            record: signed_record(),
        };
        assert_eq!(decode_request(&encode_request(&req).unwrap()).unwrap(), req);
    }

    #[test]
    fn resolve_request_round_trips() {
        let req = DiscoveryRequest::Resolve {
            id_fingerprint: [1u8; 32],
            session_id: [2u8; 16],
        };
        assert_eq!(decode_request(&encode_request(&req).unwrap()).unwrap(), req);
    }

    #[test]
    fn resolved_response_round_trips() {
        let resp = DiscoveryResponse::Resolved {
            record: signed_record(),
        };
        assert_eq!(
            decode_response(&encode_response(&resp).unwrap()).unwrap(),
            resp
        );
    }

    #[test]
    fn notfound_response_round_trips() {
        let resp = DiscoveryResponse::NotFound;
        assert_eq!(
            decode_response(&encode_response(&resp).unwrap()).unwrap(),
            resp
        );
    }

    #[test]
    fn unpublish_request_round_trips() {
        let req = DiscoveryRequest::Unpublish {
            id_fingerprint: [1u8; 32],
            session_id: [2u8; 16],
            sig: [3u8; 64],
        };
        assert_eq!(decode_request(&encode_request(&req).unwrap()).unwrap(), req);
    }

    #[test]
    fn decoding_garbage_request_fails() {
        assert!(decode_request(&[0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn signing_bytes_helpers_are_well_formed() {
        let r = signed_record().record;
        assert_eq!(record_signing_bytes(&r), record_signing_bytes(&r)); // deterministic
        assert_eq!(unpublish_signing_bytes(&[1u8; 32], &[2u8; 16]).len(), 48);
    }
}
