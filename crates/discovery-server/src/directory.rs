//! Discovery directory: stores signed records keyed by (id_fingerprint, session_id), validates
//! publishes (signature + identity binding + freshness + TTL bound), resolves, and unpublishes.
//! Time is injected as `now_unix` (seconds) so the logic is unit-testable.

use std::collections::HashMap;
use std::net::IpAddr;

use keyp_wire::discovery::{
    record_signing_bytes, unpublish_signing_bytes, DiscoveryRequest, DiscoveryResponse,
    SignedRecord,
};
use keyp_wire::net::prefix;

use crate::limits::{RateLimiter, MAX_KEYS, PUBLISH_PER_MIN};

pub const MAX_RECORDS: usize = 50_000;
pub const MAX_PER_IDENTITY: usize = 10;
/// Ten-minute records plus the allowed clock skew.
pub const MAX_TTL_SECS: u64 = 600 + FRESHNESS_SECS;
pub const FRESHNESS_SECS: u64 = 60;
/// Longest accepted `relay_addr` (a DNS name plus port).
const MAX_RELAY_ADDR_BYTES: usize = 255;

type Key = ([u8; 32], [u8; 16]);

#[derive(Debug)]
pub struct Directory {
    records: HashMap<Key, SignedRecord>,
    max_records: usize,
    max_per_identity: usize,
    max_ttl: u64,
    freshness: u64,
    publish_limit: RateLimiter,
}

impl Default for Directory {
    fn default() -> Self {
        Self {
            records: HashMap::new(),
            max_records: MAX_RECORDS,
            max_per_identity: MAX_PER_IDENTITY,
            max_ttl: MAX_TTL_SECS,
            freshness: FRESHNESS_SECS,
            publish_limit: RateLimiter::new(PUBLISH_PER_MIN, MAX_KEYS),
        }
    }
}

impl Directory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Like [`Directory::handle`], but Publish is first charged to the sender's network budget.
    pub fn handle_from(
        &mut self,
        request: DiscoveryRequest,
        now_unix: u64,
        remote_ip: IpAddr,
    ) -> DiscoveryResponse {
        if matches!(request, DiscoveryRequest::Publish { .. })
            && !self.publish_limit.check(prefix(remote_ip), now_unix)
        {
            return error("rate limited");
        }
        self.handle(request, now_unix)
    }

    pub fn handle(&mut self, request: DiscoveryRequest, now_unix: u64) -> DiscoveryResponse {
        match request {
            DiscoveryRequest::Publish { record } => self.publish(record, now_unix),
            DiscoveryRequest::Resolve {
                id_fingerprint,
                session_id,
            } => self.resolve(id_fingerprint, session_id, now_unix),
            DiscoveryRequest::Unpublish {
                id_fingerprint,
                session_id,
                sig,
            } => self.unpublish(id_fingerprint, session_id, sig),
        }
    }

    fn publish(&mut self, signed: SignedRecord, now_unix: u64) -> DiscoveryResponse {
        let record = &signed.record;
        if !valid_relay_addr(&record.relay_addr) {
            return error("relay_addr must be host:port (at most 255 bytes)");
        }
        if !keyp_identity::verify_signature(
            &signed.signing_key,
            &record_signing_bytes(record),
            &signed.sig,
        ) {
            return error("invalid signature");
        }
        if keyp_identity::fingerprint_from_ed25519_key(&signed.signing_key) != record.id_fingerprint
        {
            return error("signing key does not match id_fingerprint");
        }
        if now_unix.abs_diff(record.issued_at) > self.freshness {
            return error("issued_at outside the freshness window");
        }
        if record.expires_at <= now_unix || record.expires_at > now_unix + self.max_ttl {
            return error("expires_at out of range");
        }

        let key = (record.id_fingerprint, record.session_id);
        let is_new = !self.records.contains_key(&key);
        if is_new {
            if self.records.len() >= self.max_records {
                return error("directory full");
            }
            let per_identity = self
                .records
                .keys()
                .filter(|(fp, _)| *fp == record.id_fingerprint)
                .count();
            if per_identity >= self.max_per_identity {
                return error("too many records for this identity");
            }
        }
        self.records.insert(key, signed);
        DiscoveryResponse::PublishOk
    }

    fn resolve(
        &mut self,
        id_fingerprint: [u8; 32],
        session_id: [u8; 16],
        now_unix: u64,
    ) -> DiscoveryResponse {
        match self.records.get(&(id_fingerprint, session_id)) {
            Some(signed) if signed.record.expires_at > now_unix => DiscoveryResponse::Resolved {
                record: signed.clone(),
            },
            _ => DiscoveryResponse::NotFound,
        }
    }

    fn unpublish(
        &mut self,
        id_fingerprint: [u8; 32],
        session_id: [u8; 16],
        sig: [u8; 64],
    ) -> DiscoveryResponse {
        let key = (id_fingerprint, session_id);
        let Some(signed) = self.records.get(&key) else {
            return DiscoveryResponse::NotFound;
        };
        if keyp_identity::verify_signature(
            &signed.signing_key,
            &unpublish_signing_bytes(&id_fingerprint, &session_id),
            &sig,
        ) {
            self.records.remove(&key);
            DiscoveryResponse::PublishOk
        } else {
            error("invalid unpublish signature")
        }
    }

    /// Drop expired records (call periodically and before resolves).
    pub fn evict_expired(&mut self, now_unix: u64) {
        self.records.retain(|_, s| s.record.expires_at > now_unix);
    }

    #[cfg(test)]
    pub fn record_count(&self) -> usize {
        self.records.len()
    }
}

fn error(message: &str) -> DiscoveryResponse {
    DiscoveryResponse::Error {
        message: message.to_string(),
    }
}

/// A plain `host:port` shape check (numeric port 1-65535, no whitespace or URL syntax).
fn valid_relay_addr(s: &str) -> bool {
    if s.len() > MAX_RELAY_ADDR_BYTES
        || s.contains(|c: char| c.is_whitespace() || "/?#@".contains(c))
    {
        return false;
    }
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyp_identity::Identity;
    use keyp_wire::discovery::Record;

    fn signed(
        id: &Identity,
        session_id: [u8; 16],
        issued_at: u64,
        expires_at: u64,
    ) -> SignedRecord {
        let record = Record {
            id_fingerprint: id.id_fingerprint(),
            session_id,
            relay_addr: "relay.example.com:7824".to_string(),
            issued_at,
            expires_at,
        };
        let sig = id.sign(&record_signing_bytes(&record)).unwrap();
        SignedRecord {
            record,
            signing_key: id.verifying_key(),
            sig,
        }
    }

    fn signed_with_addr(id: &Identity, relay_addr: &str) -> SignedRecord {
        let mut rec = signed(id, [1u8; 16], 1_000, 1_300);
        rec.record.relay_addr = relay_addr.to_string();
        rec.sig = id.sign(&record_signing_bytes(&rec.record)).unwrap();
        rec
    }

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn relay_addr_too_long_rejected() {
        let mut d = Directory::new();
        let id = Identity::generate().unwrap();
        let ok = format!("{}:1", "a".repeat(253));
        let long = format!("{}:1", "a".repeat(254));
        assert_eq!(ok.len(), 255);
        assert_eq!(long.len(), 256);
        assert_eq!(
            d.handle(
                DiscoveryRequest::Publish {
                    record: signed_with_addr(&id, &ok)
                },
                1_000
            ),
            DiscoveryResponse::PublishOk
        );
        assert!(matches!(
            d.handle(
                DiscoveryRequest::Publish {
                    record: signed_with_addr(&id, &long)
                },
                1_000
            ),
            DiscoveryResponse::Error { .. }
        ));
    }

    #[test]
    fn relay_addr_not_host_port_rejected() {
        let mut d = Directory::new();
        let id = Identity::generate().unwrap();
        for bad in [
            "nocolon", "x:0", "x:y", ":1", "a b:1", "x:70000", "h:1/p", "",
        ] {
            assert!(
                matches!(
                    d.handle(
                        DiscoveryRequest::Publish {
                            record: signed_with_addr(&id, bad)
                        },
                        1_000
                    ),
                    DiscoveryResponse::Error { .. }
                ),
                "{bad}"
            );
        }
        for good in ["relay.example.com:7824", "1.2.3.4:1", "[::1]:7000"] {
            assert_eq!(
                d.handle(
                    DiscoveryRequest::Publish {
                        record: signed_with_addr(&id, good)
                    },
                    1_000
                ),
                DiscoveryResponse::PublishOk,
                "{good}"
            );
        }
    }

    #[test]
    fn rate_limited_returns_clear_error() {
        let mut d = Directory::new();
        let id = Identity::generate().unwrap();
        let publish = |d: &mut Directory, from: &str, now: u64| {
            d.handle_from(
                DiscoveryRequest::Publish {
                    record: signed(&id, [1u8; 16], now, now + 300),
                },
                now,
                ip(from),
            )
        };
        for _ in 0..30 {
            assert_eq!(
                publish(&mut d, "203.0.113.1", 1_000),
                DiscoveryResponse::PublishOk
            );
        }
        assert_eq!(
            publish(&mut d, "203.0.113.77", 1_000),
            DiscoveryResponse::Error {
                message: "rate limited".to_string()
            }
        );
        assert_eq!(
            publish(&mut d, "203.0.114.1", 1_000),
            DiscoveryResponse::PublishOk
        );
        assert_eq!(
            publish(&mut d, "203.0.113.1", 1_060),
            DiscoveryResponse::PublishOk
        );
    }

    #[test]
    fn resolve_is_not_rate_limited() {
        let mut d = Directory::new();
        for _ in 0..100 {
            assert_eq!(
                d.handle_from(
                    DiscoveryRequest::Resolve {
                        id_fingerprint: [9u8; 32],
                        session_id: [9u8; 16]
                    },
                    0,
                    ip("203.0.113.1")
                ),
                DiscoveryResponse::NotFound
            );
        }
    }

    #[test]
    fn publish_then_resolve_returns_the_record() {
        let mut d = Directory::new();
        let id = Identity::generate().unwrap();
        let rec = signed(&id, [1u8; 16], 1_000, 1_300);
        assert_eq!(
            d.handle(
                DiscoveryRequest::Publish {
                    record: rec.clone()
                },
                1_000
            ),
            DiscoveryResponse::PublishOk
        );
        assert_eq!(
            d.handle(
                DiscoveryRequest::Resolve {
                    id_fingerprint: id.id_fingerprint(),
                    session_id: [1u8; 16]
                },
                1_010
            ),
            DiscoveryResponse::Resolved { record: rec }
        );
    }

    #[test]
    fn resolve_unknown_is_not_found() {
        let mut d = Directory::new();
        assert_eq!(
            d.handle(
                DiscoveryRequest::Resolve {
                    id_fingerprint: [9u8; 32],
                    session_id: [9u8; 16]
                },
                0
            ),
            DiscoveryResponse::NotFound
        );
    }

    #[test]
    fn rejects_a_tampered_signature() {
        let mut d = Directory::new();
        let id = Identity::generate().unwrap();
        let mut rec = signed(&id, [1u8; 16], 1_000, 1_300);
        rec.sig[0] ^= 0xff;
        assert!(matches!(
            d.handle(DiscoveryRequest::Publish { record: rec }, 1_000),
            DiscoveryResponse::Error { .. }
        ));
    }

    #[test]
    fn rejects_a_mismatched_fingerprint() {
        let mut d = Directory::new();
        let id = Identity::generate().unwrap();
        let mut rec = signed(&id, [1u8; 16], 1_000, 1_300);
        rec.record.id_fingerprint = [0u8; 32];
        assert!(matches!(
            d.handle(DiscoveryRequest::Publish { record: rec }, 1_000),
            DiscoveryResponse::Error { .. }
        ));
    }

    #[test]
    fn rejects_stale_issued_at_and_overlong_ttl() {
        let mut d = Directory::new();
        let id = Identity::generate().unwrap();
        let r1 = signed(&id, [1u8; 16], 0, 300);
        assert!(matches!(
            d.handle(DiscoveryRequest::Publish { record: r1 }, 10_000),
            DiscoveryResponse::Error { .. }
        ));
        let r2 = signed(&id, [2u8; 16], 1_000, 1_000 + MAX_TTL_SECS + 1);
        assert!(matches!(
            d.handle(DiscoveryRequest::Publish { record: r2 }, 1_000),
            DiscoveryResponse::Error { .. }
        ));
    }

    /// Keys live 10 minutes, also when the sender's clock runs a little ahead of ours.
    #[test]
    fn accepts_a_ten_minute_record_from_a_fast_clock() {
        let mut d = Directory::new();
        let id = Identity::generate().unwrap();
        let record = signed(&id, [3u8; 16], 1_030, 1_630);
        assert_eq!(
            d.handle(DiscoveryRequest::Publish { record }, 1_000),
            DiscoveryResponse::PublishOk
        );
    }

    #[test]
    fn expired_record_resolves_to_not_found() {
        let mut d = Directory::new();
        let id = Identity::generate().unwrap();
        let rec = signed(&id, [1u8; 16], 1_000, 1_100);
        d.handle(DiscoveryRequest::Publish { record: rec }, 1_000);
        assert_eq!(
            d.handle(
                DiscoveryRequest::Resolve {
                    id_fingerprint: id.id_fingerprint(),
                    session_id: [1u8; 16]
                },
                2_000
            ),
            DiscoveryResponse::NotFound
        );
    }

    #[test]
    fn unpublish_removes_a_record() {
        let mut d = Directory::new();
        let id = Identity::generate().unwrap();
        let rec = signed(&id, [1u8; 16], 1_000, 1_300);
        d.handle(DiscoveryRequest::Publish { record: rec }, 1_000);
        let sig = id
            .sign(&unpublish_signing_bytes(&id.id_fingerprint(), &[1u8; 16]))
            .unwrap();
        assert_eq!(
            d.handle(
                DiscoveryRequest::Unpublish {
                    id_fingerprint: id.id_fingerprint(),
                    session_id: [1u8; 16],
                    sig
                },
                1_010
            ),
            DiscoveryResponse::PublishOk
        );
        assert_eq!(d.record_count(), 0);
    }
}
