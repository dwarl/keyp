//! Relay routing core: pairs two peers per session and forwards datagrams between them.
//! Time is injected (`now: Instant`) so the logic is unit-testable without real UDP or clocks.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use keyp_wire::relay::{RegisterAckBody, RegisterBody, RelayFrame, Role, RELAY_VERSION};

/// Maximum number of concurrent sessions before new ones are refused (DoS bound).
pub const MAX_SESSIONS: usize = 10_000;
/// A session is evicted once both slots have been silent for this long.
pub const SLOT_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy)]
struct Slot {
    addr: SocketAddr,
    last_seen: Instant,
    /// Capability token proving slot ownership on re-registration.
    token: [u8; 16],
}

/// A fresh random slot token. RNG failure refuses the registration rather than panicking.
fn new_token() -> Result<[u8; 16], getrandom::Error> {
    let mut t = [0u8; 16];
    getrandom::getrandom(&mut t)?;
    Ok(t)
}

#[derive(Debug, Default)]
struct Session {
    a: Option<Slot>,
    b: Option<Slot>,
}

/// In-memory relay routing table.
#[derive(Debug)]
pub struct Relay {
    sessions: HashMap<[u8; 16], Session>,
    max_sessions: usize,
}

impl Default for Relay {
    fn default() -> Self {
        Self::with_max_sessions(MAX_SESSIONS)
    }
}

/// What the I/O loop should do with a processed datagram.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Forward `bytes` to peer `to`.
    Forward { to: SocketAddr, bytes: Vec<u8> },
    /// Nothing to send.
    Drop,
}

impl Relay {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_sessions(max_sessions: usize) -> Self {
        Self {
            sessions: HashMap::new(),
            max_sessions,
        }
    }

    /// Process one received datagram from `src`. Registrations update the table; data frames are
    /// forwarded verbatim to the other peer in the session (or dropped if it is absent).
    pub fn handle(&mut self, src: SocketAddr, datagram: &[u8], now: Instant) -> Action {
        let frame = match RelayFrame::decode(datagram) {
            Ok(f) => f,
            Err(_) => return Action::Drop,
        };
        match frame {
            RelayFrame::Register(body) => self.register(body, src, now),
            RelayFrame::Data { session_id, .. } => match self.other_peer(&session_id, src) {
                Some(to) => Action::Forward {
                    to,
                    bytes: datagram.to_vec(),
                },
                None => Action::Drop,
            },
            RelayFrame::Signal { session_id, .. } => match self.other_peer(&session_id, src) {
                Some(to) => Action::Forward {
                    to,
                    bytes: datagram.to_vec(),
                },
                None => Action::Drop,
            },
            // A peer never sends us a RegisterAck frame; ignore it.
            RelayFrame::RegisterAck(_) => Action::Drop,
        }
    }

    /// Process a Register: mint a token for a free slot, refresh/rebind an occupied one when the
    /// caller proves ownership (token, or same address for a lost-ack retry), refuse otherwise.
    fn register(&mut self, body: RegisterBody, src: SocketAddr, now: Instant) -> Action {
        if body.version != RELAY_VERSION {
            return Action::Drop;
        }
        if !self.sessions.contains_key(&body.session_id) && self.sessions.len() >= self.max_sessions
        {
            return Action::Drop;
        }
        let session = self.sessions.entry(body.session_id).or_default();
        let slot = match body.role {
            Role::A => &mut session.a,
            Role::B => &mut session.b,
        };
        let token = match (slot.as_ref(), body.token) {
            // Free slot: first claim (or a re-claim after a server restart) — mint fresh.
            (None, _) => match new_token() {
                Ok(t) => t,
                Err(_) => return Action::Drop,
            },
            // Occupied: the caller proves ownership with the token (NAT rebind allowed) …
            (Some(s), Some(t)) if s.token == t => t,
            // … or is at the slot's own address (lost-ack retry, possibly with a stale token
            // from before a server restart): re-ack the stored token so the client resyncs.
            (Some(s), _) if s.addr == src => s.token,
            // Anyone else: an observer who learned the session id. Refuse silently.
            _ => return Action::Drop,
        };
        *slot = Some(Slot {
            addr: src,
            last_seen: now,
            token,
        });
        let bytes = RelayFrame::RegisterAck(RegisterAckBody {
            token,
            observed: src.into(),
        })
        .encode()
        .expect("RegisterAck frame always encodes");
        Action::Forward { to: src, bytes }
    }

    /// The address of the slot opposite to `src` in this session, if both slots are present and
    /// `src` is one of them.
    fn other_peer(&self, session_id: &[u8; 16], src: SocketAddr) -> Option<SocketAddr> {
        let session = self.sessions.get(session_id)?;
        let a = session.a?.addr;
        let b = session.b?.addr;
        if a == src {
            Some(b)
        } else if b == src {
            Some(a)
        } else {
            None
        }
    }

    /// Drop sessions whose slots have all been silent for at least `ttl`.
    pub fn evict_stale(&mut self, now: Instant, ttl: Duration) {
        let fresh =
            |slot: &Option<Slot>| slot.is_some_and(|s| now.duration_since(s.last_seen) < ttl);
        self.sessions.retain(|_, s| fresh(&s.a) || fresh(&s.b));
    }

    /// Number of live sessions (for tests/metrics).
    #[allow(dead_code)]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }
    fn reg(sid: [u8; 16], role: Role, token: Option<[u8; 16]>) -> Vec<u8> {
        RelayFrame::Register(RegisterBody {
            version: RELAY_VERSION,
            session_id: sid,
            role,
            token,
        })
        .encode()
        .unwrap()
    }
    fn ack_token(action: &Action) -> [u8; 16] {
        match action {
            Action::Forward { bytes, .. } => match RelayFrame::decode(bytes).unwrap() {
                RelayFrame::RegisterAck(ack) => ack.token,
                other => panic!("expected RegisterAck, got {other:?}"),
            },
            Action::Drop => panic!("expected an ack, got Drop"),
        }
    }
    fn data(sid: [u8; 16], payload: &[u8]) -> Vec<u8> {
        RelayFrame::Data {
            session_id: sid,
            payload: payload.to_vec(),
        }
        .encode()
        .unwrap()
    }
    fn signal(sid: [u8; 16], payload: &[u8]) -> Vec<u8> {
        RelayFrame::Signal {
            session_id: sid,
            payload: payload.to_vec(),
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn forwards_data_between_two_registered_peers() {
        let mut r = Relay::new();
        let sid = [1u8; 16];
        let now = Instant::now();
        let (a, b) = (addr(1111), addr(2222));
        // register both peers (each register returns an ack; ignore it here)
        r.handle(a, &reg(sid, Role::A, None), now);
        r.handle(b, &reg(sid, Role::B, None), now);

        let payload = b"hello";
        assert_eq!(
            r.handle(a, &data(sid, payload), now),
            Action::Forward {
                to: b,
                bytes: data(sid, payload)
            }
        );
        match r.handle(b, &data(sid, payload), now) {
            Action::Forward { to, .. } => assert_eq!(to, a),
            Action::Drop => panic!("expected forward"),
        }
    }

    #[test]
    fn forwards_signal_to_the_other_peer() {
        let mut r = Relay::new();
        let sid = [5u8; 16];
        let now = Instant::now();
        let (a, b) = (addr(1111), addr(2222));
        r.handle(a, &reg(sid, Role::A, None), now);
        r.handle(b, &reg(sid, Role::B, None), now);

        let payload = b"candidates";
        match r.handle(a, &signal(sid, payload), now) {
            Action::Forward { to, bytes } => {
                assert_eq!(to, b);
                assert_eq!(bytes, signal(sid, payload));
            }
            Action::Drop => panic!("expected the signal to be forwarded to peer B"),
        }
    }

    #[test]
    fn drops_signal_when_the_other_peer_is_missing() {
        let mut r = Relay::new();
        let sid = [6u8; 16];
        let now = Instant::now();
        r.handle(addr(1), &reg(sid, Role::A, None), now);
        assert_eq!(r.handle(addr(1), &signal(sid, b"x"), now), Action::Drop);
    }

    #[test]
    fn register_acks_with_token_and_observed_address() {
        let mut r = Relay::new();
        let sid = [1u8; 16];
        let me = addr(40000);
        let action = r.handle(me, &reg(sid, Role::A, None), Instant::now());
        match action {
            Action::Forward { to, bytes } => {
                assert_eq!(to, me, "the ack goes back to the registrant");
                match RelayFrame::decode(&bytes).unwrap() {
                    RelayFrame::RegisterAck(ack) => {
                        assert_eq!(std::net::SocketAddr::from(ack.observed), me);
                    }
                    other => panic!("expected a RegisterAck frame, got {other:?}"),
                }
            }
            Action::Drop => panic!("register should return an ack"),
        }
    }

    #[test]
    fn drops_data_when_the_other_peer_is_missing() {
        let mut r = Relay::new();
        let sid = [2u8; 16];
        let now = Instant::now();
        r.handle(addr(1), &reg(sid, Role::A, None), now);
        assert_eq!(r.handle(addr(1), &data(sid, b"x"), now), Action::Drop);
    }

    #[test]
    fn rebind_with_the_token_updates_the_address() {
        let mut r = Relay::new();
        let sid = [3u8; 16];
        let now = Instant::now();
        let (a1, a2, b) = (addr(1), addr(9), addr(2));
        let token = ack_token(&r.handle(a1, &reg(sid, Role::A, None), now));
        r.handle(b, &reg(sid, Role::B, None), now);
        let rebind_ack = r.handle(a2, &reg(sid, Role::A, Some(token)), now);
        assert_eq!(
            ack_token(&rebind_ack),
            token,
            "rebind must re-ack the same token"
        );
        match r.handle(b, &data(sid, b"x"), now) {
            Action::Forward { to, .. } => assert_eq!(to, a2),
            Action::Drop => panic!("expected forward to the rebound address"),
        }
    }

    #[test]
    fn slot_theft_without_the_token_is_refused() {
        let mut r = Relay::new();
        let sid = [8u8; 16];
        let now = Instant::now();
        let (owner, thief, b) = (addr(1), addr(666), addr(2));
        ack_token(&r.handle(owner, &reg(sid, Role::A, None), now));
        r.handle(b, &reg(sid, Role::B, None), now);
        // No token at all, and a wrong token: both silently refused.
        assert_eq!(r.handle(thief, &reg(sid, Role::A, None), now), Action::Drop);
        assert_eq!(
            r.handle(thief, &reg(sid, Role::A, Some([0u8; 16])), now),
            Action::Drop
        );
        // The slot still belongs to the owner.
        match r.handle(b, &data(sid, b"x"), now) {
            Action::Forward { to, .. } => assert_eq!(to, owner),
            Action::Drop => panic!("expected forward to the owner"),
        }
    }

    #[test]
    fn same_address_with_a_stale_token_resyncs_to_the_stored_token() {
        let mut r = Relay::new();
        let sid = [8u8; 16];
        let now = Instant::now();
        let me = addr(1);
        let current = ack_token(&r.handle(me, &reg(sid, Role::A, None), now));
        // A stale token (e.g. minted before a server restart whose recovery ack was lost) from
        // the slot's own address must re-ack the stored token instead of wedging the slot.
        let resync = ack_token(&r.handle(me, &reg(sid, Role::A, Some([0xAAu8; 16])), now));
        assert_eq!(resync, current);
    }

    #[test]
    fn same_address_retry_without_token_is_re_acked_with_the_same_token() {
        let mut r = Relay::new();
        let sid = [9u8; 16];
        let now = Instant::now();
        let me = addr(7);
        let first = ack_token(&r.handle(me, &reg(sid, Role::A, None), now));
        let second = ack_token(&r.handle(me, &reg(sid, Role::A, None), now));
        assert_eq!(first, second);
    }

    #[test]
    fn mismatched_version_is_dropped() {
        let mut r = Relay::new();
        let frame = RelayFrame::Register(RegisterBody {
            version: RELAY_VERSION - 1,
            session_id: [10u8; 16],
            role: Role::A,
            token: None,
        })
        .encode()
        .unwrap();
        assert_eq!(r.handle(addr(1), &frame, Instant::now()), Action::Drop);
        assert_eq!(r.session_count(), 0);
    }

    #[test]
    fn ignores_a_malformed_datagram() {
        let mut r = Relay::new();
        assert_eq!(
            r.handle(addr(1), &[0xff, 0x00], Instant::now()),
            Action::Drop
        );
    }

    #[test]
    fn refuses_new_sessions_when_full() {
        let mut r = Relay::with_max_sessions(2);
        let now = Instant::now();
        r.handle(addr(1), &reg([1u8; 16], Role::A, None), now);
        r.handle(addr(1), &reg([2u8; 16], Role::A, None), now);
        assert_eq!(r.session_count(), 2);
        r.handle(addr(1), &reg([3u8; 16], Role::A, None), now);
        assert_eq!(r.session_count(), 2);
        let ack = r.handle(addr(2), &reg([1u8; 16], Role::B, None), now);
        assert!(
            matches!(ack, Action::Forward { .. }),
            "existing sessions register fine at the cap"
        );
        assert_eq!(r.session_count(), 2);
    }

    #[test]
    fn evicts_stale_sessions() {
        let mut r = Relay::new();
        let t0 = Instant::now();
        r.handle(addr(1), &reg([4u8; 16], Role::A, None), t0);
        assert_eq!(r.session_count(), 1);
        r.evict_stale(t0 + Duration::from_secs(31), SLOT_TTL);
        assert_eq!(r.session_count(), 0);
    }
}
