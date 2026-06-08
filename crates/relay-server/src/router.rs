//! Relay routing core: pairs two peers per session and forwards datagrams between them.
//! Time is injected (`now: Instant`) so the logic is unit-testable without real UDP or clocks.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use keyp_wire::relay::{RelayFrame, Role};

/// Maximum number of concurrent sessions before new ones are refused (DoS bound).
pub const MAX_SESSIONS: usize = 10_000;
/// A session is evicted once both slots have been silent for this long.
pub const SLOT_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy)]
struct Slot {
    addr: SocketAddr,
    last_seen: Instant,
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
            RelayFrame::Register(body) => {
                self.register(body.session_id, body.role, src, now);
                // Tell the peer the address we observed it from (server-reflexive candidate).
                let bytes = RelayFrame::Reflexive {
                    observed: src.into(),
                }
                .encode()
                .expect("Reflexive frame always encodes");
                Action::Forward { to: src, bytes }
            }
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
            // A peer never sends us a Reflexive frame; ignore it.
            RelayFrame::Reflexive { .. } => Action::Drop,
        }
    }

    fn register(&mut self, session_id: [u8; 16], role: Role, src: SocketAddr, now: Instant) {
        if !self.sessions.contains_key(&session_id) && self.sessions.len() >= self.max_sessions {
            return;
        }
        let session = self.sessions.entry(session_id).or_default();
        let slot = Slot {
            addr: src,
            last_seen: now,
        };
        match role {
            Role::A => session.a = Some(slot),
            Role::B => session.b = Some(slot),
        }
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
    use keyp_wire::relay::{RegisterBody, RELAY_VERSION};

    fn addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }
    fn reg(sid: [u8; 16], role: Role) -> Vec<u8> {
        RelayFrame::Register(RegisterBody {
            version: RELAY_VERSION,
            session_id: sid,
            role,
        })
        .encode()
        .unwrap()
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
        // register both peers (each register now returns a reflexive report; ignore it here)
        r.handle(a, &reg(sid, Role::A), now);
        r.handle(b, &reg(sid, Role::B), now);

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
        r.handle(a, &reg(sid, Role::A), now);
        r.handle(b, &reg(sid, Role::B), now);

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
        r.handle(addr(1), &reg(sid, Role::A), now);
        assert_eq!(r.handle(addr(1), &signal(sid, b"x"), now), Action::Drop);
    }

    #[test]
    fn register_returns_a_reflexive_report_to_the_registrant() {
        let mut r = Relay::new();
        let sid = [1u8; 16];
        let me = addr(40000);
        let action = r.handle(me, &reg(sid, Role::A), Instant::now());
        match action {
            Action::Forward { to, bytes } => {
                assert_eq!(to, me, "reflexive report goes back to the registrant");
                match RelayFrame::decode(&bytes).unwrap() {
                    RelayFrame::Reflexive { observed } => {
                        assert_eq!(std::net::SocketAddr::from(observed), me);
                    }
                    other => panic!("expected a Reflexive frame, got {other:?}"),
                }
            }
            Action::Drop => panic!("register should now return a reflexive report"),
        }
    }

    #[test]
    fn drops_data_when_the_other_peer_is_missing() {
        let mut r = Relay::new();
        let sid = [2u8; 16];
        let now = Instant::now();
        r.handle(addr(1), &reg(sid, Role::A), now);
        assert_eq!(r.handle(addr(1), &data(sid, b"x"), now), Action::Drop);
    }

    #[test]
    fn re_registering_a_role_updates_its_address() {
        let mut r = Relay::new();
        let sid = [3u8; 16];
        let now = Instant::now();
        let (a1, a2, b) = (addr(1), addr(9), addr(2));
        r.handle(a1, &reg(sid, Role::A), now);
        r.handle(b, &reg(sid, Role::B), now);
        r.handle(a2, &reg(sid, Role::A), now);
        match r.handle(b, &data(sid, b"x"), now) {
            Action::Forward { to, .. } => assert_eq!(to, a2),
            Action::Drop => panic!("expected forward to the rebound address"),
        }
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
        r.handle(addr(1), &reg([1u8; 16], Role::A), now);
        r.handle(addr(1), &reg([2u8; 16], Role::A), now);
        assert_eq!(r.session_count(), 2);
        r.handle(addr(1), &reg([3u8; 16], Role::A), now);
        assert_eq!(r.session_count(), 2);
        r.handle(addr(2), &reg([1u8; 16], Role::B), now);
        assert_eq!(r.session_count(), 2);
    }

    #[test]
    fn evicts_stale_sessions() {
        let mut r = Relay::new();
        let t0 = Instant::now();
        r.handle(addr(1), &reg([4u8; 16], Role::A), t0);
        assert_eq!(r.session_count(), 1);
        r.evict_stale(t0 + Duration::from_secs(31), SLOT_TTL);
        assert_eq!(r.session_count(), 0);
    }
}
