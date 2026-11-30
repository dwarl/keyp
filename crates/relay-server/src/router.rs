//! Relay routing core: pairs two peers per session and forwards datagrams between them.
//! Time is injected (`now: Instant`, `unix_secs`) so the logic is unit-testable without real UDP
//! or clocks.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use keyp_wire::net::{prefix, Prefix};
use keyp_wire::relay::{
    peek_register_version, RegisterAckBody, RegisterBody, RelayFrame, Role, RELAY_VERSION,
};

/// Maximum number of concurrent sessions before new ones are refused (DoS bound).
pub const MAX_SESSIONS: usize = 10_000;
/// A session is evicted once both slots have been silent for this long.
pub const SLOT_TTL: Duration = Duration::from_secs(30);
/// Maximum live sessions created from one network prefix (IPv4 /24, IPv6 /64).
pub const MAX_SESSIONS_PER_PREFIX: usize = 64;
/// A session is dropped this long after creation, even while traffic flows.
pub const SESSION_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
/// Cookie epoch length; a cookie is accepted in its own epoch and the next one.
const EPOCH_SECS: u64 = 60;
/// Per-session ban list size; the oldest entry is dropped beyond it.
const MAX_BANS: usize = 8;

/// Event counts since the last `Relay::counters` call (no addresses).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    /// Slots claimed (a fresh token minted).
    pub registered: u64,
    /// Registers answered with a `Challenge` (no or stale cookie).
    pub challenged: u64,
    /// New sessions refused by the global or per-prefix cap.
    pub dropped_cap: u64,
    /// Slot B cleared by an `Evict` from slot A's owner.
    pub evicted: u64,
}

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

/// Constant-time equality for secrets (tokens, cookies).
fn ct_eq(a: &[u8; 16], b: &[u8; 16]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Debug)]
struct Session {
    a: Option<Slot>,
    b: Option<Slot>,
    created: Instant,
    /// Prefix of the source that created the session; charged against its per-prefix budget.
    prefix: Prefix,
    /// `ip:port`s evicted from slot B; they may not claim it again.
    bans: VecDeque<SocketAddr>,
}

/// In-memory relay routing table.
#[derive(Debug)]
pub struct Relay {
    sessions: HashMap<[u8; 16], Session>,
    /// Live sessions per creating prefix; kept in step with `sessions`.
    prefix_sessions: HashMap<Prefix, usize>,
    max_sessions: usize,
    /// Keys the return-routability cookies; a restart invalidates every cookie.
    secret: [u8; 32],
    counters: Counters,
}

impl Default for Relay {
    fn default() -> Self {
        Self::new()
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
    /// A relay with a random cookie secret and the default session cap.
    pub fn new() -> Self {
        let mut secret = [0u8; 32];
        getrandom::getrandom(&mut secret).expect("OS RNG unavailable for the relay secret");
        Self::with_secret(secret, MAX_SESSIONS)
    }

    pub fn with_secret(secret: [u8; 32], max_sessions: usize) -> Self {
        Self {
            sessions: HashMap::new(),
            prefix_sessions: HashMap::new(),
            max_sessions,
            secret,
            counters: Counters::default(),
        }
    }

    /// Counts since the previous call; reading resets them.
    pub fn counters(&mut self) -> Counters {
        std::mem::take(&mut self.counters)
    }

    /// Process one received datagram from `src`. Registrations update the table; data frames are
    /// forwarded verbatim to the other peer in the session (or dropped if it is absent).
    pub fn handle(
        &mut self,
        src: SocketAddr,
        datagram: &[u8],
        now: Instant,
        unix_secs: u64,
    ) -> Action {
        // Older clients send short, unpadded Registers that strict decoding rejects; tell them
        // the version instead, never with a reply larger than the request.
        if let Some(version) = peek_register_version(datagram) {
            if version != RELAY_VERSION {
                let bytes = encode(RelayFrame::VersionMismatch {
                    server_version: RELAY_VERSION,
                });
                if bytes.len() > datagram.len() {
                    return Action::Drop;
                }
                return Action::Forward { to: src, bytes };
            }
        }
        let frame = match RelayFrame::decode(datagram) {
            Ok(f) => f,
            Err(_) => return Action::Drop,
        };
        match frame {
            RelayFrame::Register(body) => self.register(body, src, now, unix_secs),
            RelayFrame::Data { session_id, .. } | RelayFrame::Signal { session_id, .. } => {
                match self.other_peer(&session_id, src, now) {
                    Some(to) => Action::Forward {
                        to,
                        bytes: datagram.to_vec(),
                    },
                    None => Action::Drop,
                }
            }
            RelayFrame::Evict { session_id, token } => {
                self.evict(&session_id, &token);
                Action::Drop
            }
            // Relay → peer frames; a peer never sends them to us.
            RelayFrame::RegisterAck(_)
            | RelayFrame::Challenge { .. }
            | RelayFrame::VersionMismatch { .. } => Action::Drop,
        }
    }

    /// Process a Register: without a valid cookie, challenge (no state). With one, mint a token
    /// for a free slot, refresh/rebind an occupied one when the caller proves ownership (token,
    /// or same address for a lost-ack retry), refuse otherwise.
    fn register(
        &mut self,
        body: RegisterBody,
        src: SocketAddr,
        now: Instant,
        unix_secs: u64,
    ) -> Action {
        let sid = body.session_id;
        let epoch = unix_secs / EPOCH_SECS;
        let cookie_ok = body.cookie.is_some_and(|c| {
            ct_eq(&c, &self.cookie(src, &sid, body.role, epoch))
                || (epoch > 0 && ct_eq(&c, &self.cookie(src, &sid, body.role, epoch - 1)))
        });
        if !cookie_ok {
            self.counters.challenged += 1;
            let cookie = self.cookie(src, &sid, body.role, epoch);
            return Action::Forward {
                to: src,
                bytes: encode(RelayFrame::Challenge {
                    session_id: sid,
                    cookie,
                }),
            };
        }

        match self.sessions.get(&sid) {
            Some(session) => {
                if body.role == Role::B && session.bans.contains(&src) {
                    return Action::Drop;
                }
            }
            None => {
                let p = prefix(src.ip());
                let prefix_full = self
                    .prefix_sessions
                    .get(&p)
                    .is_some_and(|&n| n >= MAX_SESSIONS_PER_PREFIX);
                if self.sessions.len() >= self.max_sessions || prefix_full {
                    self.counters.dropped_cap += 1;
                    return Action::Drop;
                }
                self.sessions.insert(
                    sid,
                    Session {
                        a: None,
                        b: None,
                        created: now,
                        prefix: p,
                        bans: VecDeque::new(),
                    },
                );
                *self.prefix_sessions.entry(p).or_default() += 1;
            }
        }

        let session = self.sessions.get_mut(&sid).expect("session exists");
        let slot = match body.role {
            Role::A => &mut session.a,
            Role::B => &mut session.b,
        };
        let token = match (slot.as_ref(), body.token) {
            // Free slot: first claim (or a re-claim after a server restart) — mint fresh.
            (None, _) => new_token().ok(),
            // Occupied: the caller proves ownership with the token (NAT rebind allowed) …
            (Some(s), Some(t)) if ct_eq(&s.token, &t) => Some(t),
            // … or is at the slot's own address (lost-ack retry, possibly with a stale token
            // from before a server restart): re-ack the stored token so the client resyncs.
            (Some(s), _) if s.addr == src => Some(s.token),
            // Anyone else: an observer who learned the session id. Refuse silently.
            _ => None,
        };
        let Some(token) = token else {
            if session.a.is_none() && session.b.is_none() {
                self.remove_session(&sid);
            }
            return Action::Drop;
        };
        if slot.is_none() {
            self.counters.registered += 1;
        }
        *slot = Some(Slot {
            addr: src,
            last_seen: now,
            token,
        });
        Action::Forward {
            to: src,
            bytes: encode(RelayFrame::RegisterAck(RegisterAckBody {
                token,
                observed: src.into(),
            })),
        }
    }

    /// Return-routability cookie: only a party receiving at `src` learns it.
    fn cookie(&self, src: SocketAddr, sid: &[u8; 16], role: Role, epoch: u64) -> [u8; 16] {
        let mut input = Vec::with_capacity(16 + 2 + 16 + 1 + 8);
        match src.ip() {
            IpAddr::V4(ip) => input.extend_from_slice(&ip.octets()),
            IpAddr::V6(ip) => input.extend_from_slice(&ip.octets()),
        }
        input.extend_from_slice(&src.port().to_be_bytes());
        input.extend_from_slice(sid);
        input.push(match role {
            Role::A => 0,
            Role::B => 1,
        });
        input.extend_from_slice(&epoch.to_be_bytes());
        let hash = blake3::keyed_hash(&self.secret, &input);
        hash.as_bytes()[..16].try_into().expect("16 bytes")
    }

    /// Slot A's owner frees slot B and bans B's `ip:port` for this session.
    fn evict(&mut self, sid: &[u8; 16], token: &[u8; 16]) {
        let Some(session) = self.sessions.get_mut(sid) else {
            return;
        };
        if !session.a.is_some_and(|a| ct_eq(&a.token, token)) {
            return;
        }
        if let Some(b) = session.b.take() {
            if session.bans.len() >= MAX_BANS {
                session.bans.pop_front();
            }
            session.bans.push_back(b.addr);
            self.counters.evicted += 1;
        }
    }

    /// The address of the slot opposite to `src` in this session, if both slots are present and
    /// `src` is one of them. Traffic from `src` keeps its slot alive.
    fn other_peer(
        &mut self,
        session_id: &[u8; 16],
        src: SocketAddr,
        now: Instant,
    ) -> Option<SocketAddr> {
        let session = self.sessions.get_mut(session_id)?;
        let (a, b) = (session.a.as_mut()?, session.b.as_mut()?);
        let (from, to) = if a.addr == src {
            (a, b.addr)
        } else if b.addr == src {
            (b, a.addr)
        } else {
            return None;
        };
        from.last_seen = now;
        Some(to)
    }

    fn remove_session(&mut self, sid: &[u8; 16]) {
        if let Some(session) = self.sessions.remove(sid) {
            release_prefix(&mut self.prefix_sessions, session.prefix);
        }
    }

    /// Drop sessions whose slots have all been silent for at least `ttl`, and sessions older
    /// than `SESSION_LIFETIME`.
    pub fn evict_stale(&mut self, now: Instant, ttl: Duration) {
        let fresh =
            |slot: &Option<Slot>| slot.is_some_and(|s| now.duration_since(s.last_seen) < ttl);
        let prefix_sessions = &mut self.prefix_sessions;
        self.sessions.retain(|_, s| {
            let keep =
                now.duration_since(s.created) < SESSION_LIFETIME && (fresh(&s.a) || fresh(&s.b));
            if !keep {
                release_prefix(prefix_sessions, s.prefix);
            }
            keep
        });
    }

    /// Number of live sessions (for tests/metrics).
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    #[cfg(test)]
    fn assert_prefix_counts_consistent(&self) {
        let mut expected: HashMap<Prefix, usize> = HashMap::new();
        for s in self.sessions.values() {
            *expected.entry(s.prefix).or_default() += 1;
        }
        assert_eq!(self.prefix_sessions, expected);
    }
}

fn release_prefix(counts: &mut HashMap<Prefix, usize>, p: Prefix) {
    if let Entry::Occupied(mut e) = counts.entry(p) {
        *e.get_mut() -= 1;
        if *e.get() == 0 {
            e.remove();
        }
    }
}

fn encode(frame: RelayFrame) -> Vec<u8> {
    frame.encode().expect("relay reply frames always encode")
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyp_wire::relay::MIN_REGISTER_LEN;

    const SECRET: [u8; 32] = [7u8; 32];
    /// The first second of a cookie epoch (a multiple of 60).
    const EPOCH_START: u64 = 1_800_000_000;
    /// A fixed unix time in the middle of an epoch.
    const UNIX: u64 = EPOCH_START + 30;

    fn relay() -> Relay {
        Relay::with_secret(SECRET, MAX_SESSIONS)
    }
    fn addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }
    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn reg_frame(
        sid: [u8; 16],
        role: Role,
        token: Option<[u8; 16]>,
        cookie: Option<[u8; 16]>,
    ) -> Vec<u8> {
        RelayFrame::Register(RegisterBody {
            version: RELAY_VERSION,
            session_id: sid,
            role,
            token,
            cookie,
        })
        .encode()
        .unwrap()
    }
    fn challenge_cookie(action: &Action) -> [u8; 16] {
        match action {
            Action::Forward { bytes, .. } => match RelayFrame::decode(bytes).unwrap() {
                RelayFrame::Challenge { cookie, .. } => cookie,
                other => panic!("expected Challenge, got {other:?}"),
            },
            Action::Drop => panic!("expected a Challenge, got Drop"),
        }
    }
    fn is_challenge(action: &Action) -> bool {
        matches!(action, Action::Forward { bytes, .. }
            if matches!(RelayFrame::decode(bytes), Ok(RelayFrame::Challenge { .. })))
    }
    /// The cookie the relay hands `src` for (`sid`, `role`) at `unix`.
    fn cookie_at(r: &mut Relay, src: SocketAddr, sid: [u8; 16], role: Role, unix: u64) -> [u8; 16] {
        challenge_cookie(&r.handle(src, &reg_frame(sid, role, None, None), Instant::now(), unix))
    }
    /// Full Register round trip (Challenge, then the cookie echo) at `UNIX`.
    fn register(
        r: &mut Relay,
        src: SocketAddr,
        sid: [u8; 16],
        role: Role,
        token: Option<[u8; 16]>,
        now: Instant,
    ) -> Action {
        let cookie = cookie_at(r, src, sid, role, UNIX);
        r.handle(src, &reg_frame(sid, role, token, Some(cookie)), now, UNIX)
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
    fn is_ack(action: &Action) -> bool {
        matches!(action, Action::Forward { bytes, .. }
            if matches!(RelayFrame::decode(bytes), Ok(RelayFrame::RegisterAck(_))))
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
    fn evict(sid: [u8; 16], token: [u8; 16]) -> Vec<u8> {
        RelayFrame::Evict {
            session_id: sid,
            token,
        }
        .encode()
        .unwrap()
    }
    fn forwards_to(
        r: &mut Relay,
        from: SocketAddr,
        sid: [u8; 16],
        now: Instant,
    ) -> Option<SocketAddr> {
        match r.handle(from, &data(sid, b"x"), now, UNIX) {
            Action::Forward { to, .. } => Some(to),
            Action::Drop => None,
        }
    }

    #[test]
    fn forwards_data_between_two_registered_peers() {
        let mut r = relay();
        let sid = [1u8; 16];
        let now = Instant::now();
        let (a, b) = (addr(1111), addr(2222));
        register(&mut r, a, sid, Role::A, None, now);
        register(&mut r, b, sid, Role::B, None, now);

        let payload = b"hello";
        assert_eq!(
            r.handle(a, &data(sid, payload), now, UNIX),
            Action::Forward {
                to: b,
                bytes: data(sid, payload)
            }
        );
        assert_eq!(forwards_to(&mut r, b, sid, now), Some(a));
    }

    #[test]
    fn forwards_signal_to_the_other_peer() {
        let mut r = relay();
        let sid = [5u8; 16];
        let now = Instant::now();
        let (a, b) = (addr(1111), addr(2222));
        register(&mut r, a, sid, Role::A, None, now);
        register(&mut r, b, sid, Role::B, None, now);

        let payload = b"candidates";
        match r.handle(a, &signal(sid, payload), now, UNIX) {
            Action::Forward { to, bytes } => {
                assert_eq!(to, b);
                assert_eq!(bytes, signal(sid, payload));
            }
            Action::Drop => panic!("expected the signal to be forwarded to peer B"),
        }
    }

    #[test]
    fn drops_signal_when_the_other_peer_is_missing() {
        let mut r = relay();
        let sid = [6u8; 16];
        let now = Instant::now();
        register(&mut r, addr(1), sid, Role::A, None, now);
        assert_eq!(
            r.handle(addr(1), &signal(sid, b"x"), now, UNIX),
            Action::Drop
        );
    }

    #[test]
    fn register_acks_with_token_and_observed_address() {
        let mut r = relay();
        let me = addr(40000);
        match register(&mut r, me, [1u8; 16], Role::A, None, Instant::now()) {
            Action::Forward { to, bytes } => {
                assert_eq!(to, me, "the ack goes back to the registrant");
                match RelayFrame::decode(&bytes).unwrap() {
                    RelayFrame::RegisterAck(ack) => {
                        assert_eq!(SocketAddr::from(ack.observed), me);
                    }
                    other => panic!("expected a RegisterAck frame, got {other:?}"),
                }
            }
            Action::Drop => panic!("register should return an ack"),
        }
    }

    #[test]
    fn drops_data_when_the_other_peer_is_missing() {
        let mut r = relay();
        let sid = [2u8; 16];
        let now = Instant::now();
        register(&mut r, addr(1), sid, Role::A, None, now);
        assert_eq!(forwards_to(&mut r, addr(1), sid, now), None);
    }

    #[test]
    fn rebind_with_the_token_updates_the_address() {
        let mut r = relay();
        let sid = [3u8; 16];
        let now = Instant::now();
        let (a1, a2, b) = (addr(1), addr(9), addr(2));
        let token = ack_token(&register(&mut r, a1, sid, Role::A, None, now));
        register(&mut r, b, sid, Role::B, None, now);
        let rebind_ack = register(&mut r, a2, sid, Role::A, Some(token), now);
        assert_eq!(
            ack_token(&rebind_ack),
            token,
            "rebind must re-ack the same token"
        );
        assert_eq!(forwards_to(&mut r, b, sid, now), Some(a2));
    }

    #[test]
    fn slot_theft_without_the_token_is_refused() {
        let mut r = relay();
        let sid = [8u8; 16];
        let now = Instant::now();
        let (owner, thief, b) = (addr(1), addr(666), addr(2));
        ack_token(&register(&mut r, owner, sid, Role::A, None, now));
        register(&mut r, b, sid, Role::B, None, now);
        // No token at all, and a wrong token: both silently refused.
        assert_eq!(
            register(&mut r, thief, sid, Role::A, None, now),
            Action::Drop
        );
        assert_eq!(
            register(&mut r, thief, sid, Role::A, Some([0u8; 16]), now),
            Action::Drop
        );
        assert_eq!(forwards_to(&mut r, b, sid, now), Some(owner));
    }

    #[test]
    fn same_address_with_a_stale_token_resyncs_to_the_stored_token() {
        let mut r = relay();
        let sid = [8u8; 16];
        let now = Instant::now();
        let me = addr(1);
        let current = ack_token(&register(&mut r, me, sid, Role::A, None, now));
        // A stale token (e.g. minted before a server restart whose recovery ack was lost) from
        // the slot's own address must re-ack the stored token instead of wedging the slot.
        let resync = ack_token(&register(&mut r, me, sid, Role::A, Some([0xAAu8; 16]), now));
        assert_eq!(resync, current);
    }

    #[test]
    fn same_address_retry_without_token_is_re_acked_with_the_same_token() {
        let mut r = relay();
        let sid = [9u8; 16];
        let now = Instant::now();
        let me = addr(7);
        let first = ack_token(&register(&mut r, me, sid, Role::A, None, now));
        let second = ack_token(&register(&mut r, me, sid, Role::A, None, now));
        assert_eq!(first, second);
    }

    #[test]
    fn ignores_a_malformed_datagram() {
        let mut r = relay();
        assert_eq!(
            r.handle(addr(1), &[0xff, 0x00], Instant::now(), UNIX),
            Action::Drop
        );
    }

    #[test]
    fn refuses_new_sessions_when_full() {
        let mut r = Relay::with_secret(SECRET, 2);
        let now = Instant::now();
        register(&mut r, addr(1), [1u8; 16], Role::A, None, now);
        register(&mut r, addr(1), [2u8; 16], Role::A, None, now);
        assert_eq!(r.session_count(), 2);
        assert_eq!(
            register(&mut r, addr(1), [3u8; 16], Role::A, None, now),
            Action::Drop
        );
        assert_eq!(r.session_count(), 2);
        assert!(
            is_ack(&register(&mut r, addr(2), [1u8; 16], Role::B, None, now)),
            "existing sessions register fine at the cap"
        );
        assert_eq!(r.session_count(), 2);
    }

    #[test]
    fn evicts_stale_sessions() {
        let mut r = relay();
        let t0 = Instant::now();
        register(&mut r, addr(1), [4u8; 16], Role::A, None, t0);
        assert_eq!(r.session_count(), 1);
        r.evict_stale(t0 + Duration::from_secs(31), SLOT_TTL);
        assert_eq!(r.session_count(), 0);
        r.assert_prefix_counts_consistent();
    }

    #[test]
    fn cookieless_register_gets_challenge_and_no_state() {
        let mut r = relay();
        let me = addr(5000);
        let sid = [11u8; 16];
        let request = reg_frame(sid, Role::A, None, None);
        match r.handle(me, &request, Instant::now(), UNIX) {
            Action::Forward { to, bytes } => {
                assert_eq!(to, me);
                assert!(bytes.len() <= request.len(), "a Challenge never amplifies");
                match RelayFrame::decode(&bytes).unwrap() {
                    RelayFrame::Challenge { session_id, .. } => assert_eq!(session_id, sid),
                    other => panic!("expected Challenge, got {other:?}"),
                }
            }
            Action::Drop => panic!("expected a Challenge"),
        }
        assert_eq!(r.session_count(), 0, "a challenge keeps no state");
    }

    #[test]
    fn valid_cookie_creates_slot() {
        let mut r = relay();
        let me = addr(5001);
        let sid = [12u8; 16];
        let cookie = cookie_at(&mut r, me, sid, Role::A, UNIX);
        let ack = r.handle(
            me,
            &reg_frame(sid, Role::A, None, Some(cookie)),
            Instant::now(),
            UNIX,
        );
        assert!(is_ack(&ack));
        assert_eq!(r.session_count(), 1);
        // A forged cookie is challenged again, not acked.
        let forged = r.handle(
            addr(5002),
            &reg_frame([13u8; 16], Role::A, None, Some([0u8; 16])),
            Instant::now(),
            UNIX,
        );
        assert!(is_challenge(&forged));
        assert_eq!(r.session_count(), 1);
    }

    #[test]
    fn cookie_from_previous_epoch_is_accepted() {
        let mut r = relay();
        let me = addr(5003);
        let sid = [14u8; 16];
        // Challenged at second 59 of an epoch, echoed at second 0 of the next one.
        let cookie = cookie_at(&mut r, me, sid, Role::A, EPOCH_START + 59);
        let ack = r.handle(
            me,
            &reg_frame(sid, Role::A, None, Some(cookie)),
            Instant::now(),
            EPOCH_START + 60,
        );
        assert!(is_ack(&ack), "previous-epoch cookie must be accepted");
    }

    #[test]
    fn cookie_two_epochs_old_rejected() {
        let mut r = relay();
        let me = addr(5004);
        let sid = [15u8; 16];
        let cookie = cookie_at(&mut r, me, sid, Role::A, EPOCH_START + 59);
        let reply = r.handle(
            me,
            &reg_frame(sid, Role::A, None, Some(cookie)),
            Instant::now(),
            EPOCH_START + 120,
        );
        assert!(is_challenge(&reply));
        assert_eq!(r.session_count(), 0);
    }

    #[test]
    fn cookie_for_other_src_session_or_role_rejected() {
        let mut r = relay();
        let me = sa("198.51.100.1:4000");
        let sid = [16u8; 16];
        let cookie = cookie_at(&mut r, me, sid, Role::A, UNIX);
        let now = Instant::now();
        for (src, sid, role) in [
            (sa("198.51.100.2:4000"), sid, Role::A),
            (sa("198.51.100.1:4001"), sid, Role::A),
            (me, [17u8; 16], Role::A),
            (me, sid, Role::B),
        ] {
            let reply = r.handle(src, &reg_frame(sid, role, None, Some(cookie)), now, UNIX);
            assert!(is_challenge(&reply), "{src} {role:?}");
        }
        assert_eq!(r.session_count(), 0);
        assert!(is_ack(&r.handle(
            me,
            &reg_frame(sid, Role::A, None, Some(cookie)),
            now,
            UNIX
        )));
    }

    #[test]
    fn short_register_dropped() {
        let mut r = relay();
        let me = addr(5005);
        let sid = [18u8; 16];
        let cookieless = reg_frame(sid, Role::A, None, None);
        assert_eq!(
            r.handle(
                me,
                &cookieless[..MIN_REGISTER_LEN - 1],
                Instant::now(),
                UNIX
            ),
            Action::Drop,
            "no Challenge for an unpadded Register"
        );
        let cookie = cookie_at(&mut r, me, sid, Role::A, UNIX);
        let full = reg_frame(sid, Role::A, None, Some(cookie));
        assert_eq!(
            r.handle(me, &full[..MIN_REGISTER_LEN - 1], Instant::now(), UNIX),
            Action::Drop
        );
        assert_eq!(r.session_count(), 0);
        assert_eq!(r.counters().challenged, 1);
    }

    #[test]
    fn v3_register_gets_version_mismatch() {
        // A v3 (0.4.x) Register, built by hand: tag, postcard { version: 3, session_id,
        // role: A, token: None }, no padding.
        let mut request = vec![0x02, 0x03];
        request.extend_from_slice(&[19u8; 16]);
        request.extend_from_slice(&[0x00, 0x00]);
        assert!(request.len() < MIN_REGISTER_LEN);
        let mut r = relay();
        let me = addr(5006);
        match r.handle(me, &request, Instant::now(), UNIX) {
            Action::Forward { to, bytes } => {
                assert_eq!(to, me);
                assert!(bytes.len() <= request.len());
                assert_eq!(
                    RelayFrame::decode(&bytes).unwrap(),
                    RelayFrame::VersionMismatch {
                        server_version: RELAY_VERSION
                    }
                );
            }
            Action::Drop => panic!("expected VersionMismatch"),
        }
        assert_eq!(r.session_count(), 0);
        // A reply never exceeds the request: a 2-byte Register-tag datagram gets nothing.
        assert_eq!(
            r.handle(me, &[0x02, 0x03], Instant::now(), UNIX),
            Action::Drop
        );
    }

    #[test]
    fn prefix_cap_64() {
        let mut r = relay();
        let now = Instant::now();
        for i in 0..MAX_SESSIONS_PER_PREFIX {
            let src = sa(&format!("203.0.113.{}:{}", i % 200, 1000 + i));
            let sid = [i as u8; 16];
            assert!(
                is_ack(&register(&mut r, src, sid, Role::A, None, now)),
                "session {i}"
            );
        }
        let over = register(
            &mut r,
            sa("203.0.113.250:9"),
            [200u8; 16],
            Role::A,
            None,
            now,
        );
        assert_eq!(over, Action::Drop, "65th session from one /24");
        assert_eq!(r.counters().dropped_cap, 1);
        assert!(is_ack(&register(
            &mut r,
            sa("203.0.114.1:9"),
            [201u8; 16],
            Role::A,
            None,
            now
        )));
        // Joining an existing session from the capped prefix is not a new session.
        assert!(is_ack(&register(
            &mut r,
            sa("203.0.113.251:9"),
            [0u8; 16],
            Role::B,
            None,
            now
        )));
        r.assert_prefix_counts_consistent();
        // Expired sessions release their prefix budget.
        r.evict_stale(now + SLOT_TTL, SLOT_TTL);
        assert_eq!(r.session_count(), 0);
        r.assert_prefix_counts_consistent();
        assert!(is_ack(&register(
            &mut r,
            sa("203.0.113.250:9"),
            [200u8; 16],
            Role::A,
            None,
            now + SLOT_TTL
        )));
    }

    #[test]
    fn session_expires_after_24h_even_if_active() {
        let mut r = relay();
        let sid = [20u8; 16];
        let t0 = Instant::now();
        let (a, b) = (addr(6000), addr(6001));
        register(&mut r, a, sid, Role::A, None, t0);
        register(&mut r, b, sid, Role::B, None, t0);
        let step = Duration::from_secs(20);
        let mut t = t0;
        while t + step < t0 + SESSION_LIFETIME {
            t += step;
            assert_eq!(forwards_to(&mut r, a, sid, t), Some(b));
            assert_eq!(forwards_to(&mut r, b, sid, t), Some(a));
            r.evict_stale(t, SLOT_TTL);
        }
        assert_eq!(r.session_count(), 1);
        r.evict_stale(t0 + SESSION_LIFETIME, SLOT_TTL);
        assert_eq!(r.session_count(), 0);
        assert_eq!(forwards_to(&mut r, a, sid, t0 + SESSION_LIFETIME), None);
        r.assert_prefix_counts_consistent();
        // The peers' next Register re-creates the session.
        assert!(is_ack(&register(
            &mut r,
            a,
            sid,
            Role::A,
            None,
            t0 + SESSION_LIFETIME
        )));
    }

    #[test]
    fn data_keeps_session_alive_without_rechallenge() {
        let mut r = relay();
        let sid = [21u8; 16];
        let t0 = Instant::now();
        let (a, b) = (addr(6002), addr(6003));
        register(&mut r, a, sid, Role::A, None, t0);
        register(&mut r, b, sid, Role::B, None, t0);
        r.counters();
        // Five minutes of Data only: cookies go stale, slots never do.
        for i in 1..=60u64 {
            let t = t0 + Duration::from_secs(5 * i);
            let unix = UNIX + 5 * i;
            match r.handle(a, &data(sid, b"x"), t, unix) {
                Action::Forward { to, .. } => assert_eq!(to, b, "at {i}"),
                Action::Drop => panic!("data dropped at {i}"),
            }
            match r.handle(b, &data(sid, b"y"), t, unix) {
                Action::Forward { to, .. } => assert_eq!(to, a, "at {i}"),
                Action::Drop => panic!("data dropped at {i}"),
            }
            r.evict_stale(t, SLOT_TTL);
        }
        assert_eq!(r.session_count(), 1);
        assert_eq!(
            r.counters(),
            Counters::default(),
            "no challenge on the data path"
        );
    }

    #[test]
    fn evict_with_a_token_clears_b_and_bans() {
        let mut r = relay();
        let sid = [22u8; 16];
        let now = Instant::now();
        let (a, b) = (addr(7000), addr(7001));
        let a_token = ack_token(&register(&mut r, a, sid, Role::A, None, now));
        register(&mut r, b, sid, Role::B, None, now);
        assert_eq!(r.handle(a, &evict(sid, a_token), now, UNIX), Action::Drop);
        assert_eq!(forwards_to(&mut r, a, sid, now), None, "slot B is cleared");
        assert_eq!(register(&mut r, b, sid, Role::B, None, now), Action::Drop);
        assert_eq!(r.counters().evicted, 1);
        let real = addr(7002);
        assert!(is_ack(&register(&mut r, real, sid, Role::B, None, now)));
        assert_eq!(forwards_to(&mut r, a, sid, now), Some(real));
    }

    #[test]
    fn evict_with_wrong_token_ignored() {
        let mut r = relay();
        let sid = [23u8; 16];
        let now = Instant::now();
        let (a, b) = (addr(7010), addr(7011));
        register(&mut r, a, sid, Role::A, None, now);
        let b_token = ack_token(&register(&mut r, b, sid, Role::B, None, now));
        for token in [[0u8; 16], b_token] {
            assert_eq!(r.handle(a, &evict(sid, token), now, UNIX), Action::Drop);
            assert_eq!(forwards_to(&mut r, a, sid, now), Some(b));
        }
        assert_eq!(r.counters().evicted, 0);
    }

    #[test]
    fn banned_ip_port_cannot_reregister_b() {
        let mut r = relay();
        let sid = [24u8; 16];
        let now = Instant::now();
        let (a, b) = (addr(7020), addr(7021));
        let a_token = ack_token(&register(&mut r, a, sid, Role::A, None, now));
        let b_token = ack_token(&register(&mut r, b, sid, Role::B, None, now));
        r.handle(a, &evict(sid, a_token), now, UNIX);
        // Even with its old token and a fresh cookie, and later on.
        let later = now + Duration::from_secs(5);
        assert_eq!(
            register(&mut r, b, sid, Role::B, Some(b_token), later),
            Action::Drop
        );
        assert_eq!(register(&mut r, b, sid, Role::B, None, later), Action::Drop);
        assert_eq!(forwards_to(&mut r, a, sid, later), None);
    }

    #[test]
    fn ban_is_per_ip_port_not_per_ip() {
        let mut r = relay();
        let sid = [25u8; 16];
        let now = Instant::now();
        let a = sa("192.0.2.1:5000");
        let (squatter, real) = (sa("198.51.100.7:4000"), sa("198.51.100.7:4001"));
        let a_token = ack_token(&register(&mut r, a, sid, Role::A, None, now));
        register(&mut r, squatter, sid, Role::B, None, now);
        r.handle(a, &evict(sid, a_token), now, UNIX);
        assert_eq!(
            register(&mut r, squatter, sid, Role::B, None, now),
            Action::Drop
        );
        assert!(is_ack(&register(&mut r, real, sid, Role::B, None, now)));
        assert_eq!(forwards_to(&mut r, a, sid, now), Some(real));
    }

    #[test]
    fn ban_list_capped_at_8() {
        let mut r = relay();
        let sid = [26u8; 16];
        let now = Instant::now();
        let a = addr(8000);
        let a_token = ack_token(&register(&mut r, a, sid, Role::A, None, now));
        for port in 1..=9 {
            assert!(is_ack(&register(
                &mut r,
                addr(port),
                sid,
                Role::B,
                None,
                now
            )));
            r.handle(a, &evict(sid, a_token), now, UNIX);
        }
        assert_eq!(r.counters().evicted, 9);
        assert_eq!(
            register(&mut r, addr(2), sid, Role::B, None, now),
            Action::Drop,
            "the 8 most recent bans hold"
        );
        assert!(
            is_ack(&register(&mut r, addr(1), sid, Role::B, None, now)),
            "the oldest ban was dropped"
        );
    }

    #[test]
    fn counters_count_and_reset() {
        let mut r = Relay::with_secret(SECRET, 1);
        let sid = [27u8; 16];
        let now = Instant::now();
        let (a, b) = (addr(9000), addr(9001));
        let a_token = ack_token(&register(&mut r, a, sid, Role::A, None, now));
        register(&mut r, b, sid, Role::B, None, now);
        register(&mut r, addr(9002), [28u8; 16], Role::A, None, now);
        r.handle(a, &evict(sid, a_token), now, UNIX);
        assert_eq!(
            r.counters(),
            Counters {
                registered: 2,
                challenged: 3,
                dropped_cap: 1,
                evicted: 1,
            }
        );
        assert_eq!(r.counters(), Counters::default(), "reset on read");
    }
}
