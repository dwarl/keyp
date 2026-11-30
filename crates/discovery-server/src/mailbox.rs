//! Rendezvous mailbox: in-memory single-use nameplate cells for the S5 PAKE handshake. Each cell has
//! two slots (`A` = claimer/sender, `B` = opener/receiver), each guarded by a random capability
//! token issued at Claim/Open, two append-only mailslots (A→B and B→A), and per-slot read cursors.
//! Bodies are opaque: the mailbox never interprets them, so it never learns the PAKE key, the code,
//! or the connection info. Time is injected as `now_unix` (seconds) so the logic is unit-testable,
//! exactly like `Directory`. See spec §5.

use std::collections::HashMap;

use keyp_wire::mailbox::{MailboxRequest, MailboxResponse, Slot, Token};
use keyp_wire::net::{prefix, Prefix};

use crate::limits::{RateLimiter, CLAIM_PER_MIN, FAILED_OPEN_PER_MIN, MAX_KEYS, OPEN_PER_MIN};

pub const MAX_CELLS: usize = 10_000;
/// Max messages one slot may append. SPAKE2 msg + key-confirmation + sealed connection-info = 3 per
/// slot; the headroom tolerates retries without enabling storage abuse.
pub const MAX_MSGS_PER_SLOT: usize = 8;
/// Max total opaque bytes stored in a single cell (both mailslots combined).
pub const MAX_CELL_BYTES: usize = 4 * 1024;
/// Max size of one message body (a real handshake message is under 400 bytes).
pub const MAX_BODY_BYTES: usize = 1024;
/// Nameplates are drawn from `1..=NAMEPLATE_RANDOM_MAX` first so codes stay short.
const NAMEPLATE_RANDOM_MAX: u64 = 999;
const NAMEPLATE_TRIES: usize = 16;
/// A cell is evicted once more than this many seconds have elapsed since it was claimed (a cell
/// exactly at the TTL boundary still survives).
pub const CELL_TTL_SECS: u64 = 600;
/// Max simultaneously-live cells claimed from one source network (IPv4 /24, IPv6 /64). Narrows
/// nameplate-flood DoS without any persistent per-client state (the count is derived from live
/// cells).
pub const MAX_CELLS_PER_IP: usize = 8;

#[derive(Debug)]
struct Cell {
    /// Messages appended by slot A (read by B).
    a_out: Vec<Vec<u8>>,
    /// Messages appended by slot B (read by A).
    b_out: Vec<Vec<u8>>,
    /// Next index into `b_out` that slot A will read.
    a_read: usize,
    /// Next index into `a_out` that slot B will read.
    b_read: usize,
    /// Token authorizing slot A (issued at Claim).
    a_token: Token,
    /// Token authorizing slot B; `Some` once side B has joined via Open (a cell admits exactly
    /// two sides — `Some` here is what `opened` used to mean).
    b_token: Option<Token>,
    /// Total opaque bytes stored across both mailslots (for the per-cell byte cap).
    bytes: usize,
    /// Unix seconds when the cell was claimed (for TTL eviction).
    created_at: u64,
    /// Network that claimed the cell (for the per-network claim cap).
    claimed_by: Prefix,
}

impl Cell {
    fn new(created_at: u64, a_token: Token, claimed_by: Prefix) -> Self {
        Self {
            a_out: Vec::new(),
            b_out: Vec::new(),
            a_read: 0,
            b_read: 0,
            a_token,
            b_token: None,
            bytes: 0,
            created_at,
            claimed_by,
        }
    }

    /// Whether `token` authorizes acting as `slot` in this cell. A plain comparison: the token is
    /// a single-use 128-bit capability inside a 10-minute-TTL cell; remote timing recovery is not
    /// a realistic threat at that size and lifetime.
    fn authorizes(&self, slot: Slot, token: &Token) -> bool {
        match slot {
            Slot::A => &self.a_token == token,
            Slot::B => self.b_token.as_ref() == Some(token),
        }
    }
}

#[derive(Debug)]
pub struct Mailbox {
    cells: HashMap<u64, Cell>,
    max_cells: usize,
    max_msgs_per_slot: usize,
    max_cell_bytes: usize,
    ttl: u64,
    max_cells_per_ip: usize,
    claim_limit: RateLimiter,
    open_limit: RateLimiter,
    failed_open_limit: RateLimiter,
}

impl Default for Mailbox {
    fn default() -> Self {
        Self {
            cells: HashMap::new(),
            max_cells: MAX_CELLS,
            max_msgs_per_slot: MAX_MSGS_PER_SLOT,
            max_cell_bytes: MAX_CELL_BYTES,
            ttl: CELL_TTL_SECS,
            max_cells_per_ip: MAX_CELLS_PER_IP,
            claim_limit: RateLimiter::new(CLAIM_PER_MIN, MAX_KEYS),
            open_limit: RateLimiter::new(OPEN_PER_MIN, MAX_KEYS),
            failed_open_limit: RateLimiter::new(FAILED_OPEN_PER_MIN, MAX_KEYS),
        }
    }
}

impl Mailbox {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn handle(
        &mut self,
        request: MailboxRequest,
        now_unix: u64,
        remote_ip: std::net::IpAddr,
    ) -> MailboxResponse {
        match request {
            MailboxRequest::Claim => self.claim(now_unix, remote_ip),
            MailboxRequest::Open { nameplate } => self.open(nameplate, now_unix, remote_ip),
            MailboxRequest::Add {
                nameplate,
                slot,
                token,
                body,
            } => self.add(nameplate, slot, token, body),
            MailboxRequest::Fetch {
                nameplate,
                slot,
                token,
            } => self.fetch(nameplate, slot, token),
        }
    }

    fn claim(&mut self, now_unix: u64, remote_ip: std::net::IpAddr) -> MailboxResponse {
        let net = prefix(remote_ip);
        if !self.claim_limit.check(net, now_unix) {
            return rate_limited();
        }
        // O(cells) scan is deliberate: ≤ MAX_CELLS entries and no extra state to keep
        // consistent with eviction.
        let live_from_net = self.cells.values().filter(|c| c.claimed_by == net).count();
        if live_from_net >= self.max_cells_per_ip {
            return error("too many active claims from this address");
        }
        let Ok(token) = new_token() else {
            return error("server rng unavailable");
        };
        match self.free_nameplate() {
            Some(nameplate) => {
                self.cells
                    .insert(nameplate, Cell::new(now_unix, token, net));
                MailboxResponse::Claimed { nameplate, token }
            }
            None => error("mailbox full"),
        }
    }

    /// A random free nameplate in `1..=999` (so the next one is not predictable), else the smallest
    /// free one above that. Bounded by the cell cap, so this also enforces the max-cells limit.
    fn free_nameplate(&self) -> Option<u64> {
        if self.cells.len() >= self.max_cells {
            return None;
        }
        for _ in 0..NAMEPLATE_TRIES {
            let mut b = [0u8; 4];
            getrandom::getrandom(&mut b).ok()?;
            let n = 1 + u64::from(u32::from_le_bytes(b)) % NAMEPLATE_RANDOM_MAX;
            if !self.cells.contains_key(&n) {
                return Some(n);
            }
        }
        (NAMEPLATE_RANDOM_MAX + 1..).find(|n| !self.cells.contains_key(n))
    }

    fn open(
        &mut self,
        nameplate: u64,
        now_unix: u64,
        remote_ip: std::net::IpAddr,
    ) -> MailboxResponse {
        let net = prefix(remote_ip);
        if self.failed_open_limit.exceeded(net, now_unix) || !self.open_limit.check(net, now_unix) {
            return rate_limited();
        }
        match self.cells.get_mut(&nameplate) {
            None => {
                self.failed_open_limit.check(net, now_unix);
                MailboxResponse::NotFound
            }
            Some(cell) if cell.b_token.is_some() => {
                self.failed_open_limit.check(net, now_unix);
                error("cell already has two sides")
            }
            Some(cell) => {
                let Ok(token) = new_token() else {
                    return error("server rng unavailable");
                };
                cell.b_token = Some(token);
                MailboxResponse::Opened { token }
            }
        }
    }

    fn add(&mut self, nameplate: u64, slot: Slot, token: Token, body: Vec<u8>) -> MailboxResponse {
        let Some(cell) = self.cells.get_mut(&nameplate) else {
            return MailboxResponse::NotFound;
        };
        // The token gate also owns handshake order: B without Open simply has no token yet.
        if !cell.authorizes(slot, &token) {
            return error("missing or wrong token for this slot");
        }
        let count = match slot {
            Slot::A => cell.a_out.len(),
            Slot::B => cell.b_out.len(),
        };
        if count >= self.max_msgs_per_slot {
            return error("too many messages for this slot");
        }
        if body.len() > MAX_BODY_BYTES {
            return error("message too large");
        }
        if cell.bytes.saturating_add(body.len()) > self.max_cell_bytes {
            return error("cell byte limit exceeded");
        }
        cell.bytes += body.len();
        match slot {
            Slot::A => cell.a_out.push(body),
            Slot::B => cell.b_out.push(body),
        }
        MailboxResponse::Added
    }

    fn fetch(&mut self, nameplate: u64, slot: Slot, token: Token) -> MailboxResponse {
        let Some(cell) = self.cells.get_mut(&nameplate) else {
            return MailboxResponse::NotFound;
        };
        if !cell.authorizes(slot, &token) {
            return error("missing or wrong token for this slot");
        }
        // Each slot reads only the *other* slot's mailslot, from its own cursor forward. The cursor
        // advances eagerly (at-most-once delivery): a dropped response loses those messages, which is
        // fine because a lost handshake message just retries the whole PAKE exchange.
        let bodies = match slot {
            Slot::A => {
                let from = cell.a_read;
                cell.a_read = cell.b_out.len();
                cell.b_out[from..].to_vec()
            }
            Slot::B => {
                let from = cell.b_read;
                cell.b_read = cell.a_out.len();
                cell.a_out[from..].to_vec()
            }
        };
        MailboxResponse::Messages { bodies }
    }

    /// Drop cells older than the TTL (call periodically and before handling).
    pub fn evict_expired(&mut self, now_unix: u64) {
        let ttl = self.ttl;
        self.cells
            .retain(|_, c| now_unix.saturating_sub(c.created_at) <= ttl);
    }

    #[cfg(test)]
    pub fn cell_count(&self) -> usize {
        self.cells.len()
    }
}

fn rate_limited() -> MailboxResponse {
    error("rate limited")
}

fn error(message: &str) -> MailboxResponse {
    MailboxResponse::Error {
        message: message.to_string(),
    }
}

/// A fresh random capability token. RNG failure is reported as a protocol error by the callers
/// rather than panicking the server.
fn new_token() -> Result<Token, getrandom::Error> {
    let mut t = [0u8; 16];
    getrandom::getrandom(&mut t)?;
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    fn claim_from(m: &mut Mailbox, now: u64, from: std::net::IpAddr) -> (u64, Token) {
        match m.handle(MailboxRequest::Claim, now, from) {
            MailboxResponse::Claimed { nameplate, token } => (nameplate, token),
            other => panic!("expected Claimed, got {other:?}"),
        }
    }

    fn claim(m: &mut Mailbox, now: u64) -> (u64, Token) {
        claim_from(m, now, ip("203.0.113.1"))
    }

    fn open(m: &mut Mailbox, nameplate: u64, now: u64) -> Token {
        match m.handle(MailboxRequest::Open { nameplate }, now, ip("203.0.113.1")) {
            MailboxResponse::Opened { token } => token,
            other => panic!("expected Opened, got {other:?}"),
        }
    }

    fn is_error(r: &MailboxResponse, msg: &str) -> bool {
        matches!(r, MailboxResponse::Error { message } if message == msg)
    }

    fn add_body(m: &mut Mailbox, np: u64, token: Token, len: usize) -> MailboxResponse {
        m.handle(
            MailboxRequest::Add {
                nameplate: np,
                slot: Slot::A,
                token,
                body: vec![0u8; len],
            },
            0,
            ip("203.0.113.1"),
        )
    }

    #[test]
    fn claim_creates_distinct_cells() {
        let mut m = Mailbox::new();
        let (a, _) = claim(&mut m, 0);
        let (b, _) = claim(&mut m, 0);
        assert_ne!(a, b);
        assert_eq!(m.cell_count(), 2);
    }

    #[test]
    fn nameplates_random_in_1_999() {
        let mut m = Mailbox::new();
        let mut seen = Vec::new();
        for i in 0..200u8 {
            let from = ip(&format!("10.1.{i}.1"));
            let (np, _) = claim_from(&mut m, 0, from);
            assert!((1..=999).contains(&np), "{np}");
            seen.push(np);
        }
        assert!(
            seen.windows(2).any(|w| w[1] != w[0] + 1),
            "nameplates look sequential: {seen:?}"
        );
        assert!(seen.iter().any(|&n| n > 100), "{seen:?}");
    }

    #[test]
    fn nameplate_fallback_above_999() {
        let mut m = Mailbox::new();
        for n in 1..=999u64 {
            m.cells.insert(
                n,
                Cell::new(0, [0u8; 16], keyp_wire::net::prefix(ip("10.9.9.9"))),
            );
        }
        assert_eq!(claim(&mut m, 0).0, 1000);
        assert_eq!(claim_from(&mut m, 0, ip("203.0.114.1")).0, 1001);
    }

    #[test]
    fn claim_rate_limited_at_10_per_minute_per_prefix() {
        let mut m = Mailbox::new();
        m.max_cells_per_ip = 1_000;
        for i in 0..10u8 {
            claim_from(&mut m, 0, ip(&format!("203.0.113.{i}")));
        }
        assert!(is_error(
            &m.handle(MailboxRequest::Claim, 0, ip("203.0.113.99")),
            "rate limited"
        ));
        claim_from(&mut m, 0, ip("203.0.114.1"));
        claim_from(&mut m, 60, ip("203.0.113.1"));
    }

    #[test]
    fn open_rate_limited_at_20_per_minute_per_prefix() {
        let from = ip("198.51.100.1");
        let mut m = Mailbox::new();
        m.max_cells_per_ip = 1_000;
        let mut nps = Vec::new();
        for i in 0..20u8 {
            nps.push(claim_from(&mut m, 0, ip(&format!("10.2.{i}.1"))).0);
        }
        for np in &nps {
            assert!(matches!(
                m.handle(MailboxRequest::Open { nameplate: *np }, 0, from),
                MailboxResponse::Opened { .. }
            ));
        }
        let (extra, _) = claim_from(&mut m, 0, ip("10.3.0.1"));
        assert!(is_error(
            &m.handle(MailboxRequest::Open { nameplate: extra }, 0, from),
            "rate limited"
        ));
        assert!(matches!(
            m.handle(MailboxRequest::Open { nameplate: extra }, 60, from),
            MailboxResponse::Opened { .. }
        ));
    }

    #[test]
    fn failed_open_rate_limited_at_10_per_minute_per_prefix() {
        let mut m = Mailbox::new();
        let from = ip("198.51.100.1");
        for _ in 0..10 {
            assert_eq!(
                m.handle(MailboxRequest::Open { nameplate: 5 }, 0, from),
                MailboxResponse::NotFound
            );
        }
        assert!(is_error(
            &m.handle(MailboxRequest::Open { nameplate: 5 }, 0, from),
            "rate limited"
        ));
        // A real cell is also refused while the failed-Open budget is spent.
        let (np, _) = claim_from(&mut m, 0, ip("203.0.113.1"));
        assert!(is_error(
            &m.handle(MailboxRequest::Open { nameplate: np }, 0, from),
            "rate limited"
        ));
        assert_eq!(
            m.handle(MailboxRequest::Open { nameplate: 5 }, 60, from),
            MailboxResponse::NotFound
        );
        // Another network is unaffected.
        assert!(matches!(
            m.handle(MailboxRequest::Open { nameplate: np }, 0, ip("192.0.2.1")),
            MailboxResponse::Opened { .. }
        ));
    }

    #[test]
    fn cells_per_ip_keyed_on_prefix() {
        let mut m = Mailbox::new();
        for i in 0..MAX_CELLS_PER_IP {
            claim_from(&mut m, 0, ip(&format!("2001:db8:0:1::{}", i + 1)));
        }
        assert!(is_error(
            &m.handle(MailboxRequest::Claim, 0, ip("2001:db8:0:1:ffff::1")),
            "too many active claims from this address"
        ));
        claim_from(&mut m, 0, ip("2001:db8:0:2::1"));
    }

    #[test]
    fn cell_bytes_cap_4k() {
        let mut m = Mailbox::new();
        let (np, token) = claim(&mut m, 0);
        for _ in 0..4 {
            assert_eq!(add_body(&mut m, np, token, 1024), MailboxResponse::Added);
        }
        assert!(matches!(
            add_body(&mut m, np, token, 1),
            MailboxResponse::Error { .. }
        ));
    }

    #[test]
    fn body_over_1k_rejected() {
        let mut m = Mailbox::new();
        let (np, token) = claim(&mut m, 0);
        assert!(matches!(
            add_body(&mut m, np, token, 1025),
            MailboxResponse::Error { .. }
        ));
        assert_eq!(add_body(&mut m, np, token, 1024), MailboxResponse::Added);
    }

    #[test]
    fn open_unknown_is_not_found() {
        let mut m = Mailbox::new();
        assert_eq!(
            m.handle(MailboxRequest::Open { nameplate: 9 }, 0, ip("203.0.113.1")),
            MailboxResponse::NotFound
        );
    }

    #[test]
    fn open_twice_is_rejected_two_sides_max() {
        let mut m = Mailbox::new();
        let (np, _token_a) = claim(&mut m, 0);
        let _token_b = open(&mut m, np, 0);
        assert!(matches!(
            m.handle(MailboxRequest::Open { nameplate: np }, 0, ip("203.0.113.1")),
            MailboxResponse::Error { .. }
        ));
    }

    #[test]
    fn add_then_fetch_with_correct_tokens_delivers_and_advances_the_cursor() {
        let mut m = Mailbox::new();
        let (np, token_a) = claim(&mut m, 0);
        let token_b = open(&mut m, np, 0);
        assert_eq!(
            m.handle(
                MailboxRequest::Add {
                    nameplate: np,
                    slot: Slot::A,
                    token: token_a,
                    body: vec![1, 2, 3],
                },
                0,
                ip("203.0.113.1")
            ),
            MailboxResponse::Added
        );
        assert_eq!(
            m.handle(
                MailboxRequest::Fetch {
                    nameplate: np,
                    slot: Slot::B,
                    token: token_b,
                },
                0,
                ip("203.0.113.1")
            ),
            MailboxResponse::Messages {
                bodies: vec![vec![1, 2, 3]],
            }
        );
        assert_eq!(
            m.handle(
                MailboxRequest::Fetch {
                    nameplate: np,
                    slot: Slot::B,
                    token: token_b,
                },
                0,
                ip("203.0.113.1")
            ),
            MailboxResponse::Messages { bodies: vec![] }
        );
    }

    #[test]
    fn b_cannot_add_before_opening_because_it_has_no_token() {
        let mut m = Mailbox::new();
        let (np, _token_a) = claim(&mut m, 0);
        // Before Open, slot B has no token; any guess is rejected.
        assert!(matches!(
            m.handle(
                MailboxRequest::Add {
                    nameplate: np,
                    slot: Slot::B,
                    token: [0u8; 16],
                    body: vec![1],
                },
                0,
                ip("203.0.113.1")
            ),
            MailboxResponse::Error { .. }
        ));
    }

    #[test]
    fn add_and_fetch_with_a_wrong_token_are_rejected() {
        let mut m = Mailbox::new();
        let (np, token_a) = claim(&mut m, 0);
        let _token_b = open(&mut m, np, 0);
        let mut bad = token_a;
        bad[0] ^= 0xff;
        assert!(matches!(
            m.handle(
                MailboxRequest::Add {
                    nameplate: np,
                    slot: Slot::A,
                    token: bad,
                    body: vec![1],
                },
                0,
                ip("203.0.113.1")
            ),
            MailboxResponse::Error { .. }
        ));
        // A's token does not authorize slot B (cross-slot confusion).
        assert!(matches!(
            m.handle(
                MailboxRequest::Fetch {
                    nameplate: np,
                    slot: Slot::B,
                    token: token_a,
                },
                0,
                ip("203.0.113.1")
            ),
            MailboxResponse::Error { .. }
        ));
    }

    #[test]
    fn tokens_are_distinct_per_slot_and_per_cell() {
        let mut m = Mailbox::new();
        let (np1, a1) = claim(&mut m, 0);
        let (_np2, a2) = claim(&mut m, 0);
        let b1 = open(&mut m, np1, 0);
        assert_ne!(a1, a2);
        assert_ne!(a1, b1);
    }

    #[test]
    fn a_does_not_read_its_own_messages() {
        let mut m = Mailbox::new();
        let (np, token_a) = claim(&mut m, 0);
        let _token_b = open(&mut m, np, 0);
        m.handle(
            MailboxRequest::Add {
                nameplate: np,
                slot: Slot::A,
                token: token_a,
                body: vec![7],
            },
            0,
            ip("203.0.113.1"),
        );
        assert_eq!(
            m.handle(
                MailboxRequest::Fetch {
                    nameplate: np,
                    slot: Slot::A,
                    token: token_a,
                },
                0,
                ip("203.0.113.1")
            ),
            MailboxResponse::Messages { bodies: vec![] }
        );
    }

    #[test]
    fn add_to_unknown_cell_is_not_found() {
        let mut m = Mailbox::new();
        assert_eq!(
            m.handle(
                MailboxRequest::Add {
                    nameplate: 9,
                    slot: Slot::A,
                    token: [0u8; 16],
                    body: vec![1],
                },
                0,
                ip("203.0.113.1")
            ),
            MailboxResponse::NotFound
        );
    }

    #[test]
    fn per_slot_message_cap_is_enforced() {
        let mut m = Mailbox::new();
        let (np, token_a) = claim(&mut m, 0);
        for _ in 0..MAX_MSGS_PER_SLOT {
            assert_eq!(
                m.handle(
                    MailboxRequest::Add {
                        nameplate: np,
                        slot: Slot::A,
                        token: token_a,
                        body: vec![0],
                    },
                    0,
                    ip("203.0.113.1")
                ),
                MailboxResponse::Added
            );
        }
        assert!(matches!(
            m.handle(
                MailboxRequest::Add {
                    nameplate: np,
                    slot: Slot::A,
                    token: token_a,
                    body: vec![0],
                },
                0,
                ip("203.0.113.1")
            ),
            MailboxResponse::Error { .. }
        ));
    }

    #[test]
    fn per_cell_byte_cap_is_enforced() {
        let mut m = Mailbox::new();
        let (np, token_a) = claim(&mut m, 0);
        assert!(matches!(
            m.handle(
                MailboxRequest::Add {
                    nameplate: np,
                    slot: Slot::A,
                    token: token_a,
                    body: vec![0u8; MAX_BODY_BYTES + 1],
                },
                0,
                ip("203.0.113.1")
            ),
            MailboxResponse::Error { .. }
        ));
    }

    #[test]
    fn expired_cell_is_evicted_and_its_nameplate_is_reused() {
        let mut m = Mailbox::new();
        let (np, old_token) = claim(&mut m, 1_000);
        m.evict_expired(1_000 + CELL_TTL_SECS + 1);
        assert_eq!(m.cell_count(), 0);
        assert_eq!(
            m.handle(
                MailboxRequest::Open { nameplate: np },
                1_000 + CELL_TTL_SECS + 1,
                ip("203.0.113.1")
            ),
            MailboxResponse::NotFound
        );
        m.cells.insert(
            np,
            Cell::new(2_000, [1u8; 16], keyp_wire::net::prefix(ip("203.0.113.1"))),
        );
        // The stale token from the evicted cell must not authorize the reclaimed nameplate.
        assert!(matches!(
            m.handle(
                MailboxRequest::Add {
                    nameplate: np,
                    slot: Slot::A,
                    token: old_token,
                    body: vec![1],
                },
                2_000,
                ip("203.0.113.1")
            ),
            MailboxResponse::Error { .. }
        ));
    }

    #[test]
    fn a_code_is_still_open_after_ten_minutes() {
        let mut m = Mailbox::new();
        claim(&mut m, 1_000);
        m.evict_expired(1_600);
        assert_eq!(m.cell_count(), 1);
    }

    #[test]
    fn cell_within_ttl_survives_eviction() {
        let mut m = Mailbox::new();
        let (np, _token_a) = claim(&mut m, 1_000);
        m.evict_expired(1_000 + CELL_TTL_SECS);
        assert!(matches!(
            m.handle(
                MailboxRequest::Open { nameplate: np },
                1_000 + CELL_TTL_SECS,
                ip("203.0.113.1")
            ),
            MailboxResponse::Opened { .. }
        ));
    }

    #[test]
    fn per_ip_claim_cap_is_enforced_and_freed_by_eviction() {
        let mut m = Mailbox::new();
        let attacker = ip("198.51.100.7");
        for _ in 0..MAX_CELLS_PER_IP {
            claim_from(&mut m, 0, attacker);
        }
        assert!(matches!(
            m.handle(MailboxRequest::Claim, 0, attacker),
            MailboxResponse::Error { .. }
        ));
        // A different client is unaffected.
        claim_from(&mut m, 0, ip("203.0.113.9"));
        // Eviction frees the attacker's budget.
        m.evict_expired(CELL_TTL_SECS + 1);
        claim_from(&mut m, CELL_TTL_SECS + 1, attacker);
    }
}
