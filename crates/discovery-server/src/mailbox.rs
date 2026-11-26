//! Rendezvous mailbox: in-memory single-use nameplate cells for the S5 PAKE handshake. Each cell has
//! two slots (`A` = claimer/sender, `B` = opener/receiver), each guarded by a random capability
//! token issued at Claim/Open, two append-only mailslots (A→B and B→A), and per-slot read cursors.
//! Bodies are opaque: the mailbox never interprets them, so it never learns the PAKE key, the code,
//! or the connection info. Time is injected as `now_unix` (seconds) so the logic is unit-testable,
//! exactly like `Directory`. See spec §5.

use std::collections::HashMap;

use keyp_wire::mailbox::{MailboxRequest, MailboxResponse, Slot, Token};

pub const MAX_CELLS: usize = 10_000;
/// Max messages one slot may append. SPAKE2 msg + key-confirmation + sealed connection-info = 3 per
/// slot; the headroom tolerates retries without enabling storage abuse.
pub const MAX_MSGS_PER_SLOT: usize = 8;
/// Max total opaque bytes stored in a single cell (both mailslots combined).
pub const MAX_CELL_BYTES: usize = 64 * 1024;
/// A cell is evicted once more than this many seconds have elapsed since it was claimed (a cell
/// exactly at the TTL boundary still survives).
pub const CELL_TTL_SECS: u64 = 600;
/// Max simultaneously-live cells claimed from one source IP. Narrows nameplate-flood DoS without
/// any persistent per-client state (the count is derived from live cells).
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
    /// Source IP that claimed the cell (for the per-IP claim cap).
    claimed_by: std::net::IpAddr,
}

impl Cell {
    fn new(created_at: u64, a_token: Token, claimed_by: std::net::IpAddr) -> Self {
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
    /// a single-use 128-bit capability inside a 120-second-TTL cell; remote timing recovery is not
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
            MailboxRequest::Open { nameplate } => self.open(nameplate),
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
        // O(cells) scan is deliberate: ≤ MAX_CELLS entries and no extra state to keep
        // consistent with eviction.
        let live_from_ip = self
            .cells
            .values()
            .filter(|c| c.claimed_by == remote_ip)
            .count();
        if live_from_ip >= self.max_cells_per_ip {
            return error("too many active claims from this address");
        }
        let Ok(token) = new_token() else {
            return error("server rng unavailable");
        };
        // Allocate the smallest free nameplate so codes stay short (the point of S5). Bounded by the
        // cell cap, so this also enforces the max-cells limit.
        match (1..=self.max_cells as u64).find(|n| !self.cells.contains_key(n)) {
            Some(nameplate) => {
                self.cells
                    .insert(nameplate, Cell::new(now_unix, token, remote_ip));
                MailboxResponse::Claimed { nameplate, token }
            }
            None => error("mailbox full"),
        }
    }

    fn open(&mut self, nameplate: u64) -> MailboxResponse {
        match self.cells.get_mut(&nameplate) {
            None => MailboxResponse::NotFound,
            Some(cell) if cell.b_token.is_some() => error("cell already has two sides"),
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

    #[test]
    fn claim_allocates_first_free_nameplate_and_creates_a_cell() {
        let mut m = Mailbox::new();
        assert_eq!(claim(&mut m, 0).0, 1);
        assert_eq!(claim(&mut m, 0).0, 2);
        assert_eq!(m.cell_count(), 2);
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
                    body: vec![0u8; MAX_CELL_BYTES + 1],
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
        assert_eq!(np, 1);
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
        assert_eq!(claim(&mut m, 2_000).0, 1);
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
