//! Connectivity-check state machine (ICE-lite): drives Ping/Pong probes over candidate pairs,
//! nominates a validated pair, and decides when to switch to / downgrade from the direct path.
//! Pure logic with an injected `now: Instant` — no sockets, fully unit-testable.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use keyp_wire::ice::Probe;

/// How often unvalidated candidates are (re)pinged while searching for a path.
pub const CHECK_INTERVAL: Duration = Duration::from_millis(200);
/// How often a keepalive ping is sent on the active direct path.
pub const DIRECT_KEEPALIVE: Duration = Duration::from_secs(5);
/// Drop back to the relay if the active direct path is silent this long.
pub const PATH_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap on remote candidates accepted from the peer's Signal (bounds the pair map: a malicious
/// session peer could otherwise signal thousands of addresses).
pub const MAX_REMOTE_CANDIDATES: usize = 16;

/// A side-effect the async driver must perform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    SendPing { to: SocketAddr, probe: Probe },
    SendPong { to: SocketAddr, probe: Probe },
    SetActiveDirect(Option<SocketAddr>),
}

#[derive(Debug)]
struct Pair {
    validated: bool,
    last_seen: Instant,
    pending: Vec<u64>, // tx_ids of pings awaiting a pong
}

/// ICE-lite connectivity checker. `controlling` (the receiver) nominates the winning pair.
#[derive(Debug)]
pub struct CheckEngine {
    controlling: bool,
    pairs: HashMap<SocketAddr, Pair>,
    /// Addresses the peer announced over the relay Signal channel. Probes from anywhere else are
    /// ignored entirely — no state, no reply, no path change — so an unsolicited ping can neither
    /// hijack the path nor grow the pair map. (Peer-reflexive candidates are deliberately
    /// sacrificed; see decisions doc 03.)
    remote: HashSet<SocketAddr>,
    active: Option<SocketAddr>,
    txid_state: u64,
    last_check: Instant,
    last_keepalive: Instant,
}

impl CheckEngine {
    pub fn new(controlling: bool, now: Instant, txid_seed: u64) -> Self {
        Self {
            controlling,
            pairs: HashMap::new(),
            remote: HashSet::new(),
            active: None,
            txid_state: txid_seed,
            last_check: now,
            last_keepalive: now,
        }
    }

    /// Next probe transaction id: a SplitMix64 step over OS-seeded state. Sequential ids let an
    /// off-path attacker forge pongs blindly; random 64-bit ids make that infeasible.
    fn next_txid(&mut self) -> u64 {
        self.txid_state = self.txid_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.txid_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[allow(dead_code)] // diagnostic accessor, not yet called from outside this crate
    pub fn active(&self) -> Option<SocketAddr> {
        self.active
    }

    /// Mint a ping to `to`, recording its tx_id so a matching pong validates the pair.
    fn mint_ping(&mut self, to: SocketAddr, nominate: bool, now: Instant) -> Action {
        let tx_id = self.next_txid();
        let pair = self.pairs.entry(to).or_insert_with(|| Pair {
            validated: false,
            last_seen: now,
            pending: Vec::new(),
        });
        pair.pending.push(tx_id);
        Action::SendPing {
            to,
            probe: Probe { tx_id, nominate },
        }
    }

    /// Register the peer's candidate addresses (capped); ping each newly-seen one.
    pub fn set_remote_candidates(&mut self, addrs: &[SocketAddr], now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        for &addr in addrs {
            if !self.remote.contains(&addr) {
                if self.remote.len() >= MAX_REMOTE_CANDIDATES {
                    continue;
                }
                self.remote.insert(addr);
            }
            if !self.pairs.contains_key(&addr) {
                actions.push(self.mint_ping(addr, false, now));
            }
        }
        actions
    }

    /// Inbound ping from a signaled candidate: refresh, pong, and honor a nomination (the
    /// controlled side selecting the path). Probes from unsignaled addresses are ignored.
    pub fn on_ping(&mut self, from: SocketAddr, probe: Probe, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        if !self.remote.contains(&from) {
            return actions;
        }
        self.pairs
            .entry(from)
            .or_insert_with(|| Pair {
                validated: false,
                last_seen: now,
                pending: Vec::new(),
            })
            .last_seen = now;

        actions.push(Action::SendPong {
            to: from,
            probe: Probe {
                tx_id: probe.tx_id,
                nominate: false,
            },
        });
        if probe.nominate {
            if let Some(pair) = self.pairs.get_mut(&from) {
                pair.validated = true;
            }
            if self.active != Some(from) {
                self.active = Some(from);
                self.last_keepalive = now;
                actions.push(Action::SetActiveDirect(Some(from)));
            }
        }
        actions
    }

    /// Inbound pong from `from`: validate the pair; if we are controlling and have no path yet,
    /// nominate this pair and switch onto it.
    pub fn on_pong(&mut self, from: SocketAddr, probe: Probe, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        let matched = if let Some(pair) = self.pairs.get_mut(&from) {
            if let Some(i) = pair.pending.iter().position(|&id| id == probe.tx_id) {
                pair.pending.remove(i);
                pair.validated = true;
                pair.last_seen = now;
                true
            } else {
                false
            }
        } else {
            false
        };
        if matched && self.controlling && self.active.is_none() {
            self.active = Some(from);
            self.last_keepalive = now;
            actions.push(self.mint_ping(from, true, now)); // nominate
            actions.push(Action::SetActiveDirect(Some(from)));
        }
        actions
    }

    /// Periodic tick: (re)ping while searching; keepalive + timeout-downgrade while on a path.
    pub fn on_tick(&mut self, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        match self.active {
            None => {
                if now.duration_since(self.last_check) >= CHECK_INTERVAL {
                    self.last_check = now;
                    let unvalidated: Vec<SocketAddr> = self
                        .pairs
                        .iter()
                        .filter(|(_, p)| !p.validated)
                        .map(|(a, _)| *a)
                        .collect();
                    for addr in unvalidated {
                        actions.push(self.mint_ping(addr, false, now));
                    }
                }
            }
            Some(active) => {
                let last_seen = self.pairs.get(&active).map(|p| p.last_seen).unwrap_or(now);
                if now.duration_since(last_seen) >= PATH_TIMEOUT {
                    if let Some(pair) = self.pairs.get_mut(&active) {
                        pair.validated = false;
                    }
                    self.active = None;
                    self.last_check = now;
                    actions.push(Action::SetActiveDirect(None));
                } else if now.duration_since(self.last_keepalive) >= DIRECT_KEEPALIVE {
                    self.last_keepalive = now;
                    actions.push(self.mint_ping(active, false, now));
                }
            }
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(p: u16) -> SocketAddr {
        format!("127.0.0.1:{p}").parse().unwrap()
    }

    #[test]
    fn pings_each_new_remote_candidate() {
        let now = Instant::now();
        let mut e = CheckEngine::new(false, now, 7);
        let acts = e.set_remote_candidates(&[addr(1), addr(2)], now);
        let pinged: Vec<SocketAddr> = acts
            .iter()
            .filter_map(|a| match a {
                Action::SendPing { to, .. } => Some(*to),
                _ => None,
            })
            .collect();
        assert_eq!(pinged, vec![addr(1), addr(2)]);
    }

    #[test]
    fn pongs_an_inbound_ping_from_a_signaled_candidate() {
        let now = Instant::now();
        let mut e = CheckEngine::new(false, now, 7);
        e.set_remote_candidates(&[addr(1)], now);
        let acts = e.on_ping(
            addr(1),
            Probe {
                tx_id: 42,
                nominate: false,
            },
            now,
        );
        assert!(acts.iter().any(
            |a| matches!(a, Action::SendPong { to, probe } if *to == addr(1) && probe.tx_id == 42)
        ));
    }

    #[test]
    fn controlling_nominates_after_a_matching_pong() {
        let now = Instant::now();
        let mut e = CheckEngine::new(true, now, 7);
        let ping = e.set_remote_candidates(&[addr(1)], now);
        let tx = match &ping[0] {
            Action::SendPing { probe, .. } => probe.tx_id,
            _ => panic!("expected a ping"),
        };
        let acts = e.on_pong(
            addr(1),
            Probe {
                tx_id: tx,
                nominate: false,
            },
            now,
        );
        assert_eq!(e.active(), Some(addr(1)));
        assert!(acts
            .iter()
            .any(|a| matches!(a, Action::SetActiveDirect(Some(x)) if *x == addr(1))));
        assert!(acts.iter().any(
            |a| matches!(a, Action::SendPing { to, probe } if *to == addr(1) && probe.nominate)
        ));
    }

    #[test]
    fn controlled_validates_but_does_not_nominate() {
        let now = Instant::now();
        let mut e = CheckEngine::new(false, now, 7);
        let ping = e.set_remote_candidates(&[addr(1)], now);
        let tx = match &ping[0] {
            Action::SendPing { probe, .. } => probe.tx_id,
            _ => panic!(),
        };
        let acts = e.on_pong(
            addr(1),
            Probe {
                tx_id: tx,
                nominate: false,
            },
            now,
        );
        assert_eq!(e.active(), None, "controlled side waits for a nomination");
        assert!(acts.is_empty());
    }

    #[test]
    fn controlled_accepts_a_nomination_ping() {
        let now = Instant::now();
        let mut e = CheckEngine::new(false, now, 7);
        e.set_remote_candidates(&[addr(1)], now);
        let acts = e.on_ping(
            addr(1),
            Probe {
                tx_id: 7,
                nominate: true,
            },
            now,
        );
        assert_eq!(e.active(), Some(addr(1)));
        assert!(acts
            .iter()
            .any(|a| matches!(a, Action::SetActiveDirect(Some(x)) if *x == addr(1))));
    }

    #[test]
    fn downgrades_to_relay_after_path_timeout() {
        let t0 = Instant::now();
        let mut e = CheckEngine::new(false, t0, 7);
        e.set_remote_candidates(&[addr(1)], t0);
        e.on_ping(
            addr(1),
            Probe {
                tx_id: 7,
                nominate: true,
            },
            t0,
        );
        assert_eq!(e.active(), Some(addr(1)));
        let acts = e.on_tick(t0 + PATH_TIMEOUT + Duration::from_secs(1));
        assert_eq!(e.active(), None);
        assert!(acts
            .iter()
            .any(|a| matches!(a, Action::SetActiveDirect(None))));
    }

    #[test]
    fn keepalives_the_active_path() {
        let t0 = Instant::now();
        let mut e = CheckEngine::new(false, t0, 7);
        e.set_remote_candidates(&[addr(1)], t0);
        e.on_ping(
            addr(1),
            Probe {
                tx_id: 7,
                nominate: true,
            },
            t0,
        );
        let acts = e.on_tick(t0 + DIRECT_KEEPALIVE + Duration::from_millis(1));
        assert!(acts
            .iter()
            .any(|a| matches!(a, Action::SendPing { to, .. } if *to == addr(1))));
    }

    #[test]
    fn re_pings_the_pair_after_a_timeout_downgrade() {
        let t0 = Instant::now();
        let mut e = CheckEngine::new(false, t0, 7);
        e.set_remote_candidates(&[addr(1)], t0);
        // Nominate a path (controlled side accepts a nomination ping).
        e.on_ping(
            addr(1),
            Probe {
                tx_id: 7,
                nominate: true,
            },
            t0,
        );
        assert_eq!(e.active(), Some(addr(1)));
        // Path goes silent -> downgrade.
        let down = e.on_tick(t0 + PATH_TIMEOUT + Duration::from_secs(1));
        assert!(down
            .iter()
            .any(|a| matches!(a, Action::SetActiveDirect(None))));
        assert_eq!(e.active(), None);
        // A later tick must re-ping the (now-unvalidated) pair so the path can recover.
        let later =
            t0 + PATH_TIMEOUT + Duration::from_secs(1) + CHECK_INTERVAL + Duration::from_millis(1);
        let acts = e.on_tick(later);
        assert!(
            acts.iter()
                .any(|a| matches!(a, Action::SendPing { to, .. } if *to == addr(1))),
            "the pair must be re-pinged after a downgrade so the direct path can recover"
        );
    }

    #[test]
    fn ignores_probes_from_unsignaled_addresses() {
        let now = Instant::now();
        let mut e = CheckEngine::new(false, now, 7);
        let acts = e.on_ping(
            addr(66),
            Probe {
                tx_id: 1,
                nominate: true,
            },
            now,
        );
        assert!(acts.is_empty(), "no pong, no state for strangers");
        assert_eq!(
            e.active(),
            None,
            "an unsignaled nomination must not steer the path"
        );
    }

    #[test]
    fn tx_ids_are_unpredictable_not_sequential() {
        let now = Instant::now();
        let mut e = CheckEngine::new(false, now, 7);
        let acts = e.set_remote_candidates(&[addr(1), addr(2), addr(3)], now);
        let ids: Vec<u64> = acts
            .iter()
            .filter_map(|a| match a {
                Action::SendPing { probe, .. } => Some(probe.tx_id),
                _ => None,
            })
            .collect();
        assert_eq!(ids.len(), 3);
        assert!(
            ids.windows(2).all(|w| w[1] != w[0] + 1),
            "ids must not be sequential: {ids:?}"
        );
        let mut e2 = CheckEngine::new(false, now, 8);
        let acts2 = e2.set_remote_candidates(&[addr(1)], now);
        let id2 = match &acts2[0] {
            Action::SendPing { probe, .. } => probe.tx_id,
            _ => panic!("expected a ping"),
        };
        assert_ne!(ids[0], id2, "different seeds yield different id streams");
    }

    #[test]
    fn remote_candidate_set_is_capped() {
        let now = Instant::now();
        let mut e = CheckEngine::new(false, now, 7);
        let addrs: Vec<SocketAddr> = (1..=40).map(addr).collect();
        let acts = e.set_remote_candidates(&addrs, now);
        assert_eq!(acts.len(), MAX_REMOTE_CANDIDATES);
        let more: Vec<SocketAddr> = (41..=80).map(addr).collect();
        assert!(e.set_remote_candidates(&more, now).is_empty());
    }
}
