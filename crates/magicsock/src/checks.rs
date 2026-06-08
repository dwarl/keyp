//! Connectivity-check state machine (ICE-lite): drives Ping/Pong probes over candidate pairs,
//! nominates a validated pair, and decides when to switch to / downgrade from the direct path.
//! Pure logic with an injected `now: Instant` — no sockets, fully unit-testable.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use keyp_wire::ice::Probe;

/// How often unvalidated candidates are (re)pinged while searching for a path.
pub const CHECK_INTERVAL: Duration = Duration::from_millis(200);
/// How often a keepalive ping is sent on the active direct path.
pub const DIRECT_KEEPALIVE: Duration = Duration::from_secs(5);
/// Drop back to the relay if the active direct path is silent this long.
pub const PATH_TIMEOUT: Duration = Duration::from_secs(10);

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
    active: Option<SocketAddr>,
    next_txid: u64,
    last_check: Instant,
    last_keepalive: Instant,
}

impl CheckEngine {
    pub fn new(controlling: bool, now: Instant) -> Self {
        Self {
            controlling,
            pairs: HashMap::new(),
            active: None,
            next_txid: 1,
            last_check: now,
            last_keepalive: now,
        }
    }

    #[allow(dead_code)] // diagnostic accessor, not yet called from outside this crate
    pub fn active(&self) -> Option<SocketAddr> {
        self.active
    }

    /// Mint a ping to `to`, recording its tx_id so a matching pong validates the pair.
    fn mint_ping(&mut self, to: SocketAddr, nominate: bool, now: Instant) -> Action {
        let tx_id = self.next_txid;
        self.next_txid += 1;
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

    /// Register the peer's candidate addresses; ping each newly-seen one.
    pub fn set_remote_candidates(&mut self, addrs: &[SocketAddr], now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        for &addr in addrs {
            if !self.pairs.contains_key(&addr) {
                actions.push(self.mint_ping(addr, false, now));
            }
        }
        actions
    }

    /// Inbound ping from `from`: always pong it; counter-ping a new peer (simultaneous open);
    /// accept a nomination (controlled side selecting the path).
    pub fn on_ping(&mut self, from: SocketAddr, probe: Probe, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        let known = self.pairs.contains_key(&from);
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
        if !known {
            actions.push(self.mint_ping(from, false, now));
        }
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
        let mut e = CheckEngine::new(false, now);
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
    fn pongs_and_counter_pings_an_inbound_ping() {
        let now = Instant::now();
        let mut e = CheckEngine::new(false, now);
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
        assert!(acts
            .iter()
            .any(|a| matches!(a, Action::SendPing { to, .. } if *to == addr(1))));
    }

    #[test]
    fn controlling_nominates_after_a_matching_pong() {
        let now = Instant::now();
        let mut e = CheckEngine::new(true, now);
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
        let mut e = CheckEngine::new(false, now);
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
        let mut e = CheckEngine::new(false, now);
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
        let mut e = CheckEngine::new(false, t0);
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
        let mut e = CheckEngine::new(false, t0);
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
        let mut e = CheckEngine::new(false, t0);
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
}
