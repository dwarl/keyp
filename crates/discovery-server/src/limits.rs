//! Per-network limits: fixed-window request rate limiting with a bounded key map, and a cap on
//! concurrent connections.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use keyp_wire::net::Prefix;

/// Publish requests per network per minute.
pub const PUBLISH_PER_MIN: u32 = 30;
/// Mailbox Claim requests per network per minute.
pub const CLAIM_PER_MIN: u32 = 10;
/// Mailbox Open requests per network per minute.
pub const OPEN_PER_MIN: u32 = 20;
/// Mailbox Open requests per network per minute that found no cell or a full one.
pub const FAILED_OPEN_PER_MIN: u32 = 10;
/// Distinct networks tracked per limiter; the oldest is dropped beyond this.
pub const MAX_KEYS: usize = 10_000;
/// Live connections (handshaking or serving) allowed per network.
pub const MAX_CONNS_PER_PREFIX: usize = 16;

const WINDOW_SECS: u64 = 60;

#[derive(Debug)]
pub struct RateLimiter {
    limit: u32,
    max_keys: usize,
    /// Per network: (window index, requests counted in it).
    counts: HashMap<Prefix, (u64, u32)>,
    /// Insertion order, for dropping the oldest key.
    order: VecDeque<Prefix>,
}

impl RateLimiter {
    pub fn new(limit_per_min: u32, max_keys: usize) -> Self {
        Self {
            limit: limit_per_min,
            max_keys,
            counts: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Count one request from `prefix`; false once it is over the limit for this minute.
    pub fn check(&mut self, prefix: Prefix, now_unix: u64) -> bool {
        let window = now_unix / WINDOW_SECS;
        if !self.counts.contains_key(&prefix) {
            if self.counts.len() >= self.max_keys {
                if let Some(oldest) = self.order.pop_front() {
                    self.counts.remove(&oldest);
                }
            }
            self.order.push_back(prefix);
        }
        let entry = self.counts.entry(prefix).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        if entry.1 >= self.limit {
            return false;
        }
        entry.1 += 1;
        true
    }

    /// Whether `prefix` has already used up this minute's budget (counts nothing).
    pub fn exceeded(&self, prefix: Prefix, now_unix: u64) -> bool {
        matches!(self.counts.get(&prefix),
            Some(&(w, n)) if w == now_unix / WINDOW_SECS && n >= self.limit)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.counts.len()
    }
}

/// Counts live connections per network; a [`ConnGuard`] releases its slot on drop.
#[derive(Debug, Clone, Default)]
pub struct ConnLimiter {
    live: Arc<Mutex<HashMap<Prefix, usize>>>,
}

#[derive(Debug)]
pub struct ConnGuard {
    live: Arc<Mutex<HashMap<Prefix, usize>>>,
    prefix: Prefix,
}

impl ConnLimiter {
    pub fn try_acquire(&self, prefix: Prefix, max: usize) -> Option<ConnGuard> {
        let mut live = self.live.lock().expect("conn limiter poisoned");
        let n = live.entry(prefix).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(ConnGuard {
            live: self.live.clone(),
            prefix,
        })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = live.get_mut(&self.prefix) {
            *n -= 1;
            if *n == 0 {
                live.remove(&self.prefix);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyp_wire::net::prefix;

    fn p(s: &str) -> Prefix {
        prefix(s.parse().unwrap())
    }

    #[test]
    fn allows_up_to_limit_then_blocks_until_next_window() {
        let mut l = RateLimiter::new(2, 10);
        let a = p("203.0.113.1");
        assert!(l.check(a, 120));
        assert!(l.check(a, 150));
        assert!(!l.check(a, 179));
        assert!(l.check(a, 180));
    }

    #[test]
    fn same_prefix_shares_budget_other_prefix_independent() {
        let mut l = RateLimiter::new(1, 10);
        assert!(l.check(p("203.0.113.1"), 0));
        assert!(!l.check(p("203.0.113.200"), 0));
        assert!(l.check(p("203.0.114.1"), 0));
    }

    #[test]
    fn oldest_key_dropped() {
        let mut l = RateLimiter::new(1, 2);
        let (a, b, c) = (p("10.0.1.1"), p("10.0.2.1"), p("10.0.3.1"));
        assert!(l.check(a, 0));
        assert!(l.check(b, 0));
        assert!(l.check(c, 0));
        assert_eq!(l.len(), 2);
        assert!(l.check(a, 0), "a was dropped, so its count restarted");
        assert!(!l.check(c, 0), "c is still tracked");
    }

    #[test]
    fn exceeded_reads_without_counting() {
        let mut l = RateLimiter::new(1, 10);
        let a = p("203.0.113.1");
        assert!(!l.exceeded(a, 0));
        assert!(!l.exceeded(a, 0));
        assert!(l.check(a, 0));
        assert!(l.exceeded(a, 0));
        assert!(!l.exceeded(a, 60));
    }

    #[test]
    fn conn_limiter_caps_per_prefix_and_releases_on_drop() {
        let l = ConnLimiter::default();
        let a = p("203.0.113.1");
        let guards: Vec<_> = (0..16)
            .map(|_| l.try_acquire(a, 16).expect("under cap"))
            .collect();
        assert!(l.try_acquire(p("203.0.113.9"), 16).is_none());
        assert!(l.try_acquire(p("203.0.114.1"), 16).is_some());
        drop(guards);
        assert!(l.try_acquire(a, 16).is_some());
    }
}
