//! Steady transfer rate and ETA: an exponential moving average over irregular samples.

use std::time::{Duration, Instant};

/// Smooths the instantaneous rate with time constant `tau`; reports nothing until `warmup` passed.
pub struct RateMeter {
    tau: Duration,
    warmup: Duration,
    start: Option<Instant>,
    last: Option<(Instant, u64)>,
    rate: Option<f64>,
}

impl RateMeter {
    pub fn new(tau: Duration, warmup: Duration) -> Self {
        Self {
            tau,
            warmup,
            start: None,
            last: None,
            rate: None,
        }
    }

    /// Record that `done` bytes in total were transferred at `now`.
    pub fn update(&mut self, now: Instant, done: u64) {
        self.start.get_or_insert(now);
        if let Some((t, d)) = self.last {
            let dt = now.saturating_duration_since(t).as_secs_f64();
            if dt <= 0.0 {
                return;
            }
            let inst = done.saturating_sub(d) as f64 / dt;
            let alpha = 1.0 - (-dt / self.tau.as_secs_f64()).exp();
            self.rate = Some(match self.rate {
                Some(r) => r + alpha * (inst - r),
                None => inst,
            });
        }
        self.last = Some((now, done));
    }

    /// Bytes per second, or `None` while warming up or before two samples.
    pub fn rate(&self) -> Option<f64> {
        let (start, (last, _)) = (self.start?, self.last?);
        if last.saturating_duration_since(start) < self.warmup {
            return None;
        }
        self.rate
    }

    /// Time to move `remaining` bytes at the current rate; `None` without a positive rate.
    pub fn eta(&self, remaining: u64) -> Option<Duration> {
        let rate = self.rate().filter(|r| *r > 0.0)?;
        Duration::try_from_secs_f64(remaining as f64 / rate).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: u64 = 1_000_000;

    fn meter() -> RateMeter {
        RateMeter::new(Duration::from_secs(10), Duration::from_secs(3))
    }

    #[test]
    fn rate_meter_converges_to_steady_rate() {
        let (mut m, t0) = (meter(), Instant::now());
        for i in 0..=300u64 {
            m.update(t0 + Duration::from_millis(100 * i), i * MB);
        }
        let r = m.rate().expect("past warm-up");
        assert!(
            (r - 10.0 * MB as f64).abs() / (10.0 * MB as f64) < 0.05,
            "{r}"
        );
    }

    #[test]
    fn rate_meter_smooths_a_spike() {
        let (mut m, t0) = (meter(), Instant::now());
        let mut done = 0;
        for i in 0..=300u64 {
            done = i * MB;
            m.update(t0 + Duration::from_millis(100 * i), done);
        }
        let before = m.rate().unwrap();
        // One tick delivers ten times the usual bytes.
        m.update(t0 + Duration::from_millis(30_100), done + 10 * MB);
        let after = m.rate().unwrap();
        assert!((after - before) / before < 0.5, "{before} -> {after}");
    }

    #[test]
    fn warmup_hides_rate() {
        let (mut m, t0) = (meter(), Instant::now());
        m.update(t0, 0);
        m.update(t0 + Duration::from_secs(1), MB);
        m.update(t0 + Duration::from_secs(2), 2 * MB);
        assert!(m.rate().is_none());
        m.update(t0 + Duration::from_secs(3), 3 * MB);
        assert!(m.rate().is_some());
    }

    #[test]
    fn rate_meter_handles_no_progress() {
        let (mut m, t0) = (meter(), Instant::now());
        for i in 0..=10u64 {
            m.update(t0 + Duration::from_secs(i), 5 * MB);
        }
        assert_eq!(m.rate(), Some(0.0));
        assert!(m.eta(MB).is_none());
    }

    #[test]
    fn rate_is_independent_of_sampling_interval() {
        let feed = |step_ms: u64| {
            let (mut m, t0) = (meter(), Instant::now());
            for i in 0..=(60_000 / step_ms) {
                let ms = i * step_ms;
                m.update(t0 + Duration::from_millis(ms), ms * 10_000);
            }
            m.rate().unwrap()
        };
        let (a, b) = (feed(100), feed(1000));
        assert!((a - b).abs() / a < 0.01, "{a} vs {b}");
    }

    #[test]
    fn zero_dt_or_backwards_done_is_harmless() {
        let (mut m, t0) = (meter(), Instant::now());
        m.update(t0, 0);
        m.update(t0 + Duration::from_secs(4), 4 * MB);
        let r = m.rate();
        m.update(t0 + Duration::from_secs(4), 9 * MB);
        assert_eq!(m.rate(), r);
        m.update(t0 + Duration::from_secs(5), MB);
        assert!(m.rate().unwrap() >= 0.0);
    }

    #[test]
    fn eta_without_rate_is_none() {
        assert!(meter().eta(MB).is_none());
    }
}
