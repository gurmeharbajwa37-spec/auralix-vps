//! Per-user and per-command rate limiting with sliding windows.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// Sliding-window rate limiter keyed by (user, bucket).
#[derive(Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<(u64, String), Vec<Instant>>>,
}

impl RateLimiter {
    /// Create an empty limiter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Attempt to consume one slot. Returns remaining retry delay on denial.
    ///
    /// `bucket` is usually the command name; `limit` hits per `window`.
    pub fn check(
        &self,
        user_id: u64,
        bucket: &str,
        limit: u32,
        window: Duration,
    ) -> Option<Duration> {
        let mut buckets = self.buckets.lock();
        let now = Instant::now();
        let key = (user_id, bucket.to_string());
        let hits = buckets.entry(key).or_default();
        hits.retain(|t| now.duration_since(*t) < window);
        if hits.len() >= limit as usize {
            let oldest = hits[0];
            return Some(window.saturating_sub(now.duration_since(oldest)));
        }
        hits.push(now);
        None
    }

    /// Remove all state for a user (e.g. after an admin pardon).
    pub fn clear_user(&self, user_id: u64) {
        let mut buckets = self.buckets.lock();
        buckets.retain(|(uid, _), _| *uid != user_id);
    }

    /// Number of tracked keys (tests).
    pub fn tracked(&self) -> usize {
        self.buckets.lock().len()
    }
}

static SHARED: OnceLock<RateLimiter> = OnceLock::new();

/// Get the shared rate limiter.
pub fn shared() -> &'static RateLimiter {
    SHARED.get_or_init(RateLimiter::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_within_limit() {
        let rl = RateLimiter::new();
        for _ in 0..3 {
            assert!(rl.check(1, "ping", 3, Duration::from_secs(10)).is_none());
        }
        assert!(rl.check(1, "ping", 3, Duration::from_secs(10)).is_some());
    }

    #[test]
    fn separate_buckets_and_users() {
        let rl = RateLimiter::new();
        assert!(rl.check(1, "cmd", 1, Duration::from_secs(10)).is_none());
        assert!(rl.check(1, "other", 1, Duration::from_secs(10)).is_none());
        assert!(rl.check(2, "cmd", 1, Duration::from_secs(10)).is_none());
        assert!(rl.check(1, "cmd", 1, Duration::from_secs(10)).is_some());
    }

    #[test]
    fn clear_user_resets() {
        let rl = RateLimiter::new();
        assert!(rl.check(5, "cmd", 1, Duration::from_secs(10)).is_none());
        assert!(rl.check(5, "cmd", 1, Duration::from_secs(10)).is_some());
        rl.clear_user(5);
        assert!(rl.check(5, "cmd", 1, Duration::from_secs(10)).is_none());
    }
}
