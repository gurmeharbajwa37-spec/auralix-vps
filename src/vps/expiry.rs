//! Expiration math shared by renewal, warnings and enforcement tasks.

use chrono::{DateTime, Duration, Utc};

/// Compute a new expiry timestamp from now + days.
pub fn compute_expiry(now: DateTime<Utc>, days: i64) -> i64 {
    (now + Duration::days(days.max(1))).timestamp()
}

/// Extend an existing expiry (from max(now, current)) by days.
pub fn extend_expiry(current: Option<i64>, now: DateTime<Utc>, days: i64) -> i64 {
    let base = current
        .filter(|ts| *ts > now.timestamp())
        .unwrap_or_else(|| now.timestamp());
    (DateTime::from_timestamp(base, 0).unwrap_or(now) + Duration::days(days.max(1))).timestamp()
}

/// Days remaining until expiry (negative when expired).
pub fn days_until(expires_at: i64, now: DateTime<Utc>) -> f64 {
    (expires_at - now.timestamp()) as f64 / 86400.0
}

/// Whether the VPS is expired at `now`.
pub fn is_expired(expires_at: i64, now: DateTime<Utc>) -> bool {
    expires_at <= now.timestamp()
}

/// Whether the VPS is inside the warning window.
pub fn in_warning_window(expires_at: i64, now: DateTime<Utc>, warning_days: i64) -> bool {
    let remaining = days_until(expires_at, now);
    remaining <= warning_days as f64 && remaining > 0.0
}

/// Whether the VPS has no expiry (permanent).
pub fn is_permanent(expires_at: Option<i64>) -> bool {
    expires_at.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ts: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(ts, 0).unwrap()
    }

    #[test]
    fn expiry_math() {
        let now = at(1_700_000_000);
        assert_eq!(compute_expiry(now, 30), now.timestamp() + 30 * 86400);
        assert_eq!(compute_expiry(now, 0), now.timestamp() + 86400);
    }

    #[test]
    fn extend_from_future() {
        let now = at(1_700_000_000);
        let future = now.timestamp() + 10 * 86400;
        assert_eq!(extend_expiry(Some(future), now, 30), future + 30 * 86400);
        // Expired VPS extends from now.
        let past = now.timestamp() - 1000;
        assert_eq!(
            extend_expiry(Some(past), now, 30),
            now.timestamp() + 30 * 86400
        );
        // No expiry extends from now.
        assert_eq!(extend_expiry(None, now, 5), now.timestamp() + 5 * 86400);
    }

    #[test]
    fn warning_window() {
        let now = at(1_700_000_000);
        let in_12h = now.timestamp() + 43200;
        assert!(in_warning_window(in_12h, now, 1));
        let in_3d = now.timestamp() + 3 * 86400;
        assert!(!in_warning_window(in_3d, now, 1));
        assert!(!in_warning_window(now.timestamp() - 100, now, 1));
        assert!(is_expired(now.timestamp() - 1, now));
    }

    #[test]
    fn permanent() {
        assert!(is_permanent(None));
        assert!(!is_permanent(Some(123)));
    }
}
