//! VPS health score: 0-100 derived from CPU, RAM, disk, network and uptime.

/// Compute a health score from live metrics.
///
/// Penalties:
/// - CPU above 70%: 0.35 points per percent over.
/// - Memory above 70%: 0.30 points per percent over.
/// - Disk above 80%: 0.25 points per percent over.
/// - Sustained throughput above 100 MiB/s: small penalty (network pressure).
/// - Uptime under 60s: flapping penalty.
pub fn health_score(
    cpu_pct: f64,
    mem_pct: f64,
    disk_pct: f64,
    net_mib_per_s: f64,
    uptime_s: i64,
) -> u8 {
    let mut score = 100.0f64;
    score -= 0.35 * (cpu_pct - 70.0).max(0.0);
    score -= 0.30 * (mem_pct - 70.0).max(0.0);
    score -= 0.25 * (disk_pct - 80.0).max(0.0);
    score -= 5.0 * (net_mib_per_s - 100.0).max(0.0) / 100.0;
    if uptime_s < 60 {
        score -= 5.0;
    }
    score.round().clamp(0.0, 100.0) as u8
}

/// Label for a score.
pub fn score_label(score: u8) -> &'static str {
    match score {
        0..=39 => "critical",
        40..=59 => "degraded",
        60..=79 => "fair",
        80..=94 => "good",
        _ => "excellent",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn perfect_metrics_score_100() {
        assert_eq!(health_score(5.0, 20.0, 30.0, 0.0, 10_000), 100);
    }

    #[test]
    fn overload_reduces_score() {
        let hot = health_score(100.0, 100.0, 100.0, 0.0, 10_000);
        assert!(hot < 80, "hot={hot}");
        let mid = health_score(80.0, 75.0, 85.0, 0.0, 10_000);
        assert!(mid < 100 && mid > hot, "mid={mid}");
    }

    #[test]
    fn clamps_to_range() {
        assert_eq!(health_score(200.0, 200.0, 200.0, 10_000.0, 0), 0);
        assert_eq!(health_score(0.0, 0.0, 0.0, 0.0, 0), 95);
    }

    #[test]
    fn labels_match_bands() {
        assert_eq!(score_label(10), "critical");
        assert_eq!(score_label(50), "degraded");
        assert_eq!(score_label(70), "fair");
        assert_eq!(score_label(90), "good");
        assert_eq!(score_label(100), "excellent");
    }
}
