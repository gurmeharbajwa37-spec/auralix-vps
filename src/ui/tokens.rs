//! Design tokens: colors, icons and progress bars shared by every card.

use poise::serenity_prelude as serenity;

/// Accent color (brand indigo).
pub const ACCENT: u32 = 0x5B5FEF;
/// Success green.
pub const SUCCESS: u32 = 0x2ECC71;
/// Warning amber.
pub const WARNING: u32 = 0xF1C40F;
/// Error red.
pub const ERROR: u32 = 0xE74C3C;
/// Neutral info gray-blue.
pub const INFO: u32 = 0x3498DB;
/// Suspended purple.
pub const SUSPENDED: u32 = 0x9B59B6;

/// Status icons used in VPS and node cards.
pub mod icons {
    /// Running.
    pub const RUNNING: &str = "\u{25B6}";
    /// Stopped.
    pub const STOPPED: &str = "\u{23F9}";
    /// Suspended.
    pub const SUSPENDED: &str = "\u{26D4}";
    /// Creating / working.
    pub const WORKING: &str = "\u{23F3}";
    /// Failed.
    pub const FAILED: &str = "\u{26A0}";
    /// Deleted.
    pub const DELETED: &str = "\u{1F5D1}";
    /// Healthy.
    pub const HEALTHY: &str = "\u{1F49A}";
    /// Unhealthy.
    pub const UNHEALTHY: &str = "\u{1F494}";
    /// Info dot.
    pub const DOT: &str = "\u{2022}";
}

/// Build a unicode progress bar with block characters.
pub fn progress_bar(pct: f64, width: usize) -> String {
    let pct = pct.clamp(0.0, 100.0);
    let filled = ((pct / 100.0) * width as f64).round() as usize;
    let filled = filled.min(width);
    let empty = width - filled;
    let bar: String = "\u{2588}".repeat(filled);
    let rest: String = "\u{2591}".repeat(empty);
    format!("[{bar}{rest}] {pct:.0}%")
}

/// Pick a color for a lifecycle status string.
pub fn color_for_status(status: &str) -> u32 {
    match status {
        "running" => SUCCESS,
        "stopped" => INFO,
        "suspended" => SUSPENDED,
        "creating" | "migrating" | "restoring" | "cloning" => WARNING,
        "failed" | "error" => ERROR,
        "deleted" => 0x7F8C8D,
        _ => ACCENT,
    }
}

/// Pick an icon for a lifecycle status string.
pub fn icon_for_status(status: &str) -> &'static str {
    match status {
        "running" => icons::RUNNING,
        "stopped" => icons::STOPPED,
        "suspended" => icons::SUSPENDED,
        "creating" | "migrating" | "restoring" | "cloning" => icons::WORKING,
        "failed" | "error" => icons::FAILED,
        "deleted" => icons::DELETED,
        _ => icons::DOT,
    }
}

/// Title-case label for a lifecycle status string.
pub fn status_label(status: &str) -> &'static str {
    match status {
        "running" => "Running",
        "stopped" => "Stopped",
        "suspended" => "Suspended",
        "creating" => "Creating",
        "migrating" => "Migrating",
        "restoring" => "Restoring",
        "cloning" => "Cloning",
        "failed" | "error" => "Failed",
        "deleted" => "Deleted",
        _ => "Unknown",
    }
}

/// Colored-dot emoji for a lifecycle status string (premium status cards).
pub fn status_dot(status: &str) -> &'static str {
    match status {
        "running" => "\u{1F7E2}", // green circle
        "creating" | "migrating" | "restoring" | "cloning" => "\u{1F7E1}", // yellow
        "suspended" => "\u{1F7E3}", // purple
        "failed" | "error" => "\u{1F534}", // red
        "stopped" => "\u{26AB}",  // black circle
        "deleted" => "\u{26AA}",  // white circle
        _ => "\u{26AA}",
    }
}

/// Render an expiry countdown like "in 29d 4h" or "expired 2d ago".
pub fn countdown(expires_at: i64, now_ts: i64) -> String {
    let diff = expires_at - now_ts;
    if diff <= 0 {
        let ago = -diff;
        return format!("expired {}d {}h ago", ago / 86400, (ago % 86400) / 3600);
    }
    if diff > 86400 * 365 {
        return "no expiry".into();
    }
    let days = diff / 86400;
    let hours = (diff % 86400) / 3600;
    if days > 0 {
        format!("in {days}d {hours}h")
    } else {
        format!("in {hours}h {}m", (diff % 3600) / 60)
    }
}

/// Format bytes as a human string.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Consistent footer text.
pub fn footer(section: &str, brand: &str) -> serenity::CreateEmbedFooter {
    serenity::CreateEmbedFooter::new(format!("{brand} \u{2022} {section}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bars_render() {
        let bar = progress_bar(50.0, 10);
        assert!(bar.contains("50%"));
        assert_eq!(progress_bar(0.0, 5).matches('\u{2588}').count(), 0);
        assert_eq!(progress_bar(100.0, 5).matches('\u{2588}').count(), 5);
        assert_eq!(progress_bar(150.0, 5).matches('\u{2588}').count(), 5);
    }

    #[test]
    fn countdown_math() {
        let now = 1_700_000_000;
        assert_eq!(countdown(now + 86400 * 30, now), "in 30d 0h");
        assert_eq!(countdown(now + 3600 * 3, now), "in 3h 0m");
        assert_eq!(countdown(now - 86400 * 2, now), "expired 2d 0h ago");
        assert_eq!(countdown(now + 86400 * 4000, now), "no expiry");
    }

    #[test]
    fn status_labels_and_dots() {
        assert_eq!(status_label("running"), "Running");
        assert_eq!(status_label("creating"), "Creating");
        assert_eq!(status_label("bogus"), "Unknown");
        assert_eq!(status_dot("running"), "\u{1F7E2}");
        assert_eq!(status_dot("creating"), "\u{1F7E1}");
        assert_eq!(status_dot("failed"), "\u{1F534}");
    }

    #[test]
    fn status_colors() {
        assert_eq!(color_for_status("running"), SUCCESS);
        assert_eq!(icon_for_status("running"), icons::RUNNING);
        assert_eq!(icon_for_status("unknown"), icons::DOT);
    }

    #[test]
    fn human_bytes_works() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(3 * 1024 * 1024), "3.0 MiB");
    }
}
