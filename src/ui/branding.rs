//! Runtime branding assets shared by every card.
//!
//! The icon URL is installed once at startup from configuration; every embed
//! reads it from here so no individual command needs to know about branding.

use std::sync::OnceLock;

/// Snapshot of the configured branding assets.
#[derive(Debug, Default, Clone)]
pub struct Branding {
    /// Author icon (public image URL) rendered beside every card title.
    pub author_icon_url: Option<String>,
}

static BRANDING: OnceLock<Branding> = OnceLock::new();

/// Install the branding snapshot. Called once during startup; later calls are
/// ignored so the value stays stable for the life of the process.
pub fn init(author_icon_url: Option<String>) {
    let _ = BRANDING.set(Branding { author_icon_url });
}

/// The configured author icon, if one was provided.
pub fn author_icon() -> Option<&'static str> {
    BRANDING.get().and_then(|b| b.author_icon_url.as_deref())
}

/// The animated Auralix brand logo (the same asset as the card author icon).
///
/// Used as a premium thumbnail on headline cards such as the `&manage` panel,
/// in place of a per-status badge.
pub fn brand_logo() -> Option<&'static str> {
    author_icon()
}

/// Lifecycle statuses that have a dedicated animated icon.
const STATUS_ICONS: &[&str] = &["running", "stopped", "suspended", "creating", "failed"];

/// Animated status icon for a lifecycle status.
///
/// The status GIFs are hosted in the same asset directory as the brand icon,
/// so the URL is derived from the brand icon's directory. Returns `None` for
/// unknown statuses or when no icon URL is configured.
pub fn status_icon(status: &str) -> Option<String> {
    if !STATUS_ICONS.contains(&status) {
        return None;
    }
    let base = author_icon()?;
    let (dir, _) = base.rsplit_once('/')?;
    Some(format!("{dir}/{status}.gif"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branding_snapshot_holds_the_icon() {
        // `init` is set-once per process, so exercise the struct directly.
        let b = Branding {
            author_icon_url: Some("https://example.com/icon.gif".into()),
        };
        assert_eq!(
            b.author_icon_url.as_deref(),
            Some("https://example.com/icon.gif")
        );
        assert!(Branding::default().author_icon_url.is_none());
    }
}
