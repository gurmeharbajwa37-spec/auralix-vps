//! Runtime branding assets shared by every card.
//!
//! The icon URL is installed once at startup from configuration; every embed
//! reads it from here so no individual command needs to know about branding.
//!
//! To stop users from copying the raw asset URLs out of bot messages, the
//! brand logo and status GIFs are downloaded once at startup and sent as
//! Discord **attachments** referenced through `attachment://` — the message
//! payload never contains the source URL. If an asset cannot be loaded the
//! card simply renders without the image rather than falling back to the URL.

use std::collections::HashMap;
use std::sync::OnceLock;

use parking_lot::RwLock;
use poise::serenity_prelude as serenity;

/// Snapshot of the configured branding assets.
#[derive(Debug, Default, Clone)]
pub struct Branding {
    /// Author icon (public image URL) rendered beside every card title.
    pub author_icon_url: Option<String>,
}

static BRANDING: OnceLock<Branding> = OnceLock::new();
/// Downloaded assets keyed by `brand` or a lifecycle status name.
static ASSETS: OnceLock<RwLock<HashMap<String, serenity::CreateAttachment>>> = OnceLock::new();

fn assets() -> &'static RwLock<HashMap<String, serenity::CreateAttachment>> {
    ASSETS.get_or_init(|| RwLock::new(HashMap::new()))
}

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

/// Download the brand logo and status icons once as attachments so cards can
/// reference them without exposing their source URLs. Best-effort: failures
/// leave the corresponding asset absent (no fallback to the raw URL).
pub async fn load_assets(http: &serenity::Http) {
    let mut map: HashMap<String, serenity::CreateAttachment> = HashMap::new();
    if let Some(url) = author_icon() {
        match serenity::CreateAttachment::url(http, url).await {
            Ok(att) => {
                map.insert("brand".to_string(), att);
            }
            Err(e) => tracing::warn!(target: "branding", "failed to load brand logo: {e}"),
        }
    }
    for status in STATUS_ICONS {
        let Some(url) = status_icon(status) else {
            continue;
        };
        match serenity::CreateAttachment::url(http, &url).await {
            Ok(att) => {
                map.insert((*status).to_string(), att);
            }
            Err(e) => tracing::debug!(
                target: "branding",
                status,
                "failed to load status icon: {e}"
            ),
        }
    }
    *assets().write() = map;
}

fn attachment(key: &str) -> Option<(serenity::CreateAttachment, String)> {
    let att = assets().read().get(key).cloned()?;
    let reference = format!("attachment://{}", att.filename);
    Some((att, reference))
}

/// The brand logo as `(attachment, "attachment://<filename>")` for use as an
/// embed thumbnail/image. `None` until [`load_assets`] has succeeded.
pub fn brand_attachment() -> Option<(serenity::CreateAttachment, String)> {
    attachment("brand")
}

/// The status icon for `status` as `(attachment, reference)`. `None` when the
/// status has no asset or assets have not been loaded yet.
pub fn status_attachment(status: &str) -> Option<(serenity::CreateAttachment, String)> {
    attachment(status)
}

/// Every loaded status icon as `(status, attachment)` in lifecycle order.
pub fn status_attachments() -> Vec<(&'static str, serenity::CreateAttachment)> {
    let guard = assets().read();
    STATUS_ICONS
        .iter()
        .filter_map(|status| guard.get(*status).cloned().map(|att| (*status, att)))
        .collect()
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
