//! Custom icon resolution for buttons and inline card text.
//!
//! Icons are uploaded once as **application emoji** (owned by the bot), so a
//! single set works in every guild *and* in DMs — no per-guild uploads and no
//! Unicode fallback needed. Ids are fetched lazily from Discord and cached in
//! memory; when an icon is missing the caller falls back to plain text (no
//! emoji), keeping the "no emoji" guarantee.
//!
//! Icon names are stable (`aur_start`, `aur_stop`, ...); only the ids come from
//! Discord at runtime.

use std::collections::HashMap;
use std::sync::OnceLock;

use parking_lot::RwLock;
use poise::serenity_prelude as serenity;

/// Prefix shared by every icon uploaded by the bot.
pub const EMOJI_PREFIX: &str = "aur_";

static CACHE: OnceLock<RwLock<HashMap<String, String>>> = OnceLock::new();

fn cache() -> &'static RwLock<HashMap<String, String>> {
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Whether the application-emoji cache has been populated at least once.
fn loaded() -> bool {
    !cache().read().is_empty()
}

/// Cheap, guild-independent icon context used while building buttons/cards.
///
/// Application emoji are global, so the guild is irrelevant; the constructors
/// are kept so existing call sites read naturally.
#[derive(Clone, Copy, Default)]
pub struct Icons;

impl Icons {
    /// No special context: resolves from the global application-emoji cache.
    pub fn none() -> Self {
        Icons
    }

    /// Resolve icons for a guild id (application emoji are global, so this is
    /// equivalent to [`Icons::none`]).
    pub fn for_guild_id(_guild: Option<u64>) -> Self {
        Icons
    }

    /// Resolve icons for a serenity guild id (see [`Icons::for_guild_id`]).
    pub fn for_guild(_guild: Option<serenity::GuildId>) -> Self {
        Icons
    }

    /// The custom emoji reaction for `key` (`start`, `stop`, ...), if the
    /// application-emoji cache contains it.
    pub fn custom(&self, key: &str) -> Option<serenity::ReactionType> {
        let name = format!("{EMOJI_PREFIX}{key}");
        let id = cache().read().get(&name)?.parse::<u64>().ok()?;
        Some(serenity::ReactionType::Custom {
            animated: false,
            id: serenity::EmojiId::new(id),
            name: Some(name),
        })
    }

    /// Guild-aware Discord emoji markdown for use inside embed text.
    ///
    /// Returns `<:aur_key:id>` when the icon is cached, otherwise the
    /// `fallback` string. Pass a non-emoji fallback to keep output emoji-free.
    pub fn markdown(&self, key: &str, fallback: &str) -> String {
        let name = format!("{EMOJI_PREFIX}{key}");
        match cache().read().get(&name) {
            Some(id) => format!("<:{name}:{id}>"),
            None => fallback.to_string(),
        }
    }

    /// Build a button with `label` and the icon identified by `key`.
    ///
    /// Uses the application emoji when available; otherwise renders the label
    /// alone (plain text, no emoji). The `fallback` argument is retained for
    /// call-site compatibility but intentionally not rendered.
    pub fn button(
        &self,
        custom_id: impl Into<String>,
        key: &str,
        _fallback: &str,
        label: &str,
    ) -> serenity::CreateButton {
        let button = serenity::CreateButton::new(custom_id);
        match self.custom(key) {
            Some(reaction) => button.emoji(reaction).label(label),
            None => button.label(label),
        }
    }
}

/// Map a lifecycle status to the icon key that represents it.
pub fn status_icon_key(status: &str) -> &'static str {
    match status {
        "running" => "start",
        "stopped" => "stop",
        "suspended" => "suspended",
        "creating" | "migrating" | "restoring" | "cloning" => "working",
        "failed" | "error" => "error",
        "deleted" => "cancel",
        _ => "info",
    }
}

/// Resolve an icon key to Discord emoji markdown for inline embed text.
///
/// Returns `<:aur_key:id>` when the icon is cached, or an empty string
/// otherwise so output stays emoji-free. Use this anywhere a card needs an
/// icon without threading an [`Icons`] instance through.
pub fn icon(key: &str) -> String {
    let name = format!("{EMOJI_PREFIX}{key}");
    match cache().read().get(&name) {
        Some(id) => format!("<:{name}:{id}>"),
        None => String::new(),
    }
}

/// Like [`icon`], but appends a single trailing space so it can prefix text
/// cleanly (`"<:aur_x:1> Label"`), collapsing to just `"Label"` when absent.
pub fn icon_spaced(key: &str) -> String {
    let name = format!("{EMOJI_PREFIX}{key}");
    match cache().read().get(&name) {
        Some(id) => format!("<:{name}:{id}> "),
        None => String::new(),
    }
}

/// Ensure the application-emoji cache is populated, fetching it once if needed.
///
/// Cheap on every call after the first: a single emptiness check. Safe to call
/// with no arguments; on failure the cache stays empty and buttons render as
/// plain text until the next attempt.
pub async fn ensure(http: &serenity::Http) {
    if loaded() {
        return;
    }
    refresh(http).await;
}

/// Fetch the application's emoji set and replace the cached entry.
pub async fn refresh(http: &serenity::Http) {
    let Ok(emojis) = http.get_application_emojis().await else {
        return;
    };
    let map: HashMap<String, String> = emojis
        .into_iter()
        .filter(|emoji| emoji.name.starts_with(EMOJI_PREFIX))
        .map(|emoji| (emoji.name.clone(), emoji.id.get().to_string()))
        .collect();
    *cache().write() = map;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cache is global process state; serialize the tests that mutate it so
    /// they cannot race each other under parallel test execution.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn prime(entries: &[(&str, &str)]) {
        let map = entries
            .iter()
            .map(|(name, id)| ((*name).to_string(), (*id).to_string()))
            .collect();
        *cache().write() = map;
    }

    #[test]
    fn custom_emoji_is_used_when_cached() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        prime(&[("aur_start", "123456789012345678")]);
        let icons = Icons::none();
        let json = serde_json::to_string(&icons.button(
            "aur:vps:start:vps-1",
            "start",
            "\u{25B6}\u{FE0F}",
            "Start",
        ))
        .expect("json");
        assert!(json.contains("\"label\":\"Start\""), "{json}");
        assert!(json.contains("123456789012345678"), "{json}");
        // A key that is not cached renders as plain text (no emoji fallback).
        let json = serde_json::to_string(&icons.button(
            "aur:vps:stop:vps-1",
            "stop",
            "\u{23F9}\u{FE0F}",
            "Stop",
        ))
        .expect("json");
        assert!(json.contains("\"label\":\"Stop\""), "{json}");
        assert!(!json.contains('\u{23F9}'), "{json}");
    }

    #[test]
    fn missing_icon_renders_plain_text() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        prime(&[]);
        let icons = Icons::none();
        let json = serde_json::to_string(&icons.button(
            "aur:vps:start:vps-1",
            "start",
            "\u{25B6}\u{FE0F}",
            "Start",
        ))
        .expect("json");
        assert!(json.contains("\"label\":\"Start\""), "{json}");
        assert!(!json.contains("emoji"), "{json}");
        assert!(icons.custom("start").is_none());
    }

    #[test]
    fn markdown_uses_cached_id() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        prime(&[("aur_help", "999888777666555444")]);
        let icons = Icons::none();
        assert_eq!(
            icons.markdown("help", "?"),
            "<:aur_help:999888777666555444>"
        );
        assert_eq!(icons.markdown("nope", "fallback"), "fallback");
    }
}
