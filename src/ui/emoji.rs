//! Per-guild custom emoji resolution for button icons.
//!
//! Custom emoji only render in the guild they belong to, so button rows must
//! ask *that* guild's emoji set. Emoji ids are fetched lazily from Discord and
//! cached per guild; when a guild has no matching emoji (or the lookup failed)
//! callers fall back to the Unicode glyph so buttons always render.
//!
//! The `aur_*` emoji are uploaded once per guild (see the icon set generator);
//! their names are stable, only the ids differ per guild.

use std::collections::HashMap;
use std::sync::OnceLock;

use parking_lot::RwLock;
use poise::serenity_prelude as serenity;

/// Prefix shared by every emoji uploaded by the bot.
pub const EMOJI_PREFIX: &str = "aur_";

static CACHE: OnceLock<RwLock<HashMap<u64, HashMap<String, String>>>> = OnceLock::new();

fn cache() -> &'static RwLock<HashMap<u64, HashMap<String, String>>> {
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Per-guild emoji snapshot used while building button rows.
///
/// `Copy` and cheap: it only remembers the guild id and resolves ids from the
/// shared cache at button-build time.
#[derive(Clone, Copy, Default)]
pub struct Icons {
    guild: Option<u64>,
}

impl Icons {
    /// No guild context (DMs or tests): always use Unicode fallbacks.
    pub fn none() -> Self {
        Self { guild: None }
    }

    /// Resolve button icons for a guild id.
    pub fn for_guild_id(guild: Option<u64>) -> Self {
        Self { guild }
    }

    /// Resolve button icons for a serenity guild id.
    pub fn for_guild(guild: Option<serenity::GuildId>) -> Self {
        Self {
            guild: guild.map(|g| g.get()),
        }
    }

    /// The custom emoji reaction for `key` (`start`, `stop`, ...) in this
    /// guild, if the guild's emoji set has been cached and contains it.
    pub fn custom(&self, key: &str) -> Option<serenity::ReactionType> {
        let guild = self.guild?;
        let name = format!("{EMOJI_PREFIX}{key}");
        let map = cache().read();
        let id = map.get(&guild)?.get(&name)?.parse::<u64>().ok()?;
        Some(serenity::ReactionType::Custom {
            animated: false,
            id: serenity::EmojiId::new(id),
            name: Some(name),
        })
    }

    /// Guild-aware Discord emoji markdown for use inside embed text.
    ///
    /// Returns `<:aur_key:id>` when this guild has the emoji cached, otherwise
    /// the Unicode `fallback` glyph.
    pub fn markdown(&self, key: &str, fallback: &str) -> String {
        let Some(guild) = self.guild else {
            return fallback.to_string();
        };
        let name = format!("{EMOJI_PREFIX}{key}");
        let map = cache().read();
        match map.get(&guild).and_then(|set| set.get(&name)) {
            Some(id) => format!("<:{name}:{id}>"),
            None => fallback.to_string(),
        }
    }

    /// Build a button with `label` and the icon identified by `key`.
    ///
    /// Uses the guild's custom emoji when available; otherwise prepends the
    /// Unicode `fallback` glyph to the label.
    pub fn button(
        &self,
        custom_id: impl Into<String>,
        key: &str,
        fallback: &str,
        label: &str,
    ) -> serenity::CreateButton {
        let button = serenity::CreateButton::new(custom_id);
        match self.custom(key) {
            Some(reaction) => button.emoji(reaction).label(label),
            None => button.label(format!("{fallback} {label}")),
        }
    }
}

/// Ensure the guild's emoji set is cached, fetching it once if needed.
///
/// Cheap on every call after the first: it is a single read-lock check. Safe
/// to call with `None` (DMs) or when the bot lacks the permission to list
/// emoji — the fallback stays in place and the lookup is retried next time.
pub async fn ensure(http: &serenity::Http, guild: Option<serenity::GuildId>) {
    let Some(guild) = guild else { return };
    if cache().read().contains_key(&guild.get()) {
        return;
    }
    refresh(http, guild).await;
}

/// Fetch a guild's emoji set and replace the cached entry.
pub async fn refresh(http: &serenity::Http, guild: serenity::GuildId) {
    let Ok(emojis) = http.get_emojis(guild).await else {
        return;
    };
    let set: HashMap<String, String> = emojis
        .into_iter()
        .filter(|emoji| emoji.name.starts_with(EMOJI_PREFIX))
        .map(|emoji| (emoji.name.clone(), emoji.id.get().to_string()))
        .collect();
    cache().write().insert(guild.get(), set);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn remember_test_guild(guild: u64, entries: &[(&str, &str)]) {
        let set = entries
            .iter()
            .map(|(name, id)| ((*name).to_string(), (*id).to_string()))
            .collect();
        cache().write().insert(guild, set);
    }

    #[test]
    fn custom_emoji_is_used_when_cached() {
        let guild = 990_000_000_000_000_101;
        remember_test_guild(guild, &[("aur_start", "123456789012345678")]);
        let icons = Icons::for_guild_id(Some(guild));
        let json = serde_json::to_string(&icons.button(
            "aur:vps:start:vps-1",
            "start",
            "\u{25B6}\u{FE0F}",
            "Start",
        ))
        .expect("json");
        assert!(json.contains("\"label\":\"Start\""), "{json}");
        assert!(json.contains("123456789012345678"), "{json}");
        assert!(!json.contains('\u{25B6}'), "{json}");
        // A key the guild does not have falls back to Unicode.
        let json = serde_json::to_string(&icons.button(
            "aur:vps:stop:vps-1",
            "stop",
            "\u{23F9}\u{FE0F}",
            "Stop",
        ))
        .expect("json");
        assert!(
            json.contains("\"label\":\"\u{23F9}\u{FE0F} Stop\""),
            "{json}"
        );
        cache().write().remove(&guild);
    }

    #[test]
    fn button_rows_use_custom_emoji_for_a_primed_guild() {
        let guild = 990_000_000_000_000_102;
        remember_test_guild(
            guild,
            &[
                ("aur_start", "111111111111111111"),
                ("aur_manage", "222222222222222222"),
            ],
        );
        let rows =
            super::super::components::vps_action_rows("vps-1", Icons::for_guild_id(Some(guild)));
        let json = serde_json::to_string(&rows).expect("json");
        assert!(json.contains("111111111111111111"), "{json}");
        assert!(json.contains("222222222222222222"), "{json}");
        assert!(json.contains("\"label\":\"Start\""), "{json}");
        assert!(!json.contains('\u{25B6}'), "{json}");
        cache().write().remove(&guild);
    }

    #[test]
    fn missing_guild_uses_unicode_fallback() {
        let icons = Icons::none();
        let json = serde_json::to_string(&icons.button(
            "aur:vps:start:vps-1",
            "start",
            "\u{25B6}\u{FE0F}",
            "Start",
        ))
        .expect("json");
        assert!(
            json.contains("\"label\":\"\u{25B6}\u{FE0F} Start\""),
            "{json}"
        );
        assert!(!json.contains("emoji"), "{json}");
        assert!(Icons::for_guild_id(Some(42)).custom("start").is_none());
    }
}
