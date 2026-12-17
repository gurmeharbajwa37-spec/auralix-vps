//! Core card abstraction. A card is content + embeds + optional components,
//! convertible into poise replies, serenity messages and edits.

use poise::serenity_prelude as serenity;

use super::tokens;

/// A premium UI card: exactly one rich embed plus optional components.
#[derive(Default, Clone)]
pub struct Card {
    /// Plain-text content (used for pings like "<@user>").
    pub content: Option<String>,
    /// The single rich embed of this card.
    pub embed: Option<serenity::CreateEmbed>,
    /// Component rows (buttons / select menus).
    pub components: Vec<serenity::CreateActionRow>,
    /// Reference id shown on error cards.
    pub reference: Option<String>,
}

impl Card {
    /// Start an empty card.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set plain-text content.
    pub fn content(mut self, text: impl Into<String>) -> Self {
        self.content = Some(text.into());
        self
    }

    /// Attach an embed built by a closure.
    pub fn embed(mut self, f: impl FnOnce(serenity::CreateEmbed) -> serenity::CreateEmbed) -> Self {
        self.embed = Some(f(serenity::CreateEmbed::new()));
        self
    }

    /// Attach component rows.
    pub fn components(mut self, rows: Vec<serenity::CreateActionRow>) -> Self {
        self.components = rows;
        self
    }

    /// Attach an error reference id.
    pub fn reference(mut self, id: impl Into<String>) -> Self {
        self.reference = Some(id.into());
        self
    }

    /// Add one component row, keeping any existing rows.
    pub fn push_component(mut self, row: serenity::CreateActionRow) -> Self {
        self.components.push(row);
        self
    }

    /// Convert into a poise reply.
    pub fn into_reply(self) -> poise::CreateReply {
        let mut reply = poise::CreateReply::default();
        if let Some(c) = self.content {
            reply = reply.content(c);
        }
        if let Some(e) = self.embed {
            reply = reply.embed(e);
        }
        if !self.components.is_empty() {
            reply = reply.components(self.components);
        }
        reply
    }

    /// Convert into a serenity message builder.
    pub fn into_message(self) -> serenity::CreateMessage {
        let mut msg = serenity::CreateMessage::new();
        if let Some(c) = self.content {
            msg = msg.content(c);
        }
        if let Some(e) = self.embed {
            msg = msg.embed(e);
        }
        if !self.components.is_empty() {
            msg = msg.components(self.components);
        }
        msg
    }

    /// Apply onto a serenity edit builder.
    pub fn apply_edit(self, edit: serenity::EditMessage) -> serenity::EditMessage {
        let mut edit = edit;
        if let Some(c) = self.content {
            edit = edit.content(c);
        } else {
            edit = edit.content("");
        }
        if let Some(e) = self.embed {
            edit = edit.embed(e);
        } else {
            edit = edit.embeds(Vec::new());
        }
        edit = edit.components(self.components);
        edit
    }
}

/// Convenience: base embed with brand footer and timestamp.
///
/// Every card is branded: the configured brand logo is attached as a thumbnail
/// (when one is set) so it appears across almost every output. Cards that want
/// a status-specific thumbnail (VPS cards, panels) may call `.thumbnail(..)`
/// afterwards to override it.
pub fn base_embed(
    title: impl Into<String>,
    description: impl Into<String>,
    color: u32,
    section: &str,
    brand: &str,
) -> serenity::CreateEmbed {
    let embed = serenity::CreateEmbed::new()
        .title(title)
        .description(description)
        .color(color)
        .footer(tokens::footer(section, brand))
        .timestamp(serenity::Timestamp::now());
    let embed = apply_author_icon(embed, brand, super::branding::author_icon());
    match super::branding::brand_logo() {
        Some(url) => embed.thumbnail(url),
        None => embed,
    }
}

/// Attach the configured brand author icon (small image beside the title) when
/// one is set. Pure helper so it is unit-testable without the global snapshot.
pub fn apply_author_icon(
    embed: serenity::CreateEmbed,
    brand: &str,
    icon_url: Option<&str>,
) -> serenity::CreateEmbed {
    match icon_url {
        Some(url) => embed.author(serenity::CreateEmbedAuthor::new(brand).icon_url(url)),
        None => embed,
    }
}

/// Add an inline field to an embed.
pub fn field(
    embed: serenity::CreateEmbed,
    name: impl Into<String>,
    value: impl Into<String>,
) -> serenity::CreateEmbed {
    embed.field(name, value, true)
}

#[cfg(test)]
mod author_icon_tests {
    use super::*;

    fn embed() -> serenity::CreateEmbed {
        serenity::CreateEmbed::new().title("t")
    }

    #[test]
    fn applies_icon_when_configured() {
        let e = apply_author_icon(embed(), "Auralix VPS", Some("https://x/y.gif"));
        let json = serde_json::to_string(&e).expect("json");
        assert!(json.contains("\"icon_url\":\"https://x/y.gif\""), "{json}");
        assert!(json.contains("Auralix VPS"), "{json}");
    }

    #[test]
    fn omits_author_when_unset() {
        let e = apply_author_icon(embed(), "Auralix VPS", None);
        let json = serde_json::to_string(&e).expect("json");
        assert!(!json.contains("author"), "{json}");
    }
}
