//! Core card abstraction. A card is content + embeds + optional components,
//! convertible into poise replies, serenity messages and edits.

use poise::serenity_prelude as serenity;

use super::tokens;

/// Which image (if any) is rendered as the card's embed thumbnail.
///
/// Thumbnails are resolved at send time from the attachment cache in
/// [`super::branding`] so no raw asset URL ever appears in a message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Thumb {
    /// The configured brand logo (default for every card).
    #[default]
    Brand,
    /// The animated status icon for a lifecycle status.
    Status(String),
    /// No thumbnail.
    None,
}

/// A premium UI card: exactly one rich embed plus optional components.
#[derive(Default, Clone)]
pub struct Card {
    /// Plain-text content (used for pings like "<@user>").
    pub content: Option<String>,
    /// The single rich embed of this card (without a raw thumbnail URL).
    pub embed: Option<serenity::CreateEmbed>,
    /// Component rows (buttons / select menus).
    pub components: Vec<serenity::CreateActionRow>,
    /// Reference id shown on error cards.
    pub reference: Option<String>,
    /// Thumbnail source resolved to an attachment when the card is sent.
    pub thumbnail: Thumb,
}

impl Card {
    /// Start an empty card (brand-logo thumbnail by default).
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

    /// Use the status icon for `status` as this card's thumbnail.
    pub fn thumbnail_status(mut self, status: impl Into<String>) -> Self {
        self.thumbnail = Thumb::Status(status.into());
        self
    }

    /// Render this card without a thumbnail.
    pub fn no_thumbnail(mut self) -> Self {
        self.thumbnail = Thumb::None;
        self
    }

    /// Resolve the thumbnail to `(attachment://reference, attachment)`.
    /// Returns `(None, None)` when the asset is unavailable, never a raw URL.
    pub fn resolved_thumbnail(&self) -> (Option<String>, Option<serenity::CreateAttachment>) {
        match &self.thumbnail {
            Thumb::Brand => match super::branding::brand_attachment() {
                Some((att, reference)) => (Some(reference), Some(att)),
                None => (None, None),
            },
            Thumb::Status(status) => match super::branding::status_attachment(status) {
                Some((att, reference)) => (Some(reference), Some(att)),
                None => (None, None),
            },
            Thumb::None => (None, None),
        }
    }

    /// The embed with its thumbnail reference applied (attachment-based).
    pub fn resolved_embed(&self) -> Option<serenity::CreateEmbed> {
        let (reference, _) = self.resolved_thumbnail();
        self.embed.clone().map(|embed| match reference {
            Some(reference) => embed.thumbnail(reference),
            None => embed,
        })
    }

    /// The thumbnail attachment to upload alongside this card, if any.
    pub fn resolved_attachment(&self) -> Option<serenity::CreateAttachment> {
        self.resolved_thumbnail().1
    }

    /// Convert into a poise reply.
    pub fn into_reply(self) -> poise::CreateReply {
        let (reference, attachment) = self.resolved_thumbnail();
        let mut reply = poise::CreateReply::default();
        if let Some(c) = self.content {
            reply = reply.content(c);
        }
        if let Some(embed) = self.embed {
            let embed = match reference {
                Some(reference) => embed.thumbnail(reference),
                None => embed,
            };
            reply = reply.embed(embed);
        }
        if let Some(attachment) = attachment {
            reply = reply.attachment(attachment);
        }
        if !self.components.is_empty() {
            reply = reply.components(self.components);
        }
        reply
    }

    /// Convert into a serenity message builder.
    pub fn into_message(self) -> serenity::CreateMessage {
        let (reference, attachment) = self.resolved_thumbnail();
        let mut msg = serenity::CreateMessage::new();
        if let Some(c) = self.content {
            msg = msg.content(c);
        }
        if let Some(embed) = self.embed {
            let embed = match reference {
                Some(reference) => embed.thumbnail(reference),
                None => embed,
            };
            msg = msg.embed(embed);
        }
        if let Some(attachment) = attachment {
            msg = msg.add_file(attachment);
        }
        if !self.components.is_empty() {
            msg = msg.components(self.components);
        }
        msg
    }

    /// Apply onto a serenity edit builder.
    pub fn apply_edit(self, edit: serenity::EditMessage) -> serenity::EditMessage {
        let (reference, attachment) = self.resolved_thumbnail();
        let mut edit = edit;
        if let Some(c) = self.content {
            edit = edit.content(c);
        } else {
            edit = edit.content("");
        }
        if let Some(embed) = self.embed {
            let embed = match reference {
                Some(reference) => embed.thumbnail(reference),
                None => embed,
            };
            edit = edit.embed(embed);
        } else {
            edit = edit.embeds(Vec::new());
        }
        if let Some(attachment) = attachment {
            edit = edit.new_attachment(attachment);
        }
        edit = edit.components(self.components);
        edit
    }
}

/// Apply the brand logo to a bare embed built by [`base_embed`] for messages
/// that are sent directly (DMs, log channels) rather than through a [`Card`].
/// Returns the embed with an `attachment://` thumbnail and the file to upload.
pub fn attach_brand(
    mut embed: serenity::CreateEmbed,
) -> (serenity::CreateEmbed, Option<serenity::CreateAttachment>) {
    match super::branding::brand_attachment() {
        Some((att, reference)) => {
            embed = embed.thumbnail(reference);
            (embed, Some(att))
        }
        None => (embed, None),
    }
}

/// Convenience: base embed with brand footer and timestamp.
///
/// Every card is branded: the brand-logo thumbnail is added by [`Card`] (or
/// [`attach_brand`] for direct sends) from a Discord attachment, so no source
/// asset URL is ever placed in the message.
pub fn base_embed(
    title: impl Into<String>,
    description: impl Into<String>,
    color: u32,
    section: &str,
    brand: &str,
) -> serenity::CreateEmbed {
    serenity::CreateEmbed::new()
        .title(title)
        .description(description)
        .color(color)
        .footer(tokens::footer(section, brand))
        .timestamp(serenity::Timestamp::now())
        .author(serenity::CreateEmbedAuthor::new(brand))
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
mod tests {
    use super::*;

    #[test]
    fn base_embed_contains_no_asset_urls() {
        let e = base_embed("Title", "Body", tokens::INFO, "section", "Auralix VPS");
        let json = serde_json::to_string(&e).expect("json");
        assert!(!json.contains("http"), "embed leaked a URL: {json}");
        assert!(json.contains("Auralix VPS"), "{json}");
    }

    #[test]
    fn card_without_loaded_assets_never_leaks_a_url() {
        let card = Card::new().embed(|_| base_embed("T", "D", tokens::INFO, "s", "Auralix VPS"));
        let (reference, attachment) = card.resolved_thumbnail();
        // Tests do not load the attachment cache, so there is no thumbnail
        // and no fallback URL.
        assert!(reference.is_none());
        assert!(attachment.is_none());
        let json = serde_json::to_string(&card.resolved_embed().unwrap()).expect("json");
        assert!(!json.contains("http"), "{json}");
    }

    #[test]
    fn thumbnail_choice_is_tracked() {
        let card = Card::new().thumbnail_status("running");
        assert_eq!(card.thumbnail, Thumb::Status("running".into()));
        let card = card.no_thumbnail();
        assert_eq!(card.thumbnail, Thumb::None);
        assert_eq!(Card::new().thumbnail, Thumb::Brand);
    }
}
