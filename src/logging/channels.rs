//! Per-guild private log channels: creation, abuser/high-specs, suspension and
//! a materials hub.
//!
//! Each server the bot runs in gets four admin-only text channels. They are
//! created on demand (the first time an event needs them) and their ids are
//! stored in `guild_settings`; later events reuse the stored ids without any
//! extra Discord round-trips. Every event is routed to the channel matching its
//! kind. All Discord calls here are best-effort: a failure is logged and never
//! bubbles up into a user-facing command.

use std::collections::HashMap;

use poise::serenity_prelude as serenity;
use serenity::{
    ChannelType, CreateChannel, PermissionOverwrite, PermissionOverwriteType, Permissions, Role,
    RoleId,
};

use crate::commands::Data;
use crate::db::guilds;
use crate::errors::Result;

/// Channel name for VPS creation events.
pub const CREATION_CHANNEL: &str = "auralix-creation-logs";
/// Channel name for abuser / high-specs events (RAM warnings, auto-suspends,
/// resource changes). Absorbs the former monitoring channel.
pub const ABUSER_CHANNEL: &str = "auralix-abuser-logs";
/// Channel name for suspension / resume events.
pub const SUSPENSION_CHANNEL: &str = "auralix-suspension-logs";
/// Channel name for the bot's logos & materials hub.
pub const MATERIALS_CHANNEL: &str = "auralix-materials";

/// The kind of event being logged, which selects the target channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    /// A VPS was created.
    Creation,
    /// An abuser / high-specs signal: RAM warning, auto-suspend record or a
    /// resource change.
    Abuser,
    /// A VPS was suspended or resumed.
    Suspension,
    /// A bot logo / material posting.
    Materials,
}

impl LogKind {
    /// The channel name this kind logs to.
    pub fn channel_name(self) -> &'static str {
        match self {
            LogKind::Creation => CREATION_CHANNEL,
            LogKind::Abuser => ABUSER_CHANNEL,
            LogKind::Suspension => SUSPENSION_CHANNEL,
            LogKind::Materials => MATERIALS_CHANNEL,
        }
    }

    /// Short human label used in the embed title.
    pub fn label(self) -> &'static str {
        match self {
            LogKind::Creation => "VPS creation",
            LogKind::Abuser => "Abuser / high-specs",
            LogKind::Suspension => "Suspension",
            LogKind::Materials => "Materials",
        }
    }

    /// Embed accent color for this kind.
    pub fn color(self) -> u32 {
        match self {
            LogKind::Creation => crate::ui::tokens::SUCCESS,
            LogKind::Abuser => crate::ui::tokens::WARNING,
            LogKind::Suspension => crate::ui::tokens::SUSPENDED,
            LogKind::Materials => crate::ui::tokens::ACCENT,
        }
    }

    /// The id column of a [`guilds::GuildSettings`] row for this kind.
    fn stored(self, s: &guilds::GuildSettings) -> Option<String> {
        match self {
            LogKind::Creation => s.log_creation_channel.clone(),
            LogKind::Abuser => s.log_abuser_channel.clone(),
            LogKind::Suspension => s.log_suspension_channel.clone(),
            LogKind::Materials => s.log_materials_channel.clone(),
        }
    }
}

/// The four private log channel ids provisioned for a guild.
#[derive(Debug, Clone, Copy)]
pub struct LogChannels {
    /// Creation log channel id.
    pub creation: u64,
    /// Abuser / high-specs log channel id.
    pub abuser: u64,
    /// Suspension log channel id.
    pub suspension: u64,
    /// Materials hub channel id.
    pub materials: u64,
}

impl LogChannels {
    /// The channel id for `kind`.
    pub fn get(self, kind: LogKind) -> u64 {
        match kind {
            LogKind::Creation => self.creation,
            LogKind::Abuser => self.abuser,
            LogKind::Suspension => self.suspension,
            LogKind::Materials => self.materials,
        }
    }
}

/// Permissions granted to admins (and the bot) on a log channel.
fn log_perms() -> Permissions {
    Permissions::VIEW_CHANNEL | Permissions::SEND_MESSAGES | Permissions::READ_MESSAGE_HISTORY
}

/// Build the permission overwrites that lock a channel to admins: `@everyone`
/// is denied view access; roles holding Administrator and the bot itself may
/// view and post.
fn admin_overwrites(
    roles: &HashMap<RoleId, Role>,
    everyone: RoleId,
    bot_id: Option<serenity::UserId>,
) -> Vec<PermissionOverwrite> {
    let mut out = Vec::new();
    out.push(PermissionOverwrite {
        kind: PermissionOverwriteType::Role(everyone),
        allow: Permissions::empty(),
        deny: Permissions::VIEW_CHANNEL,
    });
    for role in roles.values() {
        if role.permissions.contains(Permissions::ADMINISTRATOR) {
            out.push(PermissionOverwrite {
                kind: PermissionOverwriteType::Role(role.id),
                allow: log_perms(),
                deny: Permissions::empty(),
            });
        }
    }
    if let Some(bot) = bot_id {
        out.push(PermissionOverwrite {
            kind: PermissionOverwriteType::Member(bot),
            allow: log_perms(),
            deny: Permissions::empty(),
        });
    }
    out
}

/// Ensure the four private log channels exist in `guild_id`, creating any that
/// are missing (locked to admins) and reusing any that already exist. Persists
/// their ids. When the materials channel is newly created, the bot posts its
/// logo + asset reference there.
pub async fn ensure_log_channels(
    data: &Data,
    http: &serenity::Http,
    guild_id: serenity::GuildId,
) -> Result<LogChannels> {
    let guild = http.get_guild(guild_id).await?;
    let channels = http.get_channels(guild_id).await.unwrap_or_default();
    let bot_id = http.get_current_user().await.ok().map(|u| u.id);
    let overwrites = admin_overwrites(&guild.roles, guild_id.everyone_role(), bot_id);

    let names = [
        CREATION_CHANNEL,
        ABUSER_CHANNEL,
        SUSPENSION_CHANNEL,
        MATERIALS_CHANNEL,
    ];
    let mut ids: [u64; 4] = [0; 4];
    let mut materials_new = false;
    for (idx, name) in names.into_iter().enumerate() {
        // Reuse an existing text channel with this name when present.
        let existing = channels
            .iter()
            .find(|c| c.name == name && c.kind == ChannelType::Text)
            .map(|c| c.id.get());
        let id = match existing {
            Some(id) => id,
            None => {
                let created = guild_id
                    .create_channel(
                        http,
                        CreateChannel::new(name)
                            .kind(ChannelType::Text)
                            .topic(format!("Auralix private {} channel.", name))
                            .permissions(overwrites.clone()),
                    )
                    .await?;
                if name == MATERIALS_CHANNEL {
                    materials_new = true;
                }
                created.id.get()
            }
        };
        ids[idx] = id;
    }

    if materials_new {
        post_materials_intro(data, http, ids[3]).await;
    }

    guilds::set_log_channels(
        data.db.pool(),
        guild_id.get(),
        Some(ids[0]),
        Some(ids[1]),
        Some(ids[2]),
        Some(ids[3]),
    )
    .await?;
    Ok(LogChannels {
        creation: ids[0],
        abuser: ids[1],
        suspension: ids[2],
        materials: ids[3],
    })
}

/// Post the bot's logo and status icons as Discord attachments into the
/// materials hub channel so admins always have the official branding on hand.
/// Attachments are used instead of source URLs so the raw asset links never
/// appear in a message payload.
async fn post_materials_intro(data: &Data, http: &serenity::Http, channel_id: u64) {
    let brand = &data.config.brand;
    let mut embed = crate::ui::card::base_embed(
        format!(
            "{}Auralix materials & branding",
            crate::ui::emoji::icon_spaced("manage")
        ),
        "This is the bot's branding hub. The official Auralix logos and visual assets are \
         attached below — reuse them for the server, banners, docs or socials.",
        crate::ui::tokens::ACCENT,
        "materials",
        brand,
    );
    let mut files: Vec<serenity::CreateAttachment> = Vec::new();
    if let Some((att, reference)) = crate::ui::branding::brand_attachment() {
        embed = embed.image(reference);
        files.push(att);
    }
    let statuses = crate::ui::branding::status_attachments();
    if statuses.is_empty() && files.is_empty() {
        embed = embed.field(
            "Assets unavailable",
            "Branding assets could not be loaded at startup. Check `AURALIX_BRAND_ICON_URL` and restart the bot.",
            false,
        );
    } else {
        let mut names = String::new();
        for (status, att) in statuses {
            names.push_str(&format!(
                "\u{2022} `{status}` \u{2014} attached as `{}`\n",
                att.filename
            ));
            files.push(att);
        }
        if !names.is_empty() {
            embed = embed.field("Status icons", names, false);
        }
        embed = embed.field(
            "Protected assets",
            "Images are sent as Discord attachments rather than linked from their source URL, \
             so the raw asset URLs are not exposed in messages.",
            false,
        );
    }
    let message = serenity::CreateMessage::new().embed(embed).add_files(files);
    if let Err(e) = serenity::ChannelId::new(channel_id)
        .send_message(http, message)
        .await
    {
        tracing::warn!(
            target: "logging",
            channel_id,
            "failed to post materials intro: {e}"
        );
    }
}

/// Post an event to the matching private log channel for a guild. The channel
/// is created on first use; afterwards the stored id is reused. Best-effort:
/// any Discord failure is logged rather than propagated.
pub async fn log_event(
    data: &Data,
    http: &serenity::Http,
    guild_id: u64,
    kind: LogKind,
    title: &str,
    description: &str,
) {
    let guild = serenity::GuildId::new(guild_id);
    // Fast path: reuse an already-provisioned channel without touching Discord.
    let stored = guilds::get_or_create(data.db.pool(), guild_id)
        .await
        .ok()
        .and_then(|s| kind.stored(&s))
        .and_then(|raw| raw.parse::<u64>().ok());
    let channel_id = match stored {
        Some(id) => id,
        None => match ensure_log_channels(data, http, guild).await {
            Ok(channels) => channels.get(kind),
            Err(e) => {
                tracing::warn!(target: "logging", guild_id, "log channel setup failed: {e}");
                return;
            }
        },
    };
    let embed = serenity::CreateEmbed::new()
        .title(format!("[{}] {title}", kind.label()))
        .description(description)
        .color(kind.color())
        .timestamp(serenity::Timestamp::now());
    let (embed, logo) = crate::ui::card::attach_brand(embed);
    let mut message = serenity::CreateMessage::new().embed(embed);
    if let Some(att) = logo {
        message = message.add_file(att);
    }
    match serenity::ChannelId::new(channel_id)
        .send_message(http, message)
        .await
    {
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(
                target: "logging",
                guild_id,
                channel_id,
                "failed to post log event: {e}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_map_to_distinct_channels() {
        assert_eq!(LogKind::Creation.channel_name(), CREATION_CHANNEL);
        assert_eq!(LogKind::Abuser.channel_name(), ABUSER_CHANNEL);
        assert_eq!(LogKind::Suspension.channel_name(), SUSPENSION_CHANNEL);
        assert_eq!(LogKind::Materials.channel_name(), MATERIALS_CHANNEL);
        assert_ne!(
            LogKind::Creation.channel_name(),
            LogKind::Suspension.channel_name()
        );
        assert!(!LogKind::Abuser.label().is_empty());
    }

    #[test]
    fn channels_get_routes_each_kind() {
        let c = LogChannels {
            creation: 1,
            abuser: 2,
            suspension: 3,
            materials: 4,
        };
        assert_eq!(c.get(LogKind::Creation), 1);
        assert_eq!(c.get(LogKind::Abuser), 2);
        assert_eq!(c.get(LogKind::Suspension), 3);
        assert_eq!(c.get(LogKind::Materials), 4);
    }
}
