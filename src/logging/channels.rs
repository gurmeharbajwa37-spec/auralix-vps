//! Per-guild private log channels: creation, monitoring and suspension.
//!
//! Each server the bot runs in gets three admin-only text channels. They are
//! created on demand (the first time an event needs them) and their ids are
//! stored in `guild_settings`; later events reuse the stored ids without any
//! extra Discord round-trips. Every event is routed to the channel matching
//! its kind. All Discord calls here are best-effort: a failure is logged and
//! never bubbles up into a user-facing command.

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
/// Channel name for monitoring / auto-suspend decisions.
pub const MONITORING_CHANNEL: &str = "auralix-monitoring-logs";
/// Channel name for suspension events.
pub const SUSPENSION_CHANNEL: &str = "auralix-suspension-logs";

/// The kind of event being logged, which selects the target channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    /// A VPS was created.
    Creation,
    /// A monitoring / resource decision (e.g. auto-suspend).
    Monitoring,
    /// A VPS was suspended or resumed.
    Suspension,
}

impl LogKind {
    /// The channel name this kind logs to.
    pub fn channel_name(self) -> &'static str {
        match self {
            LogKind::Creation => CREATION_CHANNEL,
            LogKind::Monitoring => MONITORING_CHANNEL,
            LogKind::Suspension => SUSPENSION_CHANNEL,
        }
    }

    /// Short human label used in the embed title.
    pub fn label(self) -> &'static str {
        match self {
            LogKind::Creation => "VPS creation",
            LogKind::Monitoring => "Monitoring",
            LogKind::Suspension => "Suspension",
        }
    }

    /// The id column of a [`crate::db::guilds::GuildSettings`] row for this kind.
    fn stored(self, s: &guilds::GuildSettings) -> Option<String> {
        match self {
            LogKind::Creation => s.log_creation_channel.clone(),
            LogKind::Monitoring => s.log_monitoring_channel.clone(),
            LogKind::Suspension => s.log_suspension_channel.clone(),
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

/// Ensure the three private log channels exist in `guild_id`, creating any that
/// are missing (locked to admins) and reusing any that already exist. Persists
/// their ids and returns `(creation, monitoring, suspension)`.
pub async fn ensure_log_channels(
    data: &Data,
    http: &serenity::Http,
    guild_id: serenity::GuildId,
) -> Result<(u64, u64, u64)> {
    let guild = http.get_guild(guild_id).await?;
    let channels = http.get_channels(guild_id).await.unwrap_or_default();
    let bot_id = http.get_current_user().await.ok().map(|u| u.id);
    let overwrites = admin_overwrites(&guild.roles, guild_id.everyone_role(), bot_id);
    let mut ids: [u64; 3] = [0; 3];
    for (idx, name) in [CREATION_CHANNEL, MONITORING_CHANNEL, SUSPENSION_CHANNEL]
        .into_iter()
        .enumerate()
    {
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
                            .topic(format!("Auralix private {} log channel.", name))
                            .permissions(overwrites.clone()),
                    )
                    .await?;
                created.id.get()
            }
        };
        ids[idx] = id;
    }
    guilds::set_log_channels(
        data.db.pool(),
        guild_id.get(),
        Some(ids[0]),
        Some(ids[1]),
        Some(ids[2]),
    )
    .await?;
    Ok((ids[0], ids[1], ids[2]))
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
            Ok(ids) => match kind {
                LogKind::Creation => ids.0,
                LogKind::Monitoring => ids.1,
                LogKind::Suspension => ids.2,
            },
            Err(e) => {
                tracing::warn!(target: "logging", guild_id, "log channel setup failed: {e}");
                return;
            }
        },
    };
    let embed = serenity::CreateEmbed::new()
        .title(format!("[{}] {title}", kind.label()))
        .description(description)
        .color(match kind {
            LogKind::Creation => crate::ui::tokens::SUCCESS,
            LogKind::Monitoring => crate::ui::tokens::INFO,
            LogKind::Suspension => crate::ui::tokens::SUSPENDED,
        })
        .timestamp(serenity::Timestamp::now());
    let message = serenity::CreateMessage::new().embed(embed);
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
        assert_eq!(LogKind::Monitoring.channel_name(), MONITORING_CHANNEL);
        assert_eq!(LogKind::Suspension.channel_name(), SUSPENSION_CHANNEL);
        assert_ne!(
            LogKind::Creation.channel_name(),
            LogKind::Suspension.channel_name()
        );
        assert!(!LogKind::Monitoring.label().is_empty());
    }
}
