//! Framework event handler: invite crediting, guild bookkeeping and
//! mention-only replies.

use poise::serenity_prelude as serenity;
use poise::FrameworkContext;

use super::{Data, Error};
use crate::errors::Result;
use crate::invites;
use crate::ui;

/// FrameworkOptions.event_handler entry point.
pub fn on_event<'a>(
    framework: FrameworkContext<'a, Data, Error>,
    event: &'a serenity::FullEvent,
) -> poise::BoxFuture<'a, Result<()>> {
    Box::pin(handle_event(framework, event))
}

async fn handle_event(
    framework: FrameworkContext<'_, Data, Error>,
    event: &serenity::FullEvent,
) -> Result<()> {
    let data = framework.user_data;
    match event {
        serenity::FullEvent::Message { new_message } => {
            // Debug-level visibility into the message pipeline. Never log
            // message bodies: only metadata, so secrets cannot leak.
            tracing::debug!(
                target: "events",
                author = %new_message.author.id,
                bot = new_message.author.bot,
                guild = ?new_message.guild_id.map(|g| g.get()),
                channel = %new_message.channel_id,
                content_len = new_message.content.chars().count(),
                "message received"
            );
        }
        serenity::FullEvent::GuildMemberAddition {
            new_member: member, ..
        } => {
            credit_join(data, member, framework.serenity_context.http.clone()).await;
        }
        serenity::FullEvent::GuildMemberRemoval { guild_id, user, .. } => {
            let _ = invites::mark_left(data.db.pool(), guild_id.get(), user.id.get()).await;
        }
        serenity::FullEvent::GuildCreate { guild, .. } => {
            let _ = crate::db::guilds::get_or_create(data.db.pool(), guild.id.get()).await;
            tracing::info!(target: "events", "joined guild {}", guild.id.get());
        }
        _ => {}
    }
    Ok(())
}

/// Credit a join by diffing invite use-counts against the stored snapshot.
async fn credit_join(data: &Data, member: &serenity::Member, http: std::sync::Arc<serenity::Http>) {
    let guild_id = member.guild_id.get();
    let user_id = member.user.id.get();
    // Skip bots: they are never credited.
    if member.user.bot {
        return;
    }
    let list = member.guild_id.invites(http).await;
    let Ok(list) = list else {
        tracing::debug!(target: "events", "cannot read invites for guild {guild_id}");
        return;
    };
    let after: Vec<(String, i64)> = list
        .iter()
        .map(|i| (i.code.clone(), i.uses as i64))
        .collect();
    let snapshot_key = format!("invitesnapshot:{guild_id}");
    let before: Vec<(String, i64)> = data
        .db
        .kv_get(&snapshot_key)
        .await
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    // Save the new snapshot first so the next join diffs correctly.
    let _ = data
        .db
        .kv_set(
            &snapshot_key,
            &serde_json::to_string(&after).unwrap_or_else(|_| "[]".into()),
        )
        .await;
    if before.is_empty() {
        // No baseline: sync mode. Nothing to credit precisely.
        return;
    }
    if let Some(code) = invites::detect_used_code(&before, &after) {
        // Find the inviter: match the code against the invite list we fetched.
        if let Some(invite) = list.iter().find(|i| i.code == code) {
            if let Some(inviter) = &invite.inviter {
                if let Err(e) =
                    invites::credit_join(data.db.pool(), guild_id, inviter.id.get(), user_id).await
                {
                    tracing::warn!(target: "events", "failed to credit join: {e}");
                } else {
                    tracing::info!(target: "events", "credited join in guild {guild_id}: {code} -> inviter {}", inviter.id.get());
                }
            }
        }
    }
}

/// Reply card when a user mentions the bot with no command.
pub async fn mention_reply(
    framework: FrameworkContext<'_, Data, Error>,
    msg: &serenity::Message,
) -> Result<()> {
    let data = framework.user_data;
    let content = msg.content.trim();
    let bot_id = framework.serenity_context.cache.current_user().id.get();
    if bot_id == 0 {
        return Ok(());
    }
    let mention = format!("<@{bot_id}>");
    let mention_nick = format!("<@!{bot_id}>");
    if content != mention && content != mention_nick {
        return Ok(());
    }
    let prefix = super::prefix_for(data, msg.guild_id.map(|g| g.get())).await;
    let card = ui::info(
        "help",
        &data.config.brand,
        "Hi! I'm Auralix VPS",
        &format!(
            "I manage VPS instances with prefix commands.\n\nCurrent prefix: **{prefix}**\nStart with `{prefix}help` or `{prefix}deploy <name>`."
        ),
    );
    msg.channel_id
        .send_message(framework.serenity_context, card.into_message())
        .await
        .map_err(super::Error::from)?;
    Ok(())
}
