//! General-purpose commands: help, ping, about, status, userinfo, quickhelp.

use std::time::Instant;

use poise::serenity_prelude as serenity;

use super::{catalog, check_permission, Context, Error};
use crate::security::rbac::Permission;
use crate::ui;

/// Show categorized help or details for one command.
#[poise::command(prefix_command, track_edits)]
pub async fn help(
    ctx: Context<'_>,
    #[description = "Command or category name"] query: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let card = match query.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(q) => {
            if let Some(cmd) = catalog::find(q) {
                ui::help::help_command(&data.config.brand, &prefix, cmd)
            } else if catalog::CATEGORIES.iter().any(|(k, _)| *k == q) {
                ui::help::help_category(&data.config.brand, &prefix, q)
            } else {
                let results: Vec<&catalog::CommandInfo> = catalog::COMMANDS
                    .iter()
                    .filter(|c| {
                        let needle = q.to_ascii_lowercase();
                        c.name.contains(&needle)
                            || c.description.to_ascii_lowercase().contains(&needle)
                            || c.aliases.iter().any(|a| a.contains(&needle))
                    })
                    .take(12)
                    .collect();
                ui::help::help_search(&data.config.brand, &prefix, q, &results)
            }
        }
        None => ui::help::help_overview(&data.config.brand, &prefix, 0),
    };
    super::send_card(ctx, card).await?;
    Ok(())
}

/// Compact cheat-sheet of the most used commands.
#[poise::command(prefix_command, aliases("qh"))]
pub async fn quickhelp(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    super::send_card(ctx, ui::help::quick_help(&data.config.brand, &prefix)).await?;
    Ok(())
}

/// List all commands, optionally filtered by category.
#[poise::command(prefix_command, aliases("cmds"))]
pub async fn commands(
    ctx: Context<'_>,
    #[description = "Category filter"] category: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let card = match category.as_deref().map(str::to_ascii_lowercase) {
        Some(cat) if catalog::CATEGORIES.iter().any(|(k, _)| *k == cat) => {
            ui::help::help_category(&data.config.brand, &prefix, &cat)
        }
        _ => {
            let desc = catalog::CATEGORIES
                .iter()
                .map(|(k, n)| {
                    format!(
                        "**{n}** \u{2022} `{prefix}commands {k}` ({})",
                        catalog::by_category(k).len()
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            ui::Card::new().embed(|_e| {
                crate::ui::card::base_embed(
                    "Command categories",
                    desc,
                    crate::ui::tokens::ACCENT,
                    "help",
                    &data.config.brand,
                )
            })
        }
    };
    super::send_card(ctx, card).await?;
    Ok(())
}

/// Measure bot latency.
#[poise::command(prefix_command)]
pub async fn ping(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let start = Instant::now();
    let reply = ctx
        .send(
            ui::busy(
                "ping",
                &ctx.data().config.brand,
                "\u{1F3D3} Measuring latency\u{2026}",
                "Sending a round-trip test to Discord.",
                "a few seconds",
            )
            .into_reply(),
        )
        .await?;
    let rtt = start.elapsed().as_millis() as u64;
    let card = ui::success(
        "ping",
        &ctx.data().config.brand,
        "Pong",
        &format!("Round-trip: **{rtt} ms**\nShard latency: see `&system-health`."),
    );
    reply.edit(ctx, card.into_reply()).await?;
    Ok(())
}

/// About this bot.
#[poise::command(prefix_command, aliases("info-bot"))]
pub async fn about(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let uptime = chrono::Utc::now() - data.started_at;
    let hours = uptime.num_hours();
    let runtime = data.runtimes.local_kind().as_str();
    let desc = format!(
        "**Auralix VPS** \u{2014} premium VPS provisioning for Discord.\n\n\
Provisions and manages VPS instances on LXD/Incus with a card-driven UI,\n\
persistent job queue, RBAC and DM-only secret delivery.\n\n\
**Runtime** {runtime}\n\
**Uptime** {hours}h\n\
**Commands** {} (prefix only, no slash commands)\n\
**Default prefix** `{}`",
        catalog::COMMANDS.len(),
        data.config.default_prefix
    );
    super::send_card(
        ctx,
        ui::Card::new().embed(|_e| {
            crate::ui::card::base_embed(
                "About",
                desc,
                crate::ui::tokens::ACCENT,
                "about",
                &data.config.brand,
            )
        }),
    )
    .await?;
    Ok(())
}

/// Bot and fleet status.
#[poise::command(prefix_command)]
pub async fn status(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let total = crate::vps::repo::count_active_global(data.db.pool()).await?;
    let running = crate::vps::repo::count_running(data.db.pool()).await?;
    let admins = crate::db::admins::list_admins(data.db.pool()).await?.len();
    let desc = format!(
        "**Gateway** connected\n**VPS** {running} running / {total} total\n**Admins** {admins}\n**Prefix** `{}`\n**Maintenance** see `&maintenance`",
        data.config.default_prefix
    );
    super::send_card(ctx, ui::info("status", &data.config.brand, "Status", &desc)).await?;
    Ok(())
}

/// Show user info card.
#[poise::command(prefix_command, aliases("whois"))]
pub async fn userinfo(
    ctx: Context<'_>,
    #[description = "Target user"] user: Option<serenity::User>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let target = user.as_ref().unwrap_or(ctx.author());
    let actor = super::actor_for(data, target.id.get()).await;
    let vps_count = crate::vps::repo::count_active_by_owner(data.db.pool(), target.id.get())
        .await
        .unwrap_or(0);
    let desc = format!(
        "**{}**\nRole: **{}**\nVPS owned: **{vps_count}**\nAccount created: <t:{}:R>",
        target.name,
        actor.role().as_str(),
        target.created_at().timestamp()
    );
    super::send_card(
        ctx,
        ui::info("userinfo", &data.config.brand, "User info", &desc),
    )
    .await?;
    Ok(())
}
