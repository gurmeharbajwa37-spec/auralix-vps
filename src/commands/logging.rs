//! Logging commands: log channel, per-VPS and per-node logs, update log.

use poise::serenity_prelude as serenity;

use super::{catalog, check_permission, send_card, Context, Error};
use crate::logging;
use crate::security::rbac::Permission;
use crate::ui;

async fn usage_card(ctx: Context<'_>, command: &'static str) -> ui::Card {
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let info = catalog::find(command);
    ui::usage(
        "logging",
        &data.config.brand,
        command,
        &prefix,
        info.map(|c| c.usage).unwrap_or(command),
        info.map(|c| c.example).unwrap_or(command),
        None,
    )
}

/// Set the audit log channel.
#[poise::command(prefix_command, rename = "log-channel")]
pub async fn log_channel(
    ctx: Context<'_>,
    channel: Option<serenity::ChannelId>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(guild) = ctx.guild_id() else {
        send_card(
            ctx,
            ui::error(
                "logging",
                brand,
                "run this in a server",
                "Log channels are per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    let Some(channel) = channel else {
        send_card(ctx, usage_card(ctx, "log-channel").await).await?;
        return Ok(());
    };
    crate::db::guilds::set_log_channel(data.db.pool(), guild.get(), channel.get()).await?;
    crate::security::audit::record(
        &data.db,
        ctx.author().id.get(),
        Some(guild.get()),
        "log-channel",
        &channel.get().to_string(),
        "ok",
        "",
    )
    .await;
    send_card(
        ctx,
        ui::success(
            "logging",
            brand,
            "Log channel set",
            &format!("Audit events will be posted to <#{channel}>."),
        ),
    )
    .await?;
    Ok(())
}

/// Show lifecycle log for a VPS.
#[poise::command(prefix_command, rename = "log-vps")]
pub async fn log_vps(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "log-vps").await).await?;
        return Ok(());
    };
    let Some(row) = crate::vps::repo::get(data.db.pool(), &name).await? else {
        send_card(
            ctx,
            ui::error(
                "logging",
                brand,
                &format!("no VPS named '{name}'"),
                "Use `&list-all`.",
                "AUR-E-404",
            ),
        )
        .await?;
        return Ok(());
    };
    let entries = logging::vps_log(data.db.pool(), &row.id, 20).await?;
    let lines: Vec<String> = entries
        .iter()
        .map(|(text, ts)| format!("<t:{ts}:R> \u{2022} {text}"))
        .collect();
    send_card(
        ctx,
        ui::list_page(
            "logging",
            brand,
            &format!("Log \u{2022} {name}"),
            &lines,
            0,
            10,
            "logvps",
            "No events recorded for this VPS.",
        ),
    )
    .await?;
    Ok(())
}

/// Show events for a node.
#[poise::command(prefix_command, rename = "log-node")]
pub async fn log_node(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "log-node").await).await?;
        return Ok(());
    };
    let events = crate::nodes::events(data.db.pool(), &name, 20).await?;
    let lines: Vec<String> = events
        .iter()
        .map(|(text, ts)| format!("<t:{ts}:R> \u{2022} {text}"))
        .collect();
    send_card(
        ctx,
        ui::list_page(
            "logging",
            brand,
            &format!("Node log \u{2022} {name}"),
            &lines,
            0,
            10,
            "lognode",
            "No events recorded for this node.",
        ),
    )
    .await?;
    Ok(())
}

/// Show logging configuration.
#[poise::command(prefix_command, rename = "log-config")]
pub async fn log_config(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let guild = ctx.guild_id();
    let channel = match guild {
        Some(g) => crate::db::guilds::get_or_create(data.db.pool(), g.get())
            .await
            .ok()
            .and_then(|s| s.log_channel_id),
        None => None,
    };
    let desc = format!(
        "Log channel: {}\nAudit table: always on\nSecret redaction: always on\nLog level: `{}`",
        channel
            .map(|c| format!("<#{c}>"))
            .unwrap_or_else(|| "not set".into()),
        data.config.log_level
    );
    send_card(ctx, ui::info("logging", brand, "Logging config", &desc)).await?;
    Ok(())
}

/// Show recent bot update entries.
#[poise::command(prefix_command, rename = "update-logs")]
pub async fn update_logs(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let entries = logging::load_entries(&data.db).await.unwrap_or_default();
    let lines: Vec<String> = entries
        .iter()
        .take(10)
        .map(|e| {
            format!(
                "**{}** \u{2022} <t:{}:R> \u{2014} {}",
                e.version, e.ts, e.notes
            )
        })
        .collect();
    send_card(
        ctx,
        ui::list_page(
            "logging",
            brand,
            "Update log",
            &lines,
            0,
            10,
            "updates",
            "No updates recorded yet.",
        ),
    )
    .await?;
    Ok(())
}

/// Send a test entry to the log channel.
#[poise::command(prefix_command, rename = "logs-test")]
pub async fn logs_test(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(guild) = ctx.guild_id() else {
        send_card(
            ctx,
            ui::error(
                "logging",
                brand,
                "run this in a server",
                "Log channels are per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    let settings = crate::db::guilds::get_or_create(data.db.pool(), guild.get()).await?;
    let Some(channel_id) = settings.log_channel_id else {
        send_card(
            ctx,
            ui::error(
                "logging",
                brand,
                "no log channel set",
                "Set one with `&log-channel #channel`.",
                "AUR-E-404",
            ),
        )
        .await?;
        return Ok(());
    };
    let ch = serenity::ChannelId::new(channel_id.parse::<u64>().unwrap_or(0));
    let card = ui::info(
        "logging",
        brand,
        "Log test",
        "This is a test audit entry. If you can read this, logging works.",
    );
    match ch.send_message(ctx.http(), card.into_message()).await {
        Ok(_) => {
            send_card(
                ctx,
                ui::success(
                    "logging",
                    brand,
                    "Test sent",
                    &format!("Delivered to <#{channel_id}>."),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "logging",
                    brand,
                    &e.to_string(),
                    "Check my permissions in that channel.",
                    "AUR-E-ACL",
                ),
            )
            .await?;
        }
    }
    Ok(())
}
