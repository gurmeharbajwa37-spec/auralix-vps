//! General-purpose commands: help, ping, about, status, userinfo, quickhelp.

use std::time::Instant;

use poise::serenity_prelude as serenity;

use super::{catalog, check_permission, Context, Error};
use crate::security::rbac::Permission;
use crate::ui;

/// Show categorized help or details for one command.
#[poise::command(
    prefix_command,
    track_edits,
    rename = "help",
    aliases("h", "commands-help")
)]
pub async fn help(
    ctx: Context<'_>,
    #[description = "Command or category name"] query: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let icons = ui::Icons::for_guild(ctx.guild_id());
    let role = super::actor_for(data, ctx.author().id.get()).await.role();
    let card = match query.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(q) => {
            if let Some(cmd) = catalog::find_visible(q, role) {
                ui::help::help_command(&data.config.brand, &prefix, cmd, icons, role)
            } else if let Some(key) = catalog::category_key(q) {
                ui::help::help_category(&data.config.brand, &prefix, key, 0, icons, role)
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
                ui::help::help_search(&data.config.brand, &prefix, q, &results, icons, role)
            }
        }
        None => ui::help::help_overview(&data.config.brand, &prefix, 0, icons, role),
    };
    super::send_card(ctx, card).await?;
    Ok(())
}

/// Compact cheat-sheet of the most used commands.
#[poise::command(prefix_command, rename = "quickhelp", aliases("qh"))]
pub async fn quickhelp(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let icons = ui::Icons::for_guild(ctx.guild_id());
    let role = super::actor_for(data, ctx.author().id.get()).await.role();
    super::send_card(
        ctx,
        ui::help::quick_help(&data.config.brand, &prefix, icons, role),
    )
    .await?;
    Ok(())
}

/// List all commands, optionally filtered by category.
#[poise::command(prefix_command, rename = "commands", aliases("cmds"))]
pub async fn commands(
    ctx: Context<'_>,
    #[description = "Category filter"] category: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let icons = ui::Icons::for_guild(ctx.guild_id());
    let role = super::actor_for(data, ctx.author().id.get()).await.role();
    let card = match category.as_deref().and_then(catalog::category_key) {
        Some(cat) => ui::help::help_category(&data.config.brand, &prefix, cat, 0, icons, role),
        None => {
            let desc = catalog::visible_categories(role)
                .iter()
                .map(|(k, n)| {
                    format!(
                        "**{n}** \u{2022} `{prefix}commands {k}` ({})",
                        catalog::visible_by_category(k, role).len()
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
#[poise::command(prefix_command, rename = "ping")]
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
                &format!("{}Measuring latency…", ui::emoji::icon_spaced("usage")),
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
#[poise::command(prefix_command, rename = "about", aliases("info-bot"))]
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
#[poise::command(prefix_command, rename = "status")]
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
#[poise::command(prefix_command, rename = "userinfo", aliases("whois"))]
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

/// Show the active runtime backend and registered nodes.
#[poise::command(prefix_command, rename = "runtime-info")]
pub async fn runtime_info(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let nodes = data.runtimes.node_kinds();
    let node_lines = if nodes.is_empty() {
        "No runtimes registered.".to_string()
    } else {
        nodes
            .iter()
            .map(|(name, kind)| format!("**{name}** \u{2014} {}", kind.as_str()))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let desc = format!(
        "Active backend: **{}**\nRegistered runtimes:\n{node_lines}",
        data.runtimes.local_kind().as_str()
    );
    super::send_card(
        ctx,
        ui::info("status", &data.config.brand, "Runtime info", &desc),
    )
    .await?;
    Ok(())
}

/// Backup the SQLite database into data/backups.
#[poise::command(prefix_command, rename = "db-backup")]
pub async fn db_backup(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Owner).await? {
        return Ok(());
    }
    let data = ctx.data();
    let card = match crate::tasks::backup_database(data).await {
        Ok(path) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "db-backup",
                "database",
                "ok",
                "",
            )
            .await;
            ui::success(
                "status",
                &data.config.brand,
                "Database backup complete",
                &format!("Saved to `{path}`."),
            )
        }
        Err(e) => ui::error(
            "status",
            &data.config.brand,
            &e.to_string(),
            "Check disk space and the configured database path.",
            "AUR-E-DB",
        ),
    };
    super::send_card(ctx, card).await?;
    Ok(())
}

/// Database health report.
#[poise::command(prefix_command, rename = "db-health")]
pub async fn db_health(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let h = data.db.health().await?;
    let desc = format!(
        "Ping: **{}**\nVPS rows: {}\nJob backlog: {}\nWAL mode: **{}**\nSize hint: {}",
        if h.ping_ok { "ok" } else { "failed" },
        h.vps_count,
        h.job_backlog,
        if h.wal_mode { "on" } else { "off" },
        ui::tokens::human_bytes(h.size_hint)
    );
    super::send_card(
        ctx,
        ui::info("status", &data.config.brand, "Database health", &desc),
    )
    .await?;
    Ok(())
}

/// Run the startup self-check now.
#[poise::command(prefix_command, rename = "self-check", aliases("check"))]
pub async fn self_check(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let report = crate::selfcheck::run(data).await;
    let lines = report
        .checks
        .iter()
        .map(|c| {
            let icon = match c.status.as_str() {
                "ok" => ui::emoji::icon_spaced("confirm"),
                "warn" => ui::emoji::icon_spaced("warning"),
                _ => ui::emoji::icon_spaced("error"),
            };
            format!("{icon}**{}** \u{2014} {}", c.name, c.detail)
        })
        .collect::<Vec<_>>()
        .join("\n");
    let title = format!("Self-check \u{2022} {}", report.summary());
    super::send_card(ctx, ui::info("status", &data.config.brand, &title, &lines)).await?;
    Ok(())
}

/// Show the persistent job queue.
#[poise::command(prefix_command, rename = "jobs", aliases("queue"))]
pub async fn jobs(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let jobs = crate::vps::jobs::recent(data.db.pool(), 15).await?;
    let card = if jobs.is_empty() {
        ui::info(
            "status",
            &data.config.brand,
            "Job queue",
            "No jobs recorded. Deploy something with `&create`.",
        )
    } else {
        let lines = jobs
            .iter()
            .map(|j| {
                format!(
                    "`#{}` **{}** \u{2022} {} \u{2022} attempts {} \u{2022} {}",
                    j.id, j.kind, j.status, j.attempts, j.progress
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        ui::info("status", &data.config.brand, "Job queue", &lines)
    };
    super::send_card(ctx, card).await?;
    Ok(())
}
