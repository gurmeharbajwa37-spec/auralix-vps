//! Invite commands.

use poise::serenity_prelude as serenity;

use super::{catalog, check_permission, send_card, Context, Error};
use crate::invites;
use crate::security::rbac::Permission;
use crate::ui;
use crate::vps::repo;

async fn usage_card(ctx: Context<'_>, command: &'static str) -> ui::Card {
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let info = catalog::find(command);
    ui::usage(
        "invites",
        &data.config.brand,
        command,
        &prefix,
        info.map(|c| c.usage).unwrap_or(command),
        info.map(|c| c.example).unwrap_or(command),
        None,
    )
}

fn need_guild(ctx: &Context<'_>) -> Option<serenity::GuildId> {
    ctx.guild_id()
}

/// Show your invite count and rewards progress.
#[poise::command(prefix_command, rename = "invite", aliases("invites"))]
pub async fn invite(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(guild) = need_guild(&ctx) else {
        send_card(
            ctx,
            ui::error(
                "invites",
                brand,
                "run this in a server",
                "Invite tracking is per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    let user = ctx.author().id.get();
    let active = invites::active_count(data.db.pool(), guild.get(), user)
        .await
        .unwrap_or(0);
    let total = invites::total_count(data.db.pool(), guild.get(), user)
        .await
        .unwrap_or(0);
    let rewards = invites::list_rewards(data.db.pool(), guild.get())
        .await
        .unwrap_or_default();
    let next = rewards
        .iter()
        .filter(|r| r.enabled != 0 && r.invites_needed > active)
        .min_by_key(|r| r.invites_needed);
    let next_line = next
        .map(|r| {
            format!(
                "\nNext reward: **{}** at {active}/{} invites",
                r.title, r.invites_needed
            )
        })
        .unwrap_or_default();
    send_card(
        ctx,
        ui::info(
            "invites",
            brand,
            "Your invites",
            &format!("Active invites: **{active}**\nHistorical: {total}{next_line}"),
        ),
    )
    .await?;
    Ok(())
}

/// Server invite leaderboard.
#[poise::command(prefix_command, rename = "invite-stats")]
pub async fn invite_stats(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(guild) = need_guild(&ctx) else {
        send_card(
            ctx,
            ui::error(
                "invites",
                brand,
                "run this in a server",
                "Invite tracking is per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    let board = invites::leaderboard(data.db.pool(), guild.get(), 15)
        .await
        .unwrap_or_default();
    let lines: Vec<String> = board
        .iter()
        .map(|(inviter, count)| format!("<@{inviter}> \u{2014} **{count}**"))
        .collect();
    send_card(
        ctx,
        ui::list_page(
            "invites",
            brand,
            "Invite leaderboard",
            &lines,
            0,
            10,
            "invstats",
            "No invites recorded yet.",
        ),
    )
    .await?;
    Ok(())
}

/// Rebuild invite tracking from Discord (diff snapshot).
#[poise::command(prefix_command, rename = "invite-sync")]
pub async fn invite_sync(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(guild) = need_guild(&ctx) else {
        send_card(
            ctx,
            ui::error(
                "invites",
                brand,
                "run this in a server",
                "Invite tracking is per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    // Snapshot current uses so future joins can be diffed precisely.
    let invite_list = guild.invites(&ctx.serenity_context().http).await;
    match invite_list {
        Ok(list) => {
            let snapshot: Vec<(String, i64)> = list
                .iter()
                .map(|i| (i.code.clone(), i.uses as i64))
                .collect();
            data.db
                .kv_set(
                    &format!("invitesnapshot:{}", guild.get()),
                    &serde_json::to_string(&snapshot).unwrap_or_else(|_| "[]".into()),
                )
                .await?;
            send_card(
                ctx,
                ui::success(
                    "invites",
                    brand,
                    "Snapshot saved",
                    &format!(
                        "Tracking {} invite codes. New joins are credited automatically.",
                        snapshot.len()
                    ),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "invites",
                    brand,
                    &e.to_string(),
                    "I need the Manage Server permission to read invites.",
                    "AUR-E-ACL",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Invite audit trail for a user.
#[poise::command(prefix_command, rename = "invite-audit")]
pub async fn invite_audit(ctx: Context<'_>, user: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(guild) = need_guild(&ctx) else {
        send_card(
            ctx,
            ui::error(
                "invites",
                brand,
                "run this in a server",
                "Invite tracking is per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    match user {
        Some(u) => {
            let Ok(target) = crate::security::validation::validate_snowflake(&u) else {
                send_card(
                    ctx,
                    ui::error(
                        "invites",
                        brand,
                        "invalid user",
                        "Mention the user or paste their id.",
                        "AUR-E-VAL",
                    ),
                )
                .await?;
                return Ok(());
            };
            let active = invites::active_count(data.db.pool(), guild.get(), target)
                .await
                .unwrap_or(0);
            let total = invites::total_count(data.db.pool(), guild.get(), target)
                .await
                .unwrap_or(0);
            send_card(
                ctx,
                ui::info(
                    "invites",
                    brand,
                    &format!("Audit \u{2022} <@{target}>"),
                    &format!("Active: {active}\nHistorical: {total}"),
                ),
            )
            .await?;
        }
        None => {
            let board = invites::leaderboard(data.db.pool(), guild.get(), 20)
                .await
                .unwrap_or_default();
            let lines: Vec<String> = board
                .iter()
                .map(|(inviter, count)| format!("<@{inviter}> \u{2014} {count}"))
                .collect();
            send_card(
                ctx,
                ui::list_page(
                    "invites",
                    brand,
                    "Invite audit",
                    &lines,
                    0,
                    10,
                    "invaudit",
                    "No data.",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// List invite reward tiers.
#[poise::command(prefix_command, rename = "invite-rewards")]
pub async fn invite_rewards(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(guild) = need_guild(&ctx) else {
        send_card(
            ctx,
            ui::error(
                "invites",
                brand,
                "run this in a server",
                "Invite tracking is per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    let rewards = invites::list_rewards(data.db.pool(), guild.get())
        .await
        .unwrap_or_default();
    let lines: Vec<String> = rewards
        .iter()
        .map(|r| {
            format!(
                "`#{}` **{}** \u{2022} <@&{}> at {} invites {}",
                r.id,
                r.title,
                r.role_id,
                r.invites_needed,
                if r.enabled != 0 {
                    ui::emoji::icon("confirm")
                } else {
                    ui::emoji::icon("cancel")
                }
            )
        })
        .collect();
    send_card(
        ctx,
        ui::list_page(
            "invites",
            brand,
            "Invite rewards",
            &lines,
            0,
            10,
            "invrewards",
            "No reward tiers configured. Add one with `&invite-reward-add`.",
        ),
    )
    .await?;
    Ok(())
}

/// Add an invite reward tier.
#[poise::command(prefix_command, rename = "invite-reward-add")]
pub async fn invite_reward_add(
    ctx: Context<'_>,
    needed: Option<i64>,
    role: Option<String>,
) -> Result<(), Error> {
    reward_mutate(ctx, needed, role, RewardAction::Add).await
}

/// Edit an invite reward tier.
#[poise::command(
    prefix_command,
    rename = "invite-reward-edit",
    aliases("invite-reward-update")
)]
pub async fn invite_reward_edit(
    ctx: Context<'_>,
    id: Option<i64>,
    needed: Option<i64>,
    role: Option<String>,
) -> Result<(), Error> {
    let action = match (&id, &needed, &role) {
        (Some(id), Some(_), Some(_)) => RewardAction::Edit(*id),
        _ => RewardAction::Usage("invite-reward-edit"),
    };
    reward_mutate(ctx, needed, role, action).await
}

/// Toggle an invite reward tier.
#[poise::command(prefix_command, rename = "invite-reward-toggle")]
pub async fn invite_reward_toggle(ctx: Context<'_>, id: Option<i64>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(guild) = need_guild(&ctx) else {
        send_card(
            ctx,
            ui::error(
                "invites",
                brand,
                "run this in a server",
                "Invite tracking is per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    let Some(id) = id else {
        send_card(ctx, usage_card(ctx, "invite-reward-toggle").await).await?;
        return Ok(());
    };
    match invites::toggle_reward(data.db.pool(), guild.get(), id).await {
        Ok(Some(state)) => {
            send_card(
                ctx,
                ui::success(
                    "invites",
                    brand,
                    "Reward updated",
                    &format!(
                        "Tier `#{id}` is now {}.",
                        if state { "enabled" } else { "disabled" }
                    ),
                ),
            )
            .await?;
        }
        Ok(None) => {
            send_card(
                ctx,
                ui::error(
                    "invites",
                    brand,
                    &format!("no reward tier #{id}"),
                    "List tiers with `&invite-rewards`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "invites",
                    brand,
                    &e.to_string(),
                    "Try again shortly.",
                    "AUR-E-DB",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Remove an invite reward tier.
#[poise::command(prefix_command, rename = "invite-reward-remove")]
pub async fn invite_reward_remove(ctx: Context<'_>, id: Option<i64>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(guild) = need_guild(&ctx) else {
        send_card(
            ctx,
            ui::error(
                "invites",
                brand,
                "run this in a server",
                "Invite tracking is per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    let Some(id) = id else {
        send_card(ctx, usage_card(ctx, "invite-reward-remove").await).await?;
        return Ok(());
    };
    match invites::remove_reward(data.db.pool(), guild.get(), id).await {
        Ok(true) => {
            send_card(
                ctx,
                ui::success(
                    "invites",
                    brand,
                    "Reward removed",
                    &format!("Tier `#{id}` deleted."),
                ),
            )
            .await?;
        }
        Ok(false) => {
            send_card(
                ctx,
                ui::error(
                    "invites",
                    brand,
                    &format!("no reward tier #{id}"),
                    "List tiers with `&invite-rewards`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "invites",
                    brand,
                    &e.to_string(),
                    "Try again shortly.",
                    "AUR-E-DB",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

enum RewardAction {
    Add,
    Edit(i64),
    Usage(&'static str),
}

async fn reward_mutate(
    ctx: Context<'_>,
    needed: Option<i64>,
    role: Option<String>,
    action: RewardAction,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(guild) = need_guild(&ctx) else {
        send_card(
            ctx,
            ui::error(
                "invites",
                brand,
                "run this in a server",
                "Invite tracking is per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    let (Some(needed), Some(role)) = (needed, role) else {
        let cmd = match action {
            RewardAction::Usage(c) => c,
            _ => "invite-reward-add",
        };
        send_card(ctx, usage_card(ctx, cmd).await).await?;
        return Ok(());
    };
    let role_id = match crate::security::validation::validate_snowflake(&role) {
        Ok(id) => id,
        Err(_) => {
            send_card(
                ctx,
                ui::error(
                    "invites",
                    brand,
                    "invalid role",
                    "Mention the role like `@VIP`.",
                    "AUR-E-VAL",
                ),
            )
            .await?;
            return Ok(());
        }
    };
    match action {
        RewardAction::Add => match invites::add_reward(
            data.db.pool(),
            guild.get(),
            role_id,
            needed,
            &format!("Tier at {needed}"),
        )
        .await
        {
            Ok(id) => {
                crate::security::audit::record(
                    &data.db,
                    ctx.author().id.get(),
                    Some(guild.get()),
                    "invite-reward-add",
                    &format!("tier-{id}"),
                    "ok",
                    &format!("role={role_id} needed={needed}"),
                )
                .await;
                send_card(
                    ctx,
                    ui::success(
                        "invites",
                        brand,
                        "Reward added",
                        &format!("Tier `#{id}`: <@&{role_id}> at {needed} invites."),
                    ),
                )
                .await?;
            }
            Err(e) => {
                send_card(
                    ctx,
                    ui::error(
                        "invites",
                        brand,
                        &e.to_string(),
                        "Invites needed must be >= 1.",
                        "AUR-E-VAL",
                    ),
                )
                .await?;
            }
        },
        RewardAction::Edit(id) => {
            match invites::edit_reward(data.db.pool(), guild.get(), id, role_id, needed).await {
                Ok(true) => {
                    send_card(
                        ctx,
                        ui::success(
                            "invites",
                            brand,
                            "Reward updated",
                            &format!("Tier `#{id}`: <@&{role_id}> at {needed} invites."),
                        ),
                    )
                    .await?;
                }
                Ok(false) => {
                    send_card(
                        ctx,
                        ui::error(
                            "invites",
                            brand,
                            &format!("no reward tier #{id}"),
                            "List tiers with `&invite-rewards`.",
                            "AUR-E-404",
                        ),
                    )
                    .await?;
                }
                Err(e) => {
                    send_card(
                        ctx,
                        ui::error(
                            "invites",
                            brand,
                            &e.to_string(),
                            "Try again shortly.",
                            "AUR-E-DB",
                        ),
                    )
                    .await?;
                }
            }
        }
        RewardAction::Usage(c) => {
            send_card(ctx, usage_card(ctx, c).await).await?;
        }
    }
    let _ = repo::count_active_global(data.db.pool()).await;
    Ok(())
}
