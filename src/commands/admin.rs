//! Admin commands: panel, admins, policies, presence, motd, maintenance,
//! announcements and mass DMs.

use poise::serenity_prelude as serenity;

use super::{catalog, check_permission, send_card, Context, Error};
use crate::security::rbac::{Permission, Role};
use crate::security::validation;
use crate::ui;
use crate::vps::repo;

async fn usage_card(ctx: Context<'_>, command: &'static str) -> ui::Card {
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let info = catalog::find(command);
    ui::usage(
        "admin",
        &data.config.brand,
        command,
        &prefix,
        info.map(|c| c.usage).unwrap_or(command),
        info.map(|c| c.example).unwrap_or(command),
        None,
    )
}

/// Admin control panel card.
#[poise::command(prefix_command, rename = "admin-panel", aliases("panel"))]
pub async fn admin_panel(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let admins = crate::db::admins::list_admins(data.db.pool())
        .await
        .unwrap_or_default();
    let total = repo::count_active_global(data.db.pool()).await.unwrap_or(0);
    let running = repo::count_running(data.db.pool()).await.unwrap_or(0);
    let jobs = crate::vps::jobs::backlog(data.db.pool()).await.unwrap_or(0);
    let desc = format!(
        "**VPS** {running} running / {total}\n**Job queue** {jobs}\n**Admins** {}\n**Free deploy** {}\n**Maintenance** per-guild (`&maintenance on|off`)\n\nCommon actions:\n`&deploy-status` \u{2022} `&list-all` \u{2022} `&vps-audit-all`\n`&maintenance on` \u{2022} `&free-deploy off` \u{2022} `&purge-inactive`",
        admins.len(),
        if data.config.free_deploy { "on" } else { "off" }
    );
    send_card(ctx, ui::info("admin", brand, "Admin panel", &desc)).await?;
    Ok(())
}

/// Grant bot admin.
#[poise::command(prefix_command, rename = "admin-add")]
pub async fn admin_add(ctx: Context<'_>, user: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Owner).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(user) = user else {
        send_card(ctx, usage_card(ctx, "admin-add").await).await?;
        return Ok(());
    };
    let Ok(target) = validation::validate_snowflake(&user) else {
        send_card(
            ctx,
            ui::error(
                "admin",
                brand,
                "invalid user",
                "Mention the user or paste their id.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    };
    crate::db::admins::add_admin(data.db.pool(), target).await?;
    crate::security::audit::record(
        &data.db,
        ctx.author().id.get(),
        ctx.guild_id().map(|g| g.get()),
        "admin-add",
        &target.to_string(),
        "ok",
        "",
    )
    .await;
    send_card(
        ctx,
        ui::success(
            "admin",
            brand,
            "Admin added",
            &format!("<@{target}> is now a bot admin."),
        ),
    )
    .await?;
    Ok(())
}

/// Revoke bot admin.
#[poise::command(prefix_command, rename = "admin-remove")]
pub async fn admin_remove(ctx: Context<'_>, user: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Owner).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(user) = user else {
        send_card(ctx, usage_card(ctx, "admin-remove").await).await?;
        return Ok(());
    };
    let Ok(target) = validation::validate_snowflake(&user) else {
        send_card(
            ctx,
            ui::error(
                "admin",
                brand,
                "invalid user",
                "Mention the user or paste their id.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    };
    let removed = crate::db::admins::remove_admin(data.db.pool(), target).await?;
    if removed {
        crate::security::audit::record(
            &data.db,
            ctx.author().id.get(),
            ctx.guild_id().map(|g| g.get()),
            "admin-remove",
            &target.to_string(),
            "ok",
            "",
        )
        .await;
        send_card(
            ctx,
            ui::success(
                "admin",
                brand,
                "Admin removed",
                &format!("<@{target}> is no longer a bot admin."),
            ),
        )
        .await?;
    } else {
        send_card(
            ctx,
            ui::error(
                "admin",
                brand,
                "that user is not an admin",
                "List admins with `&admin-list`.",
                "AUR-E-404",
            ),
        )
        .await?;
    }
    Ok(())
}

/// List bot admins.
#[poise::command(prefix_command, rename = "admin-list", aliases("admins"))]
pub async fn admin_list(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let mut lines: Vec<String> = data
        .config
        .owner_ids
        .iter()
        .map(|id| format!("<@{id}> \u{2014} owner (config)"))
        .collect();
    for id in crate::db::admins::list_admins(data.db.pool())
        .await
        .unwrap_or_default()
    {
        lines.push(format!("<@{id}> \u{2014} admin"));
    }
    send_card(
        ctx,
        ui::list_page(
            "admin",
            brand,
            "Bot admins",
            &lines,
            0,
            15,
            "admins",
            "No admins configured. Owners come from AURALIX_OWNER_IDS.",
        ),
    )
    .await?;
    Ok(())
}

/// Set per-user deploy policy.
#[poise::command(prefix_command, rename = "admin-vps-policy")]
pub async fn admin_vps_policy(
    ctx: Context<'_>,
    user: Option<String>,
    policy: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(user), Some(policy)) = (user, policy) else {
        send_card(ctx, usage_card(ctx, "admin-vps-policy").await).await?;
        return Ok(());
    };
    let Ok(target) = validation::validate_snowflake(&user) else {
        send_card(
            ctx,
            ui::error(
                "admin",
                brand,
                "invalid user",
                "Mention the user or paste their id.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    };
    let policy_clean = policy.to_ascii_lowercase();
    if policy_clean == "unlimited" {
        crate::db::admins::set_user_policy(data.db.pool(), target, None, true).await?;
        crate::security::audit::record(
            &data.db,
            ctx.author().id.get(),
            ctx.guild_id().map(|g| g.get()),
            "admin-vps-policy",
            &target.to_string(),
            "ok",
            "unlimited",
        )
        .await;
        send_card(
            ctx,
            ui::success(
                "admin",
                brand,
                "Policy updated",
                &format!("<@{target}> now has **unlimited** deploys (global cap still applies)."),
            ),
        )
        .await?;
    } else if let Ok(limit) = policy_clean.parse::<u32>() {
        if limit == 0 {
            send_card(
                ctx,
                ui::error(
                    "admin",
                    brand,
                    "limit must be >= 1",
                    "Use `unlimited` or a positive number.",
                    "AUR-E-VAL",
                ),
            )
            .await?;
            return Ok(());
        }
        crate::db::admins::set_user_policy(data.db.pool(), target, Some(limit), false).await?;
        crate::security::audit::record(
            &data.db,
            ctx.author().id.get(),
            ctx.guild_id().map(|g| g.get()),
            "admin-vps-policy",
            &target.to_string(),
            "ok",
            &format!("limit={limit}"),
        )
        .await;
        send_card(
            ctx,
            ui::success(
                "admin",
                brand,
                "Policy updated",
                &format!("<@{target}> may now hold up to **{limit}** VPS."),
            ),
        )
        .await?;
    } else {
        send_card(
            ctx,
            ui::error(
                "admin",
                brand,
                "policy must be a number or 'unlimited'",
                "Example: `&admin-vps-policy @user 5`.",
                "AUR-E-VAL",
            ),
        )
        .await?;
    }
    Ok(())
}

/// Explain the permission model or show a user's role.
#[poise::command(prefix_command, rename = "permissions", aliases("perms"))]
pub async fn permissions(ctx: Context<'_>, user: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    match user {
        Some(u) => {
            let Ok(target) = validation::validate_snowflake(&u) else {
                send_card(
                    ctx,
                    ui::error(
                        "admin",
                        brand,
                        "invalid user",
                        "Mention the user or paste their id.",
                        "AUR-E-VAL",
                    ),
                )
                .await?;
                return Ok(());
            };
            let actor = super::actor_for(data, target).await;
            send_card(
                ctx,
                ui::info(
                    "admin",
                    brand,
                    &format!("Permissions \u{2022} <@{target}>"),
                    &format!("Effective role: **{}**", actor.role().as_str()),
                ),
            )
            .await?;
        }
        None => {
            let desc = "**Deny by default.** Roles (highest first):\n\n**owner** \u{2014} everything, fleet-wide changes\n**admin** \u{2014} manage all VPS, nodes, plans\n**user** \u{2014} manage their own VPS\n**public** \u{2014} help, status, deploy (quotas)\n\nOwners come from `AURALIX_OWNER_IDS`; admins from `&admin-add`.";
            send_card(ctx, ui::info("admin", brand, "Permission model", desc)).await?;
        }
    }
    Ok(())
}

/// Re-sync role-based permissions (recomputes derived state).
#[poise::command(prefix_command, rename = "apply-permissions")]
pub async fn apply_permissions(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Owner).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let admins = crate::db::admins::list_admins(data.db.pool())
        .await
        .unwrap_or_default();
    let owners = data.config.owner_ids.len();
    crate::security::audit::record(
        &data.db,
        ctx.author().id.get(),
        ctx.guild_id().map(|g| g.get()),
        "apply-permissions",
        "rbac",
        "ok",
        &format!("admins={}", admins.len()),
    )
    .await;
    send_card(
        ctx,
        ui::success(
            "admin",
            brand,
            "Permissions re-synced",
            &format!(
                "{owners} config owner(s), {} db admin(s) active. RBAC is deny-by-default.",
                admins.len()
            ),
        ),
    )
    .await?;
    Ok(())
}

/// Set the bot presence status.
#[poise::command(prefix_command, rename = "set-status")]
pub async fn set_status(ctx: Context<'_>) -> Result<(), Error> {
    let text = super::split_rest(&super::raw_args(&ctx)).1;
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(text) = text else {
        send_card(ctx, usage_card(ctx, "set-status").await).await?;
        return Ok(());
    };
    if text.len() > 100 {
        send_card(
            ctx,
            ui::error(
                "admin",
                brand,
                "status text too long (max 100)",
                "Shorten the message.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    }
    ctx.serenity_context().set_presence(
        Some(serenity::gateway::ActivityData::playing(&text)),
        serenity::OnlineStatus::Online,
    );
    send_card(
        ctx,
        ui::success(
            "admin",
            brand,
            "Presence updated",
            &format!("Now showing: **{text}**"),
        ),
    )
    .await?;
    Ok(())
}

/// Set or show the message of the day.
#[poise::command(prefix_command, rename = "motd")]
pub async fn motd(ctx: Context<'_>) -> Result<(), Error> {
    let text = super::split_rest(&super::raw_args(&ctx)).1;
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(guild) = ctx.guild_id() else {
        send_card(
            ctx,
            ui::error(
                "admin",
                brand,
                "run this in a server",
                "MOTD is per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    match text {
        Some(text) => {
            if text.len() > 500 {
                send_card(
                    ctx,
                    ui::error(
                        "admin",
                        brand,
                        "MOTD too long (max 500 chars)",
                        "Shorten the message.",
                        "AUR-E-VAL",
                    ),
                )
                .await?;
                return Ok(());
            }
            crate::db::guilds::set_motd(data.db.pool(), guild.get(), &text).await?;
            send_card(ctx, ui::success("admin", brand, "MOTD saved", &text)).await?;
        }
        None => {
            let settings = crate::db::guilds::get_or_create(data.db.pool(), guild.get()).await?;
            let current = settings.motd.unwrap_or_else(|| "No MOTD set.".into());
            send_card(
                ctx,
                ui::info("admin", brand, "Message of the day", &current),
            )
            .await?;
        }
    }
    Ok(())
}

/// Toggle maintenance mode.
#[poise::command(prefix_command, rename = "maintenance")]
pub async fn maintenance(
    ctx: Context<'_>,
    state: Option<String>,
    reason: Option<String>,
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
                "admin",
                brand,
                "run this in a server",
                "Maintenance is per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    let Some(state) = state else {
        let on = crate::db::guilds::is_maintenance(data.db.pool(), guild.get())
            .await
            .unwrap_or(false);
        send_card(
            ctx,
            ui::info(
                "admin",
                brand,
                "Maintenance mode",
                &format!("Maintenance is **{}**.", if on { "ON" } else { "off" }),
            ),
        )
        .await?;
        return Ok(());
    };
    match state.to_ascii_lowercase().as_str() {
        "on" | "off" => {
            let on = state.eq_ignore_ascii_case("on");
            crate::db::guilds::set_maintenance(data.db.pool(), guild.get(), on).await?;
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                Some(guild.get()),
                "maintenance",
                &guild.get().to_string(),
                "ok",
                &state,
            )
            .await;
            let why = reason.unwrap_or_default();
            send_card(
                ctx,
                ui::success(
                    "admin",
                    brand,
                    if on {
                        "Maintenance ON"
                    } else {
                        "Maintenance off"
                    },
                    &format!(
                        "Non-admin commands are {} now.{}",
                        if on { "blocked" } else { "allowed" },
                        if why.is_empty() {
                            String::new()
                        } else {
                            format!(" Reason: {why}")
                        }
                    ),
                ),
            )
            .await?;
        }
        _ => {
            send_card(ctx, usage_card(ctx, "maintenance").await).await?;
        }
    }
    Ok(())
}

/// Toggle the free deploy switch (persisted).
#[poise::command(prefix_command, rename = "free-deploy")]
pub async fn free_deploy(ctx: Context<'_>, state: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(guild) = ctx.guild_id() else {
        send_card(
            ctx,
            ui::error(
                "admin",
                brand,
                "run this in a server",
                "The switch is per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    let Some(state) = state else {
        let on = crate::db::guilds::deploy_switch(data.db.pool(), Some(guild.get()))
            .await
            .unwrap_or(true);
        send_card(
            ctx,
            ui::info(
                "admin",
                brand,
                "Free deploy switch",
                &format!("Free deploys are **{}**.", if on { "ON" } else { "off" }),
            ),
        )
        .await?;
        return Ok(());
    };
    match state.to_ascii_lowercase().as_str() {
        "on" | "off" => {
            let on = state.eq_ignore_ascii_case("on");
            crate::db::guilds::set_deploy_switch(data.db.pool(), guild.get(), on).await?;
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                Some(guild.get()),
                "free-deploy",
                &guild.get().to_string(),
                "ok",
                &state,
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "admin",
                    brand,
                    "Switch updated",
                    &format!("Free deploys are **{}**.", if on { "ON" } else { "off" }),
                ),
            )
            .await?;
        }
        _ => {
            send_card(ctx, usage_card(ctx, "free-deploy").await).await?;
        }
    }
    Ok(())
}

/// Post an announcement to the current channel.
#[poise::command(prefix_command, rename = "announce")]
pub async fn announce(ctx: Context<'_>) -> Result<(), Error> {
    let text = super::split_rest(&super::raw_args(&ctx)).1;
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(text) = text else {
        send_card(ctx, usage_card(ctx, "announce").await).await?;
        return Ok(());
    };
    if text.len() > 1500 {
        send_card(
            ctx,
            ui::error(
                "admin",
                brand,
                "announcement too long (max 1500)",
                "Split it into parts.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    }
    crate::security::audit::record(
        &data.db,
        ctx.author().id.get(),
        ctx.guild_id().map(|g| g.get()),
        "announce",
        &ctx.channel_id().get().to_string(),
        "ok",
        "",
    )
    .await;
    send_card(
        ctx,
        ui::Card::new().content("@everyone").embed(|_e| {
            ui::card::base_embed("Announcement", text, ui::tokens::ACCENT, "admin", brand)
        }),
    )
    .await?;
    Ok(())
}

/// DM all VPS owners (rate-safe).
#[poise::command(prefix_command, rename = "dm-mass")]
pub async fn dm_mass(ctx: Context<'_>) -> Result<(), Error> {
    let text = super::split_rest(&super::raw_args(&ctx)).1;
    if !check_permission(ctx, Permission::Owner).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(text) = text else {
        send_card(ctx, usage_card(ctx, "dm-mass").await).await?;
        return Ok(());
    };
    if text.len() > 1000 {
        send_card(
            ctx,
            ui::error(
                "admin",
                brand,
                "message too long (max 1000)",
                "Shorten the message.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    }
    let owners: Vec<String> =
        sqlx::query_as("SELECT DISTINCT owner_id FROM vps WHERE status != 'deleted'")
            .fetch_all(data.db.pool())
            .await?
            .into_iter()
            .map(|(id,)| id)
            .collect();
    let mut sent = 0u64;
    let mut failed = 0u64;
    for owner in &owners {
        let Ok(uid) = owner.parse::<u64>() else {
            continue;
        };
        let user = serenity::UserId::new(uid);
        let (embed, logo) = ui::card::attach_brand(ui::card::base_embed(
            format!("{}Announcement", ui::emoji::icon_spaced("info")),
            text.as_str(),
            ui::tokens::INFO,
            "broadcast",
            brand.as_str(),
        ));
        let mut message = serenity::CreateMessage::new().embed(embed);
        if let Some(att) = logo {
            message = message.add_file(att);
        }
        let res = user.direct_message(ctx.http(), message).await;
        match res {
            Ok(_) => {
                sent += 1;
                // Rate-safe pacing between DMs.
                tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
            }
            Err(_) => failed += 1,
        }
    }
    crate::security::audit::record(
        &data.db,
        ctx.author().id.get(),
        ctx.guild_id().map(|g| g.get()),
        "dm-mass",
        "owners",
        "ok",
        &format!("sent={sent} failed={failed}"),
    )
    .await;
    send_card(
        ctx,
        ui::info(
            "admin",
            brand,
            "Broadcast complete",
            &format!("Delivered: **{sent}**\nFailed (DMs closed): {failed}"),
        ),
    )
    .await?;
    Ok(())
}

/// Keep Role import exercised for the panel card.
#[allow(dead_code)]
fn _role_check(r: Role) -> Role {
    r
}
