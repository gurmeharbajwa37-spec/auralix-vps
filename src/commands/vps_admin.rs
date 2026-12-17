//! Admin VPS commands: expiry control, suspension, purge, claim, KVM.

use chrono::{DateTime, NaiveDate, Utc};

use super::{catalog, check_permission, send_card, Context, Error};
use crate::security::rbac::Permission;
use crate::ui;
use crate::vps::{self, repo};

async fn usage_card(ctx: Context<'_>, command: &'static str) -> ui::Card {
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let info = catalog::find(command);
    ui::usage(
        "vps",
        &data.config.brand,
        command,
        &prefix,
        info.map(|c| c.usage).unwrap_or(command),
        info.map(|c| c.example).unwrap_or(command),
        None,
    )
}

/// Admin: extend expiry of any VPS.
#[poise::command(prefix_command, rename = "renew-vps")]
pub async fn renew_vps(
    ctx: Context<'_>,
    name: Option<String>,
    days: Option<i64>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(days)) = (name, days) else {
        send_card(ctx, usage_card(ctx, "renew-vps").await).await?;
        return Ok(());
    };
    if !(1..=3650).contains(&days) {
        send_card(
            ctx,
            ui::error(
                "vps",
                brand,
                "days must be 1-3650",
                "Try `&renew-vps <name> 30`.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    }
    match repo::get(data.db.pool(), &name).await? {
        Some(row) => {
            let exp = vps::renew(&data.db, &row, days).await?;
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "renew-vps",
                &row.name,
                "ok",
                &format!("{days}d"),
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "vps",
                    brand,
                    "Expiry extended",
                    &format!("**{name}** expires <t:{exp}:R>."),
                ),
            )
            .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    brand,
                    &format!("no VPS named '{name}'"),
                    "Use `&list-all`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Admin: set an exact expiry (days from now or YYYY-MM-DD).
#[poise::command(prefix_command, rename = "setexpire")]
pub async fn setexpire(
    ctx: Context<'_>,
    name: Option<String>,
    spec: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(spec)) = (name, spec) else {
        send_card(ctx, usage_card(ctx, "setexpire").await).await?;
        return Ok(());
    };
    let expiry = if let Ok(date) = NaiveDate::parse_from_str(&spec, "%Y-%m-%d") {
        DateTime::from_timestamp(
            date.and_hms_opt(0, 0, 0)
                .unwrap_or_default()
                .and_utc()
                .timestamp(),
            0,
        )
        .map(|dt| dt.timestamp())
    } else if let Ok(days) = spec.parse::<i64>() {
        if (1..=3650).contains(&days) {
            Some(vps::expiry::compute_expiry(Utc::now(), days))
        } else {
            None
        }
    } else {
        None
    };
    let Some(expiry) = expiry else {
        send_card(
            ctx,
            ui::error(
                "vps",
                brand,
                "expiry must be days (1-3650) or YYYY-MM-DD",
                "Try `&setexpire <name> 2026-12-31`.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    };
    match repo::get(data.db.pool(), &name).await? {
        Some(row) => {
            vps::set_expire(&data.db, &row, Some(expiry)).await?;
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "setexpire",
                &row.name,
                "ok",
                &spec,
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "vps",
                    brand,
                    "Expiry set",
                    &format!("**{name}** expires <t:{expiry}:R>."),
                ),
            )
            .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    brand,
                    &format!("no VPS named '{name}'"),
                    "Use `&list-all`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Admin: make a VPS permanent.
#[poise::command(prefix_command, rename = "removeexpire")]
pub async fn removeexpire(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "removeexpire").await).await?;
        return Ok(());
    };
    match repo::get(data.db.pool(), &name).await? {
        Some(row) => {
            vps::set_expire(&data.db, &row, None).await?;
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "removeexpire",
                &row.name,
                "ok",
                "",
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "vps",
                    brand,
                    "Expiry removed",
                    &format!("**{name}** is now permanent."),
                ),
            )
            .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    brand,
                    &format!("no VPS named '{name}'"),
                    "Use `&list-all`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Admin: extend expiry by days.
#[poise::command(prefix_command, rename = "extendexpire")]
pub async fn extendexpire(
    ctx: Context<'_>,
    name: Option<String>,
    days: Option<i64>,
) -> Result<(), Error> {
    renew_vps_inner(ctx, name, days, "extendexpire").await
}

async fn renew_vps_inner(
    ctx: Context<'_>,
    name: Option<String>,
    days: Option<i64>,
    cmd: &'static str,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(days)) = (name, days) else {
        send_card(ctx, usage_card(ctx, cmd).await).await?;
        return Ok(());
    };
    if !(1..=3650).contains(&days) {
        send_card(
            ctx,
            ui::error(
                "vps",
                brand,
                "days must be 1-3650",
                "Try 7, 14 or 30.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    }
    match repo::get(data.db.pool(), &name).await? {
        Some(row) => {
            let exp = vps::renew(&data.db, &row, days).await?;
            send_card(
                ctx,
                ui::success(
                    "vps",
                    brand,
                    "Expiry extended",
                    &format!("**{name}** expires <t:{exp}:R>."),
                ),
            )
            .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    brand,
                    &format!("no VPS named '{name}'"),
                    "Use `&list-all`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Admin: suspend a VPS with a reason.
#[poise::command(prefix_command, rename = "suspend-vps", aliases("suspend"))]
pub async fn suspend_vps(
    ctx: Context<'_>,
    name: Option<String>,
    reason: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "suspend-vps").await).await?;
        return Ok(());
    };
    let why = reason.unwrap_or_else(|| "no reason given".into());
    match repo::get(data.db.pool(), &name).await? {
        Some(row) => {
            let handle = send_card(
                ctx,
                ui::busy(
                    "vps",
                    brand,
                    &format!("{}Suspending…", ui::emoji::icon_spaced("suspended")),
                    &format!("Stopping **{name}** and marking it suspended."),
                    "about 5\u{2013}20 seconds",
                ),
            )
            .await?;
            let mut updated = row.clone();
            let res = vps::lifecycle(
                &data.db,
                &data.runtimes,
                &row,
                vps::LifecycleAction::Stop { force: true },
            )
            .await;
            if res.is_ok() {
                updated.status = "suspended".into();
                repo::set_status(data.db.pool(), &row.id, "suspended").await?;
                repo::set_suspended(data.db.pool(), &row.id, true).await?;
            }
            vps::log_suspension(&data.db, &row, ctx.author().id.get(), "suspend", &why).await?;
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "suspend-vps",
                &row.name,
                "ok",
                &why,
            )
            .await;
            handle
                .edit(
                    ctx,
                    ui::success(
                        "vps",
                        brand,
                        "VPS suspended",
                        &format!("**{name}** stopped and marked suspended.\nReason: {why}"),
                    )
                    .into_reply(),
                )
                .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    brand,
                    &format!("no VPS named '{name}'"),
                    "Use `&list-all`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Admin: resume a suspended VPS.
#[poise::command(prefix_command, rename = "unsuspend-vps", aliases("unsuspend"))]
pub async fn unsuspend_vps(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "unsuspend-vps").await).await?;
        return Ok(());
    };
    match repo::get(data.db.pool(), &name).await? {
        Some(row) => {
            let handle = send_card(
                ctx,
                ui::busy(
                    "vps",
                    brand,
                    &format!("{}Resuming…", ui::emoji::icon_spaced("start")),
                    &format!("Clearing the suspension on **{name}** and starting it."),
                    "about 5\u{2013}20 seconds",
                ),
            )
            .await?;
            let res =
                vps::lifecycle(&data.db, &data.runtimes, &row, vps::LifecycleAction::Start).await;
            repo::set_suspended(data.db.pool(), &row.id, false).await?;
            vps::log_suspension(&data.db, &row, ctx.author().id.get(), "unsuspend", "").await?;
            match res {
                Ok(_) => {
                    handle
                        .edit(
                            ctx,
                            ui::success(
                                "vps",
                                brand,
                                "VPS resumed",
                                &format!("**{name}** is running again."),
                            )
                            .into_reply(),
                        )
                        .await?;
                }
                Err(e) => {
                    handle
                        .edit(
                            ctx,
                            ui::error(
                                "vps",
                                brand,
                                &e.to_string(),
                                "The runtime may need attention; try again.",
                                "AUR-E-RTM",
                            )
                            .into_reply(),
                        )
                        .await?;
                }
            }
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    brand,
                    &format!("no VPS named '{name}'"),
                    "Use `&list-all`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Admin: suspension history.
#[poise::command(prefix_command, rename = "suspension-logs")]
pub async fn suspension_logs(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "suspension-logs").await).await?;
        return Ok(());
    };
    match repo::get(data.db.pool(), &name).await? {
        Some(row) => {
            let log = vps::suspension_log(&data.db, &row.id).await?;
            let lines: Vec<String> = log
                .iter()
                .map(|(actor, action, ts)| {
                    format!("<t:{ts}:R> \u{2022} <@{actor}> \u{2022} {action}")
                })
                .collect();
            send_card(
                ctx,
                ui::list_page(
                    "vps",
                    brand,
                    &format!("Suspension log \u{2022} {name}"),
                    &lines,
                    0,
                    10,
                    "suslogs",
                    "No suspensions recorded.",
                ),
            )
            .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    brand,
                    &format!("no VPS named '{name}'"),
                    "Use `&list-all`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Owner: stop every running VPS.
#[poise::command(prefix_command, rename = "stop-vps-all")]
pub async fn stop_vps_all(ctx: Context<'_>, confirm: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Owner).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    if confirm.as_deref() != Some("confirm") {
        send_card(
            ctx,
            ui::confirm(
                "vps",
                brand,
                "Stop ALL running VPS?",
                "This stops every running instance fleet-wide. Run `&stop-vps-all confirm` to proceed.",
                "aur:confirm:stop-vps-all:all",
                "aur:cancel:stop-all",
                ui::Icons::for_guild(ctx.guild_id()),
            ),
        )
        .await?;
        return Ok(());
    }
    let rows = repo::list_all(data.db.pool()).await?;
    let running = rows.iter().filter(|r| r.status == "running").count();
    let handle = send_card(
        ctx,
        ui::busy(
            "vps",
            brand,
            &format!("{}Stopping fleet…", ui::emoji::icon_spaced("stop")),
            &format!("Stopping all {running} running VPS fleet-wide."),
            "about 5\u{2013}20 seconds per VPS",
        ),
    )
    .await?;
    let mut stopped = 0usize;
    let mut failed = 0usize;
    for row in rows.iter().filter(|r| r.status == "running") {
        if vps::lifecycle(
            &data.db,
            &data.runtimes,
            row,
            vps::LifecycleAction::Stop { force: true },
        )
        .await
        .is_ok()
        {
            stopped += 1;
        } else {
            failed += 1;
        }
    }
    crate::security::audit::record(
        &data.db,
        ctx.author().id.get(),
        ctx.guild_id().map(|g| g.get()),
        "stop-vps-all",
        "fleet",
        "ok",
        &format!("stopped={stopped} failed={failed}"),
    )
    .await;
    handle
        .edit(
            ctx,
            ui::success(
                "vps",
                brand,
                "Fleet stopped",
                &format!("Stopped {stopped} VPS; {failed} failed."),
            )
            .into_reply(),
        )
        .await?;
    Ok(())
}

/// Admin: delete expired VPS instances (confirm required).
#[poise::command(prefix_command, rename = "purge-inactive")]
pub async fn purge_inactive(ctx: Context<'_>, confirm: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let now = Utc::now().timestamp();
    let expired = repo::expiring_before(data.db.pool(), now).await?;
    if expired.is_empty() {
        send_card(
            ctx,
            ui::info("vps", brand, "Nothing to purge", "No expired VPS found."),
        )
        .await?;
        return Ok(());
    }
    if confirm.as_deref() != Some("confirm") {
        let names: Vec<String> = expired.iter().map(|v| v.name.clone()).collect();
        send_card(
            ctx,
            ui::confirm(
                "vps",
                brand,
                "Purge expired VPS?",
                &format!(
                    "This deletes: {}.\nRun `&purge-inactive confirm`.",
                    names.join(", ")
                ),
                "aur:confirm:purge-inactive:all",
                "aur:cancel:purge",
                ui::Icons::for_guild(ctx.guild_id()),
            ),
        )
        .await?;
        return Ok(());
    }
    let purge_count = expired.len();
    let handle = send_card(
        ctx,
        ui::busy(
            "vps",
            brand,
            &format!("{}Purging expired VPS…", ui::emoji::icon_spaced("delete")),
            &format!("Destroying {purge_count} expired VPS and all of their data."),
            "about 5\u{2013}20 seconds per VPS",
        ),
    )
    .await?;
    let mut deleted = Vec::new();
    for row in &expired {
        if vps::delete(&data.db, &data.runtimes, row).await.is_ok() {
            deleted.push(row.name.clone());
        }
    }
    crate::security::audit::record(
        &data.db,
        ctx.author().id.get(),
        ctx.guild_id().map(|g| g.get()),
        "purge-inactive",
        "fleet",
        "ok",
        &deleted.join(","),
    )
    .await;
    handle
        .edit(
            ctx,
            ui::success(
                "vps",
                brand,
                "Purge complete",
                &format!("Deleted {} expired VPS.", deleted.len()),
            )
            .into_reply(),
        )
        .await?;
    Ok(())
}

/// Admin: stop orphaned runtime instances with no DB row.
#[poise::command(prefix_command, rename = "cleanup-safe")]
pub async fn cleanup_safe(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Ok(rt) = data.runtimes.for_node("local") else {
        send_card(
            ctx,
            ui::error(
                "vps",
                brand,
                "no runtime configured",
                "Check AURALIX_RUNTIME.",
                "AUR-E-CFG",
            ),
        )
        .await?;
        return Ok(());
    };
    let handle = send_card(
        ctx,
        ui::busy(
            "vps",
            brand,
            &format!("{}Cleanup scan…", ui::emoji::icon_spaced("working")),
            "Listing runtime instances and removing orphaned `auralix-*` ones with no database row.",
            "about 10\u{2013}30 seconds",
        ),
    )
    .await?;
    let instances = match rt.list().await {
        Ok(l) => l,
        Err(e) => {
            handle
                .edit(
                    ctx,
                    ui::error(
                        "vps",
                        brand,
                        &e.to_string(),
                        "Check the daemon with `&self-check`.",
                        "AUR-E-RTM",
                    )
                    .into_reply(),
                )
                .await?;
            return Ok(());
        }
    };
    let mut cleaned: Vec<String> = Vec::new();
    for inst in instances {
        let orphan = repo::get(data.db.pool(), &inst.name).await?.is_none()
            && inst.name.starts_with("auralix-");
        if orphan && rt.delete(&inst.name).await.is_ok() {
            cleaned.push(inst.name);
        }
    }
    if cleaned.is_empty() {
        handle
            .edit(
                ctx,
                ui::info(
                    "vps",
                    brand,
                    "Cleanup complete",
                    "No orphaned auralix-* instances found.",
                )
                .into_reply(),
            )
            .await?;
    } else {
        crate::security::audit::record(
            &data.db,
            ctx.author().id.get(),
            ctx.guild_id().map(|g| g.get()),
            "cleanup-safe",
            "runtime",
            "ok",
            &cleaned.join(","),
        )
        .await;
        handle
            .edit(
                ctx,
                ui::success(
                    "vps",
                    brand,
                    "Cleanup complete",
                    &format!("Deleted orphans: {}", cleaned.join(", ")),
                )
                .into_reply(),
            )
            .await?;
    }
    Ok(())
}

/// Admin: take ownership of a VPS.
#[poise::command(prefix_command, rename = "claim")]
pub async fn claim(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "claim").await).await?;
        return Ok(());
    };
    match repo::get(data.db.pool(), &name).await? {
        Some(row) => {
            repo::set_owner(data.db.pool(), &row.id, ctx.author().id.get()).await?;
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "claim",
                &row.name,
                "ok",
                &format!("from {}", row.owner_id),
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "vps",
                    brand,
                    "Ownership claimed",
                    &format!("**{name}** now belongs to you."),
                ),
            )
            .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    brand,
                    &format!("no VPS named '{name}'"),
                    "Use `&list-all`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}
