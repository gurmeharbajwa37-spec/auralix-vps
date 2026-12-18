//! Admin VPS commands: expiry control, suspension, purge, claim, KVM.

use chrono::{DateTime, NaiveDate, Utc};
use poise::serenity_prelude as serenity;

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

/// Best-effort post a suspension event to the guild's private log channel.
async fn log_suspension(ctx: &Context<'_>, vps_name: &str, action: &str, detail: &str) {
    let Some(gid) = ctx.guild_id().map(|g| g.get()) else {
        return;
    };
    crate::logging::channels::log_event(
        ctx.data(),
        ctx.http(),
        gid,
        crate::logging::channels::LogKind::Suspension,
        &format!("{action}: {vps_name}"),
        detail,
    )
    .await;
}

/// Best-effort post an abuser / high-specs event to the guild's private log
/// channel (RAM warnings, auto-suspend records, resource changes).
async fn log_abuser(ctx: &Context<'_>, title: &str, detail: &str) {
    let Some(gid) = ctx.guild_id().map(|g| g.get()) else {
        return;
    };
    crate::logging::channels::log_event(
        ctx.data(),
        ctx.http(),
        gid,
        crate::logging::channels::LogKind::Abuser,
        title,
        detail,
    )
    .await;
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

/// Admin: add days to a VPS expiry (friendlier alias of the renew family).
#[poise::command(prefix_command, rename = "days-add", aliases("add-days"))]
pub async fn days_add(
    ctx: Context<'_>,
    name: Option<String>,
    days: Option<i64>,
) -> Result<(), Error> {
    renew_vps_inner(ctx, name, days, "days-add").await
}

/// Admin: add CPU / RAM / disk to another user's VPS.
///
/// The given amounts are **added** to the current allocation (RAM is given in
/// GB, like `&create`), then the instance is resized in place. Totals that
/// exceed the configured maxima are rejected by [`vps::resize`].
#[poise::command(prefix_command, rename = "resource-add", aliases("add-resources"))]
pub async fn resource_add(
    ctx: Context<'_>,
    name: Option<String>,
    cpu: Option<u32>,
    ram_gb: Option<u32>,
    disk_gb: Option<u32>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(cpu), Some(ram_gb), Some(disk_gb)) = (name, cpu, ram_gb, disk_gb) else {
        send_card(ctx, usage_card(ctx, "resource-add").await).await?;
        return Ok(());
    };
    if cpu == 0 && ram_gb == 0 && disk_gb == 0 {
        send_card(
            ctx,
            ui::error(
                "vps",
                brand,
                "add at least one of cpu, ram or disk",
                "Try `&resource-add <name> <cpu> <ram_gb> <disk_gb>`.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    }
    let Some(ram_mb) = ram_gb.checked_mul(1024) else {
        send_card(
            ctx,
            ui::error(
                "vps",
                brand,
                "That RAM value is too large.",
                "Try a smaller value.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    };
    match repo::get(data.db.pool(), &name).await? {
        Some(row) => {
            let new_cpu = row.cpu.saturating_add(cpu);
            let new_mem = row.memory_mb.saturating_add(ram_mb);
            let new_disk = row.disk_gb.saturating_add(disk_gb);
            let handle = send_card(
                ctx,
                ui::busy(
                    "vps",
                    brand,
                    &format!("{}Adding resources…", ui::emoji::icon_spaced("resources")),
                    &format!(
                        "Growing **{}** by {cpu} vCPU / {ram_gb} GB RAM / {disk_gb} GB disk.",
                        row.name
                    ),
                    "about 5\u{2013}20 seconds",
                ),
            )
            .await?;
            let result = vps::resize(
                &data.config,
                &data.db,
                &data.runtimes,
                &row,
                new_cpu,
                new_mem,
                new_disk,
            )
            .await;
            match result {
                Ok(updated) => {
                    crate::security::audit::record(
                        &data.db,
                        ctx.author().id.get(),
                        ctx.guild_id().map(|g| g.get()),
                        "resource-add",
                        &updated.name,
                        "ok",
                        &format!(
                            "+{cpu}c +{ram_gb}G +{disk_gb}G -> {}c/{}M/{}G",
                            updated.cpu, updated.memory_mb, updated.disk_gb
                        ),
                    )
                    .await;
                    log_abuser(
                        &ctx,
                        &format!("Resources added: {}", updated.name),
                        &format!(
                            "<@{actor}> added {cpu} vCPU / {ram_gb} GB RAM / {disk_gb} GB disk to **{}**.\nNow: {} vCPU / {} MiB / {} GiB.",
                            updated.name, updated.cpu, updated.memory_mb, updated.disk_gb,
                            actor = ctx.author().id.get(),
                        ),
                    )
                    .await;
                    handle
                        .edit(
                            ctx,
                            ui::success(
                                "vps",
                                brand,
                                "Resources added",
                                &format!(
                                    "**{}** now has {} vCPU • {} MiB RAM • {} GiB disk.\n\
                                     (was {} vCPU • {} MiB • {} GiB)",
                                    updated.name,
                                    updated.cpu,
                                    updated.memory_mb,
                                    updated.disk_gb,
                                    row.cpu,
                                    row.memory_mb,
                                    row.disk_gb
                                ),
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
                                "The new totals may exceed the host limits; check `&permissions`.",
                                "AUR-E-RES",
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
            log_suspension(
                &ctx,
                &row.name,
                "VPS suspended",
                &format!(
                    "**{}** was suspended by <@{}>.\nReason: {why}",
                    row.name,
                    ctx.author().id.get()
                ),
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
                    log_suspension(
                        &ctx,
                        &row.name,
                        "VPS resumed",
                        &format!(
                            "**{}** was resumed by <@{}>.",
                            row.name,
                            ctx.author().id.get()
                        ),
                    )
                    .await;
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

/// Admin: suspend every VPS owned by a user.
///
/// `&suspend-user <@user> [reason]` stops and marks suspended all of the
/// target user's instances, logging each suspension against the acting admin.
#[poise::command(prefix_command, rename = "suspend-user", aliases("sus-user"))]
pub async fn suspend_user(
    ctx: Context<'_>,
    user: Option<String>,
    reason: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(user) = user else {
        send_card(ctx, usage_card(ctx, "suspend-user").await).await?;
        return Ok(());
    };
    let Ok(target) = crate::security::validation::validate_snowflake(&user) else {
        send_card(
            ctx,
            ui::error(
                "vps",
                brand,
                "invalid user",
                "Mention the user or paste their id.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    };
    let why = reason.unwrap_or_else(|| "bulk suspension".into());
    let list = repo::list_by_owner(data.db.pool(), target).await?;
    if list.is_empty() {
        send_card(
            ctx,
            ui::info(
                "vps",
                brand,
                "No VPS to suspend",
                &format!("<@{target}> does not own any VPS instances."),
            ),
        )
        .await?;
        return Ok(());
    }
    let handle = send_card(
        ctx,
        ui::busy(
            "vps",
            brand,
            &format!(
                "{}Suspending all of <@{target}>…",
                ui::emoji::icon_spaced("suspended")
            ),
            &format!(
                "Stopping and suspending {} instance{}.",
                list.len(),
                if list.len() == 1 { "" } else { "s" }
            ),
            "about 5\u{2013}20 seconds per VPS",
        ),
    )
    .await?;
    let mut suspended: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    for row in &list {
        let stop = vps::lifecycle(
            &data.db,
            &data.runtimes,
            row,
            vps::LifecycleAction::Stop { force: true },
        )
        .await;
        if stop.is_ok() {
            let _ = repo::set_status(data.db.pool(), &row.id, "suspended").await;
            let _ = repo::set_suspended(data.db.pool(), &row.id, true).await;
        }
        let _ = vps::log_suspension(&data.db, row, ctx.author().id.get(), "suspend", &why).await;
        if stop.is_ok() {
            suspended.push(row.name.clone());
        } else {
            failed.push(row.name.clone());
        }
    }
    crate::security::audit::record(
        &data.db,
        ctx.author().id.get(),
        ctx.guild_id().map(|g| g.get()),
        "suspend-user",
        &target.to_string(),
        "ok",
        &format!(
            "suspended={} failed={} reason={why}",
            suspended.len(),
            failed.len()
        ),
    )
    .await;
    log_suspension(
        &ctx,
        &format!("<@{target}> ({} instance{})", suspended.len(), if suspended.len() == 1 { "" } else { "s" }),
        "User suspended",
        &format!(
            "<@{actor}> suspended all of <@{target}>'s VPS instances.\nSuspended: {}\nReason: {why}",
            if suspended.is_empty() {
                "none".to_string()
            } else {
                suspended.join(", ")
            },
            actor = ctx.author().id.get(),
        ),
    )
    .await;
    let mut desc = format!(
        "Suspended **{}** of {} instance{} owned by <@{target}>.\nReason: {why}",
        suspended.len(),
        list.len(),
        if list.len() == 1 { "" } else { "s" }
    );
    if !suspended.is_empty() {
        desc.push_str(&format!(
            "\n\nStopped and suspended: {}",
            suspended.join(", ")
        ));
    }
    if !failed.is_empty() {
        desc.push_str(&format!(
            "\n\nCould not stop (marked suspended anyway): {}",
            failed.join(", ")
        ));
    }
    handle
        .edit(
            ctx,
            ui::success("vps", brand, "User suspended", &desc).into_reply(),
        )
        .await?;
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

/// Bulk fleet lifecycle action, shared by the fleet commands and their
/// confirmation buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FleetKind {
    Stop,
    Restart,
    Start,
}

impl FleetKind {
    /// Lowercase verb used in custom ids, audit entries and titles.
    pub fn verb(self) -> &'static str {
        match self {
            FleetKind::Stop => "stop",
            FleetKind::Restart => "restart",
            FleetKind::Start => "start",
        }
    }

    /// Status a VPS must be in for this action to apply.
    fn targets(self, status: &str) -> bool {
        match self {
            FleetKind::Stop | FleetKind::Restart => status == "running",
            FleetKind::Start => status == "stopped",
        }
    }

    fn action(self) -> vps::LifecycleAction {
        match self {
            FleetKind::Stop => vps::LifecycleAction::Stop { force: true },
            FleetKind::Restart => vps::LifecycleAction::Restart,
            FleetKind::Start => vps::LifecycleAction::Start,
        }
    }
}

/// Run `kind` across every eligible VPS. Returns `(succeeded, failed)`.
pub async fn fleet_bulk(
    data: &crate::commands::Data,
    kind: FleetKind,
    actor: u64,
) -> (usize, usize) {
    let mut done = 0usize;
    let mut failed = 0usize;
    if let Ok(rows) = repo::list_all(data.db.pool()).await {
        for row in rows.iter().filter(|r| kind.targets(&r.status)) {
            match vps::lifecycle(&data.db, &data.runtimes, row, kind.action()).await {
                Ok(_) => done += 1,
                Err(_) => failed += 1,
            }
        }
    }
    crate::security::audit::record(
        &data.db,
        actor,
        None,
        &format!("{}-all", kind.verb()),
        "fleet",
        "ok",
        &format!("succeeded={done} failed={failed}"),
    )
    .await;
    (done, failed)
}

/// Fleet confirmation card: a warning embed plus Confirm / Cancel / Help.
fn fleet_confirm_card(brand: &str, kind: FleetKind, count: usize, icons: ui::Icons) -> ui::Card {
    let title = match kind {
        FleetKind::Stop => "Stop all running VPS?",
        FleetKind::Restart => "Restart all running VPS?",
        FleetKind::Start => "Start all stopped VPS?",
    };
    let noun = match kind {
        FleetKind::Start => "stopped",
        _ => "running",
    };
    let desc = format!(
        "This will {} **{count}** {noun} instance{} fleet-wide.\n\n\
         Press **Confirm** to proceed, or **Cancel** to abort.",
        kind.verb(),
        if count == 1 { "" } else { "s" },
    );
    let confirm_id = format!("aur:confirm:{}-all:run", kind.verb());
    let cancel_id = format!("aur:cancel:{}-all", kind.verb());
    ui::Card::new()
        .embed(|_e| ui::card::base_embed(title, &desc, ui::tokens::WARNING, "vps", brand))
        .components(vec![serenity::CreateActionRow::Buttons(vec![
            icons
                .button(confirm_id, "confirm", "", "Confirm")
                .style(serenity::ButtonStyle::Danger),
            icons
                .button(cancel_id, "cancel", "", "Cancel")
                .style(serenity::ButtonStyle::Secondary),
            icons
                .button("aur:help:home:0", "help", "", "Help")
                .style(serenity::ButtonStyle::Secondary),
        ])])
}

/// Shared gate for the fleet commands: permission check, count and confirm.
async fn fleet_gate(
    ctx: Context<'_>,
    kind: FleetKind,
    permission: Permission,
) -> Result<(), Error> {
    if !check_permission(ctx, permission).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let rows = repo::list_all(data.db.pool()).await?;
    let count = rows.iter().filter(|r| kind.targets(&r.status)).count();
    if count == 0 {
        let noun = match kind {
            FleetKind::Start => "stopped",
            _ => "running",
        };
        send_card(
            ctx,
            ui::info(
                "vps",
                brand,
                "Nothing to do",
                &format!("There are no {noun} VPS to {} right now.", kind.verb()),
            ),
        )
        .await?;
        return Ok(());
    }
    send_card(
        ctx,
        fleet_confirm_card(brand, kind, count, ui::Icons::for_guild(ctx.guild_id())),
    )
    .await?;
    Ok(())
}

/// Owner: stop every running VPS.
#[poise::command(
    prefix_command,
    rename = "stop-all",
    aliases("stop-vps-all", "fleet-stop")
)]
pub async fn stop_all(ctx: Context<'_>) -> Result<(), Error> {
    fleet_gate(ctx, FleetKind::Stop, Permission::Owner).await
}

/// Admin: restart every running VPS.
#[poise::command(prefix_command, rename = "restart-all", aliases("fleet-restart"))]
pub async fn restart_all(ctx: Context<'_>) -> Result<(), Error> {
    fleet_gate(ctx, FleetKind::Restart, Permission::Admin).await
}

/// Admin: start every stopped VPS.
#[poise::command(prefix_command, rename = "start-all", aliases("fleet-start"))]
pub async fn start_all(ctx: Context<'_>) -> Result<(), Error> {
    fleet_gate(ctx, FleetKind::Start, Permission::Admin).await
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
