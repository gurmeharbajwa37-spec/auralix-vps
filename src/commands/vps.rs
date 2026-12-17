//! VPS lifecycle commands (user-facing).

use std::time::Duration;

use super::{catalog, check_permission, send_card, Context, Error};
use crate::security::rbac::Permission;
use crate::ui;
use crate::vps::jobs;

use crate::vps::{self, osimages, repo};

/// Show progress of a deploy job.
#[poise::command(prefix_command, rename = "deploy-status")]
pub async fn deploy_status(
    ctx: Context<'_>,
    #[description = "Job id"] job_id: Option<i64>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let card = match job_id {
        Some(id) => match jobs::get(data.db.pool(), id).await? {
            Some(job) => ui::info(
                "vps",
                brand,
                &format!("Job {id} \u{2022} {}", job.kind),
                &format!(
                    "Status: **{}**\nProgress: {}\nAttempts: {}\nStarted: <t:{}:R>{}",
                    job.status,
                    job.progress,
                    job.attempts,
                    job.created_at,
                    job.error
                        .as_ref()
                        .map(|e| format!("\nError: `{e}`"))
                        .unwrap_or_default()
                ),
            ),
            None => ui::error(
                "vps",
                brand,
                &format!("no job {id}"),
                "Run `&deploy-status` without an id for recent jobs.",
                "AUR-E-404",
            ),
        },
        None => {
            let recent = jobs::recent(data.db.pool(), 8).await?;
            if recent.is_empty() {
                ui::info(
                    "vps",
                    brand,
                    "Jobs",
                    "No jobs yet. Deploy something with `&create`.",
                )
            } else {
                let lines = recent
                    .iter()
                    .map(|j| {
                        format!(
                            "`#{}` {} \u{2022} {} \u{2022} {}",
                            j.id, j.kind, j.status, j.progress
                        )
                    })
                    .collect::<Vec<_>>();
                ui::list_page(
                    "vps",
                    brand,
                    "Recent jobs",
                    &lines,
                    0,
                    8,
                    "jobs",
                    "No jobs yet.",
                )
            }
        }
    };
    send_card(ctx, card).await?;
    Ok(())
}

/// List your VPS instances.
#[poise::command(prefix_command, rename = "myvps", aliases("my"))]
pub async fn myvps(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let list = repo::list_by_owner(data.db.pool(), ctx.author().id.get()).await?;
    let now = chrono::Utc::now().timestamp();
    let lines: Vec<String> = list.iter().map(|v| ui::vps_line(v, now)).collect();
    let card = ui::list_page(
        "vps",
        &data.config.brand,
        "Your VPS",
        &lines,
        0,
        10,
        "myvps",
        "You have no VPS yet. Create one with `&create <ram_gb> <cpu> <disk_gb>`.",
    );
    send_card(ctx, card).await?;
    Ok(())
}

/// Show the full card for one VPS.
#[poise::command(prefix_command, rename = "vpsinfo", aliases("vps-card"))]
pub async fn vpsinfo(
    ctx: Context<'_>,
    #[description = "VPS name"] name: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "vpsinfo").await).await?;
        return Ok(());
    };
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    match vps::get_owned_or_admin(&data.db, &name, &actor).await {
        Ok(mut vps_row) => {
            if let Ok(rt) = data.runtimes.for_node(&vps_row.node) {
                if let Ok(m) = rt.metrics(&vps_row.name).await {
                    vps_row = vps::with_metrics(&vps_row, m);
                }
            }
            send_card(
                ctx,
                ui::vps_card(
                    &vps_row,
                    brand,
                    chrono::Utc::now().timestamp(),
                    ui::Icons::for_guild(ctx.guild_id()),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    brand,
                    &e.to_string(),
                    "Check `&myvps` for exact names.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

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

/// Shared lifecycle command body for start/stop/restart.
async fn run_lifecycle(
    ctx: Context<'_>,
    name: Option<String>,
    action: vps::LifecycleAction,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "start").await).await?;
        return Ok(());
    };
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let (busy_title, busy_desc) = match action {
        vps::LifecycleAction::Start => (
            format!("{}Starting…", ui::emoji::icon_spaced("start")),
            "Powering on and waiting for the instance to report running.",
        ),
        vps::LifecycleAction::Stop { .. } => (
            format!("{}Stopping…", ui::emoji::icon_spaced("stop")),
            "Shutting down gracefully and waiting for the instance to stop.",
        ),
        vps::LifecycleAction::Restart => (
            format!("{}Restarting…", ui::emoji::icon_spaced("restart")),
            "Restarting the instance and waiting for it to come back.",
        ),
        vps::LifecycleAction::Suspend => (
            format!("{}Suspending…", ui::emoji::icon_spaced("suspended")),
            "Freezing the instance until an admin resumes it.",
        ),
        vps::LifecycleAction::Unsuspend => (
            format!("{}Resuming…", ui::emoji::icon_spaced("start")),
            "Unfreezing the instance.",
        ),
    };
    let handle = send_card(
        ctx,
        ui::busy(
            "vps",
            brand,
            &busy_title,
            &format!("**{name}** \u{2014} {busy_desc}"),
            "about 5\u{2013}20 seconds",
        ),
    )
    .await?;
    match vps::get_owned_or_admin(&data.db, &name, &actor).await {
        Ok(row) => match vps::lifecycle(&data.db, &data.runtimes, &row, action).await {
            Ok(updated) => {
                handle
                    .edit(
                        ctx,
                        ui::vps_card(
                            &updated,
                            brand,
                            chrono::Utc::now().timestamp(),
                            ui::Icons::for_guild(ctx.guild_id()),
                        )
                        .into_reply(),
                    )
                    .await?;
                crate::security::audit::record(
                    &data.db,
                    ctx.author().id.get(),
                    ctx.guild_id().map(|g| g.get()),
                    "lifecycle",
                    &row.name,
                    "ok",
                    "state change via command",
                )
                .await;
            }
            Err(e) => {
                handle
                    .edit(
                        ctx,
                        ui::error(
                            "vps",
                            brand,
                            &e.to_string(),
                            "Retry in a minute; the runtime may be busy.",
                            "AUR-E-RTM",
                        )
                        .into_reply(),
                    )
                    .await?;
            }
        },
        Err(e) => {
            handle
                .edit(
                    ctx,
                    ui::error(
                        "vps",
                        brand,
                        &e.to_string(),
                        "Check `&myvps` for exact names.",
                        "AUR-E-404",
                    )
                    .into_reply(),
                )
                .await?;
        }
    }
    Ok(())
}

/// Power on a VPS.
#[poise::command(prefix_command, rename = "start")]
pub async fn start(
    ctx: Context<'_>,
    #[description = "VPS name"] name: Option<String>,
) -> Result<(), Error> {
    run_lifecycle(ctx, name, vps::LifecycleAction::Start).await
}

/// Power off a VPS.
#[poise::command(prefix_command, rename = "stop")]
pub async fn stop(
    ctx: Context<'_>,
    #[description = "VPS name"] name: Option<String>,
) -> Result<(), Error> {
    run_lifecycle(ctx, name, vps::LifecycleAction::Stop { force: false }).await
}

/// Restart a VPS.
#[poise::command(prefix_command, rename = "restart-vps", aliases("restart"))]
pub async fn restart_vps(
    ctx: Context<'_>,
    #[description = "VPS name"] name: Option<String>,
) -> Result<(), Error> {
    run_lifecycle(ctx, name, vps::LifecycleAction::Restart).await
}

/// Delete a VPS permanently (confirm required).
#[poise::command(prefix_command, rename = "delete-vps", aliases("destroy"))]
pub async fn delete_vps(
    ctx: Context<'_>,
    #[description = "VPS name"] name: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "delete-vps").await).await?;
        return Ok(());
    };
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let row = match vps::get_owned_or_admin(&data.db, &name, &actor).await {
        Ok(r) => r,
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    brand,
                    &e.to_string(),
                    "Check `&myvps` for exact names.",
                    "AUR-E-404",
                ),
            )
            .await?;
            return Ok(());
        }
    };
    let confirm_id = format!("aur:confirm:delete-vps:{}", row.name);
    let cancel_id = format!("aur:cancel:{}", row.id);
    send_card(
        ctx,
        ui::confirm(
            "vps",
            brand,
            &format!("Delete {}?", row.name),
            "This destroys the instance and all data permanently.",
            &confirm_id,
            &cancel_id,
            ui::Icons::for_guild(ctx.guild_id()),
        ),
    )
    .await?;
    Ok(())
}

/// Resize a VPS.
#[poise::command(prefix_command, rename = "resize-vps", aliases("resize"))]
pub async fn resize_vps(
    ctx: Context<'_>,
    #[description = "VPS name"] name: Option<String>,
    cpu: Option<u32>,
    memory: Option<u32>,
    disk: Option<u32>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(cpu), Some(memory), Some(disk)) = (name, cpu, memory, disk) else {
        send_card(ctx, usage_card(ctx, "resize-vps").await).await?;
        return Ok(());
    };
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let handle = send_card(
        ctx,
        ui::busy(
            "vps",
            brand,
            &format!("{}Resizing…", ui::emoji::icon_spaced("resources")),
            &format!("Applying the new CPU / RAM / disk limits to **{name}**."),
            "about 5\u{2013}20 seconds",
        ),
    )
    .await?;
    let result = async {
        let row = vps::get_owned_or_admin(&data.db, &name, &actor).await?;
        vps::resize(
            &data.config,
            &data.db,
            &data.runtimes,
            &row,
            cpu,
            memory,
            disk,
        )
        .await
    }
    .await;
    match result {
        Ok(updated) => {
            handle
                .edit(
                    ctx,
                    ui::vps_card(
                        &updated,
                        brand,
                        chrono::Utc::now().timestamp(),
                        ui::Icons::for_guild(ctx.guild_id()),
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
                        "Check limits with `&plans`.",
                        "AUR-E-VAL",
                    )
                    .into_reply(),
                )
                .await?;
        }
    }
    Ok(())
}

/// Clone a VPS.
#[poise::command(prefix_command, rename = "clone-vps", aliases("clone"))]
pub async fn clone_vps(
    ctx: Context<'_>,
    #[description = "VPS name"] name: Option<String>,
    #[description = "New name"] new_name: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(new_name)) = (name, new_name) else {
        send_card(ctx, usage_card(ctx, "clone-vps").await).await?;
        return Ok(());
    };
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let handle = send_card(
        ctx,
        ui::busy(
            "vps",
            brand,
            &format!("{}Cloning…", ui::emoji::icon_spaced("container")),
            &format!("Copying **{name}** into **{new_name}** \u{2014} disk copy included."),
            "about 30 seconds to a few minutes, depending on disk size",
        ),
    )
    .await?;
    let result = async {
        let row = vps::get_owned_or_admin(&data.db, &name, &actor).await?;
        vps::clone(
            &data.db,
            &data.runtimes,
            &row,
            &new_name,
            ctx.author().id.get(),
        )
        .await
    }
    .await;
    match result {
        Ok(clone) => {
            handle
                .edit(
                    ctx,
                    ui::success(
                        "vps",
                        brand,
                        "Clone ready",
                        &format!("**{}** created from **{name}**.", clone.name),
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
                        "Pick a different target name.",
                        "AUR-E-VAL",
                    )
                    .into_reply(),
                )
                .await?;
        }
    }
    Ok(())
}

/// Create a backup archive of a VPS.
#[poise::command(prefix_command, rename = "backup-vps", aliases("backup"))]
pub async fn backup_vps(
    ctx: Context<'_>,
    #[description = "VPS name"] name: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "backup-vps").await).await?;
        return Ok(());
    };
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let handle = send_card(
        ctx,
        ui::busy(
            "vps",
            brand,
            &format!("{}Backing up…", ui::emoji::icon_spaced("manage")),
            &format!("Exporting a consistent archive of **{name}**."),
            "about 30 seconds to a few minutes, depending on disk size",
        ),
    )
    .await?;
    let result = async {
        let row = vps::get_owned_or_admin(&data.db, &name, &actor).await?;
        vps::backup(&data.db, &data.runtimes, &row, "data/backups").await
    }
    .await;
    match result {
        Ok(path) => {
            handle.edit(ctx, ui::success("vps", brand, "Backup complete", &format!("Archive at `{path}`. Restore with `&restore-vps {name} {path} <new-name>`.")).into_reply()).await?;
        }
        Err(e) => {
            handle
                .edit(
                    ctx,
                    ui::error(
                        "vps",
                        brand,
                        &e.to_string(),
                        "Ensure the VPS is stopped for a consistent export.",
                        "AUR-E-RTM",
                    )
                    .into_reply(),
                )
                .await?;
        }
    }
    Ok(())
}

/// Restore a backup to a new VPS.
#[poise::command(prefix_command, rename = "restore-vps", aliases("restore"))]
pub async fn restore_vps(
    ctx: Context<'_>,
    name: Option<String>,
    archive: Option<String>,
    new_name: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(archive), Some(new_name)) = (name, archive, new_name) else {
        send_card(ctx, usage_card(ctx, "restore-vps").await).await?;
        return Ok(());
    };
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let handle = send_card(
        ctx,
        ui::busy(
            "vps",
            brand,
            &format!("{}Restoring…", ui::emoji::icon_spaced("reinstall")),
            &format!("Importing the archive into **{new_name}**."),
            "about 30 seconds to a few minutes, depending on archive size",
        ),
    )
    .await?;
    let result = async {
        let row = vps::get_owned_or_admin(&data.db, &name, &actor).await?;
        vps::restore(
            &data.db,
            &data.runtimes,
            &row,
            &archive,
            &new_name,
            ctx.author().id.get(),
        )
        .await
    }
    .await;
    match result {
        Ok(restored) => {
            handle
                .edit(
                    ctx,
                    ui::success(
                        "vps",
                        brand,
                        "Restore complete",
                        &format!("**{}** is running from the archive.", restored.name),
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
                        "Verify the archive path from `&backup-vps` output.",
                        "AUR-E-404",
                    )
                    .into_reply(),
                )
                .await?;
        }
    }
    Ok(())
}

/// Migrate a VPS to another node (confirm required).
#[poise::command(prefix_command, rename = "migrate-vps", aliases("migrate"))]
pub async fn migrate_vps(
    ctx: Context<'_>,
    name: Option<String>,
    target_node: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(target)) = (name, target_node) else {
        send_card(ctx, usage_card(ctx, "migrate-vps").await).await?;
        return Ok(());
    };
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let row = match vps::get_owned_or_admin(&data.db, &name, &actor).await {
        Ok(r) => r,
        Err(e) => {
            send_card(
                ctx,
                ui::error("vps", brand, &e.to_string(), "Check the name.", "AUR-E-404"),
            )
            .await?;
            return Ok(());
        }
    };
    let confirm_id = format!("aur:confirm:migrate-vps:{}:{target}", row.name);
    let cancel_id = format!("aur:cancel:{}", row.id);
    send_card(
        ctx,
        ui::confirm(
            "vps",
            brand,
            &format!("Migrate {} to {target}?", row.name),
            "The VPS will be exported, moved and restarted. Downtime expected.",
            &confirm_id,
            &cancel_id,
            ui::Icons::for_guild(ctx.guild_id()),
        ),
    )
    .await?;
    Ok(())
}

/// Extend expiry of your VPS.
#[poise::command(prefix_command, rename = "renew")]
pub async fn renew(ctx: Context<'_>, name: Option<String>, days: Option<i64>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "renew").await).await?;
        return Ok(());
    };
    let days = days.unwrap_or(data.config.expire_default_days);
    if !(1..=3650).contains(&days) {
        send_card(
            ctx,
            ui::error(
                "vps",
                brand,
                "renew days must be 1-3650",
                "Try `&renew <name> 30`.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    }
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let result = async {
        let row = vps::get_owned_or_admin(&data.db, &name, &actor).await?;
        vps::renew(&data.db, &row, days).await
    }
    .await;
    match result {
        Ok(exp) => {
            send_card(
                ctx,
                ui::success(
                    "vps",
                    brand,
                    "Renewed",
                    &format!("**{name}** now expires <t:{exp}:R>."),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error("vps", brand, &e.to_string(), "Check the name.", "AUR-E-404"),
            )
            .await?;
        }
    }
    Ok(())
}

/// Browse supported OS images (select menu).
#[poise::command(prefix_command, rename = "os-list", aliases("images"))]
pub async fn os_list(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let lines: Vec<String> = osimages::catalog()
        .iter()
        .map(|i| {
            format!(
                "**{}** \u{2022} `{}` \u{2022} defaults {}/{}M/{}G{}",
                i.label,
                i.key,
                i.default_cpu,
                i.default_memory_mb,
                i.default_disk_gb,
                if i.kvm { " \u{2022} KVM" } else { "" }
            )
        })
        .collect();
    let card = ui::list_page(
        "os",
        &data.config.brand,
        "Supported OS images",
        &lines,
        0,
        8,
        "oslist",
        "No images configured.",
    )
    .push_component(ui::components::os_select(&osimages::keys()));
    send_card(ctx, card).await?;
    Ok(())
}

/// List every VPS in the fleet.
#[poise::command(prefix_command, rename = "list-all", aliases("fleet"))]
pub async fn list_all(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let rows = repo::list_all(data.db.pool()).await?;
    let now = chrono::Utc::now().timestamp();
    let lines: Vec<String> = rows
        .iter()
        .map(|v| {
            format!(
                "{} \u{2022} owner <@{}> \u{2022} node {}",
                ui::vps_line(v, now),
                v.owner_id,
                v.node
            )
        })
        .collect();
    send_card(
        ctx,
        ui::list_page(
            "vps",
            &data.config.brand,
            "Fleet inventory",
            &lines,
            0,
            10,
            "all",
            "No VPS exist yet.",
        ),
    )
    .await?;
    Ok(())
}

/// Admin: list every VPS (explicit fleet inventory).
#[poise::command(prefix_command, rename = "list-all-vps", aliases("all-vps"))]
pub async fn list_all_vps(ctx: Context<'_>) -> Result<(), Error> {
    fleet_list(ctx, None, "Fleet inventory", "all", "No VPS exist yet.").await
}

/// Admin: list stopped VPS.
#[poise::command(prefix_command, rename = "list-all-stopped", aliases("stopped-vps"))]
pub async fn list_all_stopped(ctx: Context<'_>) -> Result<(), Error> {
    fleet_list(
        ctx,
        Some("stopped"),
        "Stopped VPS",
        "stopped",
        "No stopped VPS right now.",
    )
    .await
}

/// Admin: list running VPS.
#[poise::command(prefix_command, rename = "list-all-running", aliases("running-vps"))]
pub async fn list_all_running(ctx: Context<'_>) -> Result<(), Error> {
    fleet_list(
        ctx,
        Some("running"),
        "Running VPS",
        "running",
        "No running VPS right now.",
    )
    .await
}

/// Shared body for the fleet list commands, optionally filtered by status.
async fn fleet_list(
    ctx: Context<'_>,
    status: Option<&str>,
    title: &str,
    view: &str,
    empty: &str,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let rows = repo::list_all(data.db.pool()).await?;
    let now = chrono::Utc::now().timestamp();
    let lines: Vec<String> = rows
        .iter()
        .filter(|v| status.is_none_or(|s| v.status == s))
        .map(|v| {
            format!(
                "{} \u{2022} owner <@{}> \u{2022} node {}",
                ui::vps_line(v, now),
                v.owner_id,
                v.node
            )
        })
        .collect();
    send_card(
        ctx,
        ui::list_page("vps", &data.config.brand, title, &lines, 0, 10, view, empty),
    )
    .await?;
    Ok(())
}

/// List raw runtime instances.
#[poise::command(prefix_command, rename = "lxc-list", aliases("instances"))]
pub async fn lxc_list(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let Ok(rt) = data.runtimes.for_node("local") else {
        send_card(
            ctx,
            ui::error(
                "vps",
                &data.config.brand,
                "no runtime configured",
                "Check AURALIX_RUNTIME.",
                "AUR-E-CFG",
            ),
        )
        .await?;
        return Ok(());
    };
    match rt.list().await {
        Ok(list) => {
            let lines: Vec<String> = list
                .iter()
                .map(|i| {
                    format!(
                        "{}**{}** \u{2022} {}",
                        ui::emoji::icon_spaced(ui::emoji::status_icon_key(&i.status)),
                        i.name,
                        i.status
                    )
                })
                .collect();
            send_card(
                ctx,
                ui::list_page(
                    "vps",
                    &data.config.brand,
                    "Runtime instances",
                    &lines,
                    0,
                    10,
                    "lxclist",
                    "The runtime reports no instances.",
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    &data.config.brand,
                    &e.to_string(),
                    "Check the daemon with `&self-check`.",
                    "AUR-E-RTM",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Find runtime instances by name fragment.
#[poise::command(prefix_command, rename = "lxc-instance-find", aliases("instance-find"))]
pub async fn lxc_instance_find(ctx: Context<'_>, term: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let Some(term) = term else {
        send_card(ctx, usage_card(ctx, "lxc-instance-find").await).await?;
        return Ok(());
    };
    let Ok(rt) = data.runtimes.for_node("local") else {
        send_card(
            ctx,
            ui::error(
                "vps",
                &data.config.brand,
                "no runtime configured",
                "Check AURALIX_RUNTIME.",
                "AUR-E-CFG",
            ),
        )
        .await?;
        return Ok(());
    };
    let needle = term.to_ascii_lowercase();
    match rt.list().await {
        Ok(list) => {
            let lines: Vec<String> = list
                .iter()
                .filter(|i| i.name.contains(&needle))
                .map(|i| {
                    format!(
                        "{}**{}** \u{2022} {}",
                        ui::emoji::icon_spaced(ui::emoji::status_icon_key(&i.status)),
                        i.name,
                        i.status
                    )
                })
                .collect();
            send_card(
                ctx,
                ui::list_page(
                    "vps",
                    &data.config.brand,
                    &format!("Instances matching {term}"),
                    &lines,
                    0,
                    10,
                    "find",
                    "No instances match that fragment.",
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    &data.config.brand,
                    &e.to_string(),
                    "Check the daemon with `&self-check`.",
                    "AUR-E-RTM",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Quiet helper used by tests.
pub fn deploy_usage_example() -> &'static str {
    catalog::find("create")
        .map(|c| c.example)
        .unwrap_or("deploy")
}

/// Helper: wait for a short VPS start settle (used by button flows).
pub async fn settle() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}
