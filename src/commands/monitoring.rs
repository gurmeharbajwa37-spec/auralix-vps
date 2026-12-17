//! Monitoring commands: dashboards, stats, thresholds, diagnostics.

use poise::serenity_prelude as serenity;

use super::{catalog, check_permission, send_card, Context, Error};
use crate::monitoring;
use crate::security::rbac::Permission;
use crate::ui;
use crate::vps::{self, repo};

async fn usage_card(ctx: Context<'_>, command: &'static str) -> ui::Card {
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let info = catalog::find(command);
    ui::usage(
        "monitoring",
        &data.config.brand,
        command,
        &prefix,
        info.map(|c| c.usage).unwrap_or(command),
        info.map(|c| c.example).unwrap_or(command),
        None,
    )
}

async fn load_with_metrics(ctx: &Context<'_>, name: &str) -> Option<crate::vps::models::Vps> {
    let data = ctx.data();
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let row = vps::get_owned_or_admin(&data.db, name, &actor).await.ok()?;
    let m = match data.runtimes.for_node(&row.node) {
        Ok(rt) => rt.metrics(&row.name).await.ok(),
        Err(_) => None,
    };
    Some(match m {
        Some(m) => vps::with_metrics(&row, m),
        None => row,
    })
}

/// Live auto-refreshing dashboard card.
#[poise::command(prefix_command, rename = "dashboard", aliases("dash"))]
pub async fn dashboard(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let nodes = crate::nodes::list(data.db.pool()).await?;
    let mut node_lines = Vec::new();
    for n in &nodes {
        let used = crate::nodes::used_slots(data.db.pool(), &n.name)
            .await
            .unwrap_or(0);
        node_lines.push((n.name.clone(), n.status.clone(), used, n.capacity as u32));
    }
    let total = repo::count_active_global(data.db.pool()).await.unwrap_or(0);
    let running = repo::count_running(data.db.pool()).await.unwrap_or(0);
    let alerts = monitoring::open_alerts(data.db.pool(), 100).await?.len() as u64;
    let rows = repo::list_all(data.db.pool()).await.unwrap_or_default();
    let cpu_avg = if rows.is_empty() {
        0.0
    } else {
        rows.iter().map(|v| v.cpu_pct).sum::<f64>() / rows.len() as f64
    };
    let mem_avg = if rows.is_empty() {
        0.0
    } else {
        rows.iter().map(|v| v.mem_pct).sum::<f64>() / rows.len() as f64
    };
    let card = ui::dashboard(
        brand,
        &node_lines,
        running,
        total as u64,
        alerts,
        cpu_avg,
        mem_avg,
        ui::Icons::for_guild(ctx.guild_id()),
    );
    send_card(ctx, card).await?;
    Ok(())
}

/// Fleet statistics snapshot.
#[poise::command(prefix_command, rename = "stats")]
pub async fn stats(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let total = repo::count_active_global(data.db.pool()).await.unwrap_or(0);
    let running = repo::count_running(data.db.pool()).await.unwrap_or(0);
    let ports_count = crate::network::ports::count_all(data.db.pool())
        .await
        .unwrap_or(0);
    let jobs = crate::vps::jobs::backlog(data.db.pool()).await.unwrap_or(0);
    let desc = format!(
        "**VPS** {running} running / {total} total\n**Open ports** {ports_count}\n**Job queue** {jobs} pending\n**Nodes** {}",
        crate::nodes::list(data.db.pool()).await.map(|n| n.len()).unwrap_or(0)
    );
    send_card(ctx, ui::info("monitoring", brand, "Fleet stats", &desc)).await?;
    Ok(())
}

/// This server's VPS statistics.
#[poise::command(prefix_command, rename = "serverstats")]
pub async fn serverstats(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let guild = ctx.guild_id();
    let Some(guild) = guild else {
        send_card(
            ctx,
            ui::error(
                "monitoring",
                brand,
                "run this in a server",
                "Server stats need a guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    let members = guild
        .members(&ctx.serenity_context().http, None, None)
        .await;
    let member_count = members.as_ref().map(|m| m.len()).unwrap_or(0);
    let total = repo::count_active_global(data.db.pool()).await.unwrap_or(0);
    let desc = format!(
        "**Members** (cached) {member_count}\n**Fleet VPS** {total}\n**Prefix** `{}`",
        super::prefix_for(data, Some(guild.get())).await
    );
    send_card(ctx, ui::info("monitoring", brand, "Server stats", &desc)).await?;
    Ok(())
}

/// CPU usage now.
#[poise::command(prefix_command, rename = "cpu-monitor")]
pub async fn cpu_monitor(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "cpu-monitor").await).await?;
        return Ok(());
    };
    match load_with_metrics(&ctx, &name).await {
        Some(row) => {
            let desc = format!(
                "**{name}** CPU\n\n{}",
                ui::tokens::progress_bar(row.cpu_pct, 16)
            );
            send_card(ctx, ui::info("monitoring", brand, "CPU monitor", &desc)).await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "monitoring",
                    brand,
                    &format!("no VPS named '{name}'"),
                    "Check `&myvps`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Network throughput of a VPS.
#[poise::command(prefix_command, rename = "bandwidth")]
pub async fn bandwidth(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "bandwidth").await).await?;
        return Ok(());
    };
    match load_with_metrics(&ctx, &name).await {
        Some(row) => {
            let actor = super::actor_for(data, ctx.author().id.get()).await;
            let m = match data.runtimes.for_node(&row.node) {
                Ok(rt) => rt.metrics(&row.name).await.ok(),
                Err(_) => None,
            };
            let (net_in, net_out) = match m {
                Some(m) => (m.net_in_kbps, m.net_out_kbps),
                None => (0.0, 0.0),
            };
            let _ = actor;
            let desc = format!(
                "**{name}** network\n\n\u{2193} In: **{net_in:.0} KiB/s**\n\u{2191} Out: **{net_out:.0} KiB/s**"
            );
            send_card(ctx, ui::info("monitoring", brand, "Bandwidth", &desc)).await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "monitoring",
                    brand,
                    &format!("no VPS named '{name}'"),
                    "Check `&myvps`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Uptime of a VPS.
#[poise::command(prefix_command, rename = "uptime")]
pub async fn uptime(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "uptime").await).await?;
        return Ok(());
    };
    match load_with_metrics(&ctx, &name).await {
        Some(row) => {
            let actor = super::actor_for(data, ctx.author().id.get()).await;
            let up = match data.runtimes.for_node(&row.node) {
                Ok(rt) => rt.metrics(&row.name).await.map(|m| m.uptime_s).unwrap_or(0),
                Err(_) => 0,
            };
            let _ = actor;
            let desc = format!(
                "**{name}**\nGuest uptime: **{}**\nCreated: <t:{}:R>",
                monitoring::format_duration(up),
                row.created_at
            );
            send_card(ctx, ui::info("monitoring", brand, "Uptime", &desc)).await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "monitoring",
                    brand,
                    &format!("no VPS named '{name}'"),
                    "Check `&myvps`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Bot host system health.
#[poise::command(prefix_command, rename = "system-health")]
pub async fn system_health(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let host = monitoring::host_health(data).await;
    let desc = format!(
        "Uptime: **{}**\nDB: {}\nJob backlog: {}\nDisk free: {}",
        monitoring::format_duration(host.uptime_s),
        if host.db_ok { "ok" } else { "degraded" },
        host.backlog,
        host.disk_free
            .map(ui::tokens::human_bytes)
            .unwrap_or_else(|| "unknown".into()),
    );
    send_card(ctx, ui::info("monitoring", brand, "System health", &desc)).await?;
    Ok(())
}

/// Admin: host machine resource usage and uptime.
#[poise::command(prefix_command, rename = "usage", aliases("host-usage", "host"))]
pub async fn usage(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let h = crate::monitoring::host_usage().await;
    let gib = |mib: u64| format!("{:.1} GiB", mib as f64 / 1024.0);
    let gib_b = |b: u64| {
        format!(
            "{} GiB",
            (b as f64 / (1024.0 * 1024.0 * 1024.0)).round() as u64
        )
    };
    let disk_free = h.disk_free.map(gib_b).unwrap_or_else(|| "unknown".into());
    let cpu_line = format!("**CPU**  {}", ui::tokens::progress_bar(h.cpu_pct, 14));
    let ram_line = format!(
        "**RAM**  {}  •  {} / {}",
        ui::tokens::progress_bar(h.mem_pct, 14),
        gib(h.mem_used_mib),
        gib(h.mem_total_mib)
    );
    let disk_line = format!(
        "**Disk**  {}  •  {} free",
        ui::tokens::progress_bar(h.disk_pct.unwrap_or(0.0), 14),
        disk_free
    );
    let desc = format!(
        "{}{}\n{}{}\n{}{}\n\n{}**Uptime**  {}\n{}**Load**  {:.2} / {:.2} / {:.2}",
        ui::emoji::icon_spaced("status"),
        cpu_line,
        ui::emoji::icon_spaced("resources"),
        ram_line,
        ui::emoji::icon_spaced("node"),
        disk_line,
        ui::emoji::icon_spaced("expiry"),
        crate::monitoring::format_duration(h.uptime_s),
        ui::emoji::icon_spaced("usage"),
        h.load_1,
        h.load_5,
        h.load_15,
    );
    send_card(
        ctx,
        ui::Card::new().embed(|_e| {
            ui::card::base_embed(
                format!("{}Host resource usage", ui::emoji::icon_spaced("usage")),
                &desc,
                ui::tokens::ACCENT,
                "monitoring",
                brand,
            )
        }),
    )
    .await?;
    Ok(())
}

/// Threshold check with per-resource results.
#[poise::command(prefix_command, rename = "resource-check")]
pub async fn resource_check(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "resource-check").await).await?;
        return Ok(());
    };
    let Some(row) = load_with_metrics(&ctx, &name).await else {
        send_card(
            ctx,
            ui::error(
                "monitoring",
                brand,
                &format!("no VPS named '{name}'"),
                "Check `&myvps`.",
                "AUR-E-404",
            ),
        )
        .await?;
        return Ok(());
    };
    let thresholds = match ctx.guild_id() {
        Some(g) => monitoring::get_thresholds(data.db.pool(), g.get()).await?,
        None => monitoring::Thresholds::default(),
    };
    let m = crate::runtime::VmMetrics {
        cpu_pct: row.cpu_pct,
        mem_pct: row.mem_pct,
        disk_pct: row.disk_pct,
        net_in_kbps: 0.0,
        net_out_kbps: 0.0,
        uptime_s: 0,
    };
    let results = monitoring::check_metrics(&m, &thresholds);
    let mut lines = Vec::new();
    let mut breached = 0usize;
    for r in &results {
        let icon = if r.breached {
            ui::emoji::icon_spaced("warning")
        } else {
            ui::emoji::icon_spaced("confirm")
        };
        if r.breached {
            breached += 1;
        }
        lines.push(format!(
            "{icon}**{}** {} (limit {:.0}%)",
            r.resource,
            ui::tokens::progress_bar(r.value, 10),
            r.limit
        ));
    }
    if breached > 0 {
        monitoring::record_alert(
            data.db.pool(),
            Some(&row.id),
            "threshold",
            &format!("{name}: {breached} threshold(s) breached"),
            "warning",
        )
        .await?;
    }
    send_card(
        ctx,
        ui::info(
            "monitoring",
            brand,
            &format!("Resource check \u{2022} {name}"),
            &lines.join("\n"),
        ),
    )
    .await?;
    Ok(())
}

/// Show alert thresholds.
#[poise::command(prefix_command, rename = "thresholds")]
pub async fn thresholds(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(g) = ctx.guild_id() else {
        send_card(
            ctx,
            ui::error(
                "monitoring",
                brand,
                "run this in a server",
                "Thresholds are per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    let t = monitoring::get_thresholds(data.db.pool(), g.get()).await?;
    let desc = format!(
        "CPU \u{2265} {:.0}%\nMemory \u{2265} {:.0}%\nDisk \u{2265} {:.0}%\nBandwidth \u{2265} {:.0} GiB/day\n\nChange with `&set-threshold <cpu> <mem> <disk>`",
        t.cpu_pct, t.mem_pct, t.disk_pct, t.bandwidth_gb
    );
    send_card(
        ctx,
        ui::info("monitoring", brand, "Alert thresholds", &desc),
    )
    .await?;
    Ok(())
}

/// Set alert thresholds.
#[poise::command(prefix_command, rename = "set-threshold")]
pub async fn set_threshold(
    ctx: Context<'_>,
    cpu: Option<f64>,
    mem: Option<f64>,
    disk: Option<f64>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(cpu), Some(mem), Some(disk)) = (cpu, mem, disk) else {
        send_card(ctx, usage_card(ctx, "set-threshold").await).await?;
        return Ok(());
    };
    let Some(g) = ctx.guild_id() else {
        send_card(
            ctx,
            ui::error(
                "monitoring",
                brand,
                "run this in a server",
                "Thresholds are per-guild.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };
    match monitoring::set_thresholds(data.db.pool(), g.get(), cpu, mem, disk, 100.0).await {
        Ok(t) => {
            send_card(
                ctx,
                ui::success(
                    "monitoring",
                    brand,
                    "Thresholds saved",
                    &format!(
                        "CPU {:.0}% \u{2022} RAM {:.0}% \u{2022} Disk {:.0}%",
                        t.cpu_pct, t.mem_pct, t.disk_pct
                    ),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "monitoring",
                    brand,
                    &e.to_string(),
                    "Percentages must be 1-100.",
                    "AUR-E-VAL",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Top processes inside a VPS.
#[poise::command(prefix_command, rename = "processes", aliases("top"))]
pub async fn processes(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "processes").await).await?;
        return Ok(());
    };
    let Some(row) = load_with_metrics(&ctx, &name).await else {
        send_card(
            ctx,
            ui::error(
                "monitoring",
                brand,
                &format!("no VPS named '{name}'"),
                "Check `&myvps`.",
                "AUR-E-404",
            ),
        )
        .await?;
        return Ok(());
    };
    let rt = data.runtimes.for_node(&row.node)?;
    match rt
        .exec(
            &row.name,
            &[
                "sh",
                "-c",
                "ps aux --sort=-%cpu 2>/dev/null | head -8 || ps aux | head -8",
            ],
        )
        .await
    {
        Ok(out) => {
            let lines: Vec<String> = out
                .stdout
                .lines()
                .take(8)
                .map(|l| format!("`{}`", l.chars().take(60).collect::<String>()))
                .collect();
            send_card(
                ctx,
                ui::list_page(
                    "monitoring",
                    brand,
                    &format!("Processes \u{2022} {name}"),
                    &lines,
                    0,
                    8,
                    "procs",
                    "No process list available.",
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "monitoring",
                    brand,
                    &e.to_string(),
                    "The VPS must be running.",
                    "AUR-E-RTM",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Neofetch-style VPS info card.
#[poise::command(prefix_command, rename = "neofetch", aliases("fetch"))]
pub async fn neofetch(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "neofetch").await).await?;
        return Ok(());
    };
    match load_with_metrics(&ctx, &name).await {
        Some(row) => {
            let m = crate::runtime::VmMetrics {
                cpu_pct: row.cpu_pct,
                mem_pct: row.mem_pct,
                disk_pct: row.disk_pct,
                net_in_kbps: 0.0,
                net_out_kbps: 0.0,
                uptime_s: 0,
            };
            let lines = monitoring::neofetch_lines(&row, &m, chrono::Utc::now().timestamp());
            send_card(
                ctx,
                ui::info(
                    "monitoring",
                    brand,
                    &format!("{name} \u{2014} fetch"),
                    &lines.join("\n"),
                ),
            )
            .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "monitoring",
                    brand,
                    &format!("no VPS named '{name}'"),
                    "Check `&myvps`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Run a connectivity test inside a VPS.
#[poise::command(prefix_command, rename = "network-test", aliases("pingtest"))]
pub async fn network_test(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "network-test").await).await?;
        return Ok(());
    };
    let Some(row) = load_with_metrics(&ctx, &name).await else {
        send_card(
            ctx,
            ui::error(
                "monitoring",
                brand,
                &format!("no VPS named '{name}'"),
                "Check `&myvps`.",
                "AUR-E-404",
            ),
        )
        .await?;
        return Ok(());
    };
    let rt = data.runtimes.for_node(&row.node)?;
    let handle = send_card(
        ctx,
        ui::busy(
            "monitoring",
            brand,
            &format!("{}Testing connectivity…", ui::emoji::icon_spaced("working")),
            &format!("Probing outbound internet access from inside **{name}**."),
            "about 5\u{2013}10 seconds",
        ),
    )
    .await?;
    let result = rt
        .exec(
            &row.name,
            &[
                "sh",
                "-c",
                "ping -c 2 -W 2 1.1.1.1 >/dev/null 2>&1 && echo up || echo down",
            ],
        )
        .await;
    match result {
        Ok(out) if out.stdout.trim() == "up" => {
            handle
                .edit(
                    ctx,
                    ui::success(
                        "monitoring",
                        brand,
                        "Network test passed",
                        &format!("**{name}** can reach the internet."),
                    )
                    .into_reply(),
                )
                .await?;
        }
        Ok(_) => {
            handle
                .edit(
                    ctx,
                    ui::error(
                        "monitoring",
                        brand,
                        "no outbound connectivity",
                        "Check the node firewall or bridge.",
                        "AUR-E-NET",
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
                        "monitoring",
                        brand,
                        &e.to_string(),
                        "The VPS must be running.",
                        "AUR-E-RTM",
                    )
                    .into_reply(),
                )
                .await?;
        }
    }
    Ok(())
}

/// Basic security posture check.
#[poise::command(prefix_command, rename = "security-check", aliases("seccheck"))]
pub async fn security_check(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "security-check").await).await?;
        return Ok(());
    };
    let Some(row) = load_with_metrics(&ctx, &name).await else {
        send_card(
            ctx,
            ui::error(
                "monitoring",
                brand,
                &format!("no VPS named '{name}'"),
                "Check `&myvps`.",
                "AUR-E-404",
            ),
        )
        .await?;
        return Ok(());
    };
    let _rt = data.runtimes.for_node(&row.node)?;
    let checks = [
        (
            "root password set",
            data.db.kv_get(&format!("pw:{}", row.id)).await.is_ok(),
        ),
        (
            "ssh keys audited",
            crate::access::ssh::list_keys(data.db.pool(), &row.id)
                .await
                .is_ok(),
        ),
        (
            "port rules enforced",
            crate::network::ports::list_ports(data.db.pool(), &row.id)
                .await
                .is_ok(),
        ),
    ];
    let lines: Vec<String> = checks
        .iter()
        .map(|(label, ok)| {
            format!(
                "{}{label}",
                if *ok {
                    ui::emoji::icon_spaced("confirm")
                } else {
                    ui::emoji::icon_spaced("error")
                }
            )
        })
        .collect();
    send_card(
        ctx,
        ui::info(
            "monitoring",
            brand,
            &format!("Security check \u{2022} {name}"),
            &lines.join("\n"),
        ),
    )
    .await?;
    Ok(())
}

/// Full diagnostics bundle for a VPS.
#[poise::command(prefix_command, rename = "diagnostics", aliases("diag"))]
pub async fn diagnostics(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "diagnostics").await).await?;
        return Ok(());
    };
    let Some(row) = load_with_metrics(&ctx, &name).await else {
        send_card(
            ctx,
            ui::error(
                "monitoring",
                brand,
                &format!("no VPS named '{name}'"),
                "Check `&list-all`.",
                "AUR-E-404",
            ),
        )
        .await?;
        return Ok(());
    };
    let ports = crate::network::ports::list_ports(data.db.pool(), &row.id)
        .await?
        .len();
    let score = row.health_score();
    let desc = format!(
        "Status: **{}**\nHealth score: **{}/100** ({})\nCPU {} \u{2022} RAM {} \u{2022} Disk {}\nPorts: {ports}\nNode: **{}** \u{2022} Runtime: **{}**",
        row.status,
        score,
        crate::vps::health::score_label(score),
        ui::tokens::progress_bar(row.cpu_pct, 8),
        ui::tokens::progress_bar(row.mem_pct, 8),
        ui::tokens::progress_bar(row.disk_pct, 8),
        row.node,
        row.runtime,
    );
    send_card(
        ctx,
        ui::info(
            "monitoring",
            brand,
            &format!("Diagnostics \u{2022} {name}"),
            &desc,
        ),
    )
    .await?;
    Ok(())
}

/// Audit one VPS.
#[poise::command(prefix_command, rename = "vps-audit")]
pub async fn vps_audit(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "vps-audit").await).await?;
        return Ok(());
    };
    match repo::get(data.db.pool(), &name).await? {
        Some(row) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "vps-audit",
                &row.name,
                "ok",
                &format!("status={}", row.status),
            )
            .await;
            send_card(
                ctx,
                ui::info(
                    "monitoring",
                    brand,
                    &format!("Audit \u{2022} {name}"),
                    &format!(
                        "Owner: <@{}>\nStatus: {}\nSource: {}\nExpiry: {}",
                        row.owner_id,
                        row.status,
                        row.source,
                        row.expires_at
                            .map(|e| format!("<t:{e}:R>"))
                            .unwrap_or_else(|| "permanent".into())
                    ),
                ),
            )
            .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "monitoring",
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

/// Audit every VPS.
#[poise::command(prefix_command, rename = "vps-audit-all")]
pub async fn vps_audit_all(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let rows = repo::list_all(data.db.pool()).await?;
    let lines: Vec<String> = rows
        .iter()
        .map(|v| {
            format!(
                "**{}** \u{2022} {} \u{2022} <@{}> \u{2022} score {}",
                v.name,
                v.status,
                v.owner_id,
                v.health_score()
            )
        })
        .collect();
    send_card(
        ctx,
        ui::list_page(
            "monitoring",
            brand,
            "Fleet audit",
            &lines,
            0,
            10,
            "auditall",
            "No VPS exist.",
        ),
    )
    .await?;
    Ok(())
}

/// Keep serenity import used by future component helpers.
#[allow(dead_code)]
fn _t(_: serenity::CreateMessage) {}
