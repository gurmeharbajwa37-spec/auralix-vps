//! Node management commands.

use super::{catalog, check_permission, send_card, Context, Error};
use crate::security::rbac::Permission;
use crate::ui;
use crate::vps::repo;

async fn usage_card(ctx: Context<'_>, command: &'static str) -> ui::Card {
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let info = catalog::find(command);
    ui::usage(
        "nodes",
        &data.config.brand,
        command,
        &prefix,
        info.map(|c| c.usage).unwrap_or(command),
        info.map(|c| c.example).unwrap_or(command),
        None,
    )
}

/// Add or list nodes.
#[poise::command(prefix_command, rename = "node")]
pub async fn node(
    ctx: Context<'_>,
    sub: Option<String>,
    name: Option<String>,
    url: Option<String>,
    api_key: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Owner).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(sub) = sub else {
        send_card(ctx, usage_card(ctx, "node").await).await?;
        return Ok(());
    };
    match sub.as_str() {
        "list" => {
            let nodes = crate::nodes::list(data.db.pool()).await?;
            let mut lines = Vec::new();
            for n in &nodes {
                let used = crate::nodes::used_slots(data.db.pool(), &n.name)
                    .await
                    .unwrap_or(0);
                lines.push(format!(
                    "**{}** \u{2022} {} \u{2022} {} \u{2022} slots {}/{}",
                    n.name, n.kind, n.runtime, used, n.capacity
                ));
            }
            send_card(
                ctx,
                ui::list_page(
                    "nodes",
                    brand,
                    "Nodes",
                    &lines,
                    0,
                    10,
                    "nodes",
                    "No nodes registered. Add one with `&node add ...`.",
                ),
            )
            .await?;
        }
        "add" => {
            let (Some(name), Some(url), Some(key)) = (name, url, api_key) else {
                send_card(ctx, usage_card(ctx, "node").await).await?;
                return Ok(());
            };
            match crate::nodes::add(
                data.db.pool(),
                &name,
                "remote",
                data.runtimes.local_kind().as_str(),
                Some(&url),
                Some(&key),
                data.config.global_slot_cap,
            )
            .await
            {
                Ok(_) => {
                    // The key is shown once in a DM, never in-channel.
                    let body = format!("Node **{name}** registered.\n\nAPI key: `{key}`\nStore this safely; it is not shown again.");
                    if super::dm::deliver_secret(ctx, "Node registered", &body).await? {
                        crate::security::audit::record(
                            &data.db,
                            ctx.author().id.get(),
                            ctx.guild_id().map(|g| g.get()),
                            "node-add",
                            &name,
                            "ok",
                            "",
                        )
                        .await;
                    }
                }
                Err(e) => {
                    send_card(
                        ctx,
                        ui::error(
                            "nodes",
                            brand,
                            &e.to_string(),
                            "URL must be https; key at least 16 chars.",
                            "AUR-E-VAL",
                        ),
                    )
                    .await?;
                }
            }
        }
        _ => {
            send_card(ctx, usage_card(ctx, "node").await).await?;
        }
    }
    Ok(())
}

/// Probe a node now.
#[poise::command(prefix_command, rename = "node-check")]
pub async fn node_check(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "node-check").await).await?;
        return Ok(());
    };
    let node = match crate::nodes::get(data.db.pool(), &name).await? {
        Some(n) => n,
        None => {
            send_card(
                ctx,
                ui::error(
                    "nodes",
                    brand,
                    &format!("no node '{name}'"),
                    "List nodes with `&node list`.",
                    "AUR-E-404",
                ),
            )
            .await?;
            return Ok(());
        }
    };
    let local_ok = data.runtimes.for_node("local").is_ok();
    let h = crate::nodes::probe(&node, local_ok).await;
    let desc = format!(
        "Status: **{}**\nSlots: {}/{}\nLatency: {}",
        h.status,
        h.used,
        h.capacity,
        h.latency_ms
            .map(|l| format!("{l} ms"))
            .unwrap_or_else(|| "n/a (local)".into())
    );
    send_card(
        ctx,
        ui::info("nodes", brand, &format!("Node {name}"), &desc),
    )
    .await?;
    Ok(())
}

/// Health summary of all nodes.
#[poise::command(prefix_command, rename = "node-health")]
pub async fn node_health(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let local_ok = data.runtimes.for_node("local").is_ok();
    let healths = crate::nodes::health_all(data.db.pool(), local_ok).await?;
    let lines: Vec<String> = healths
        .iter()
        .map(|h| {
            format!(
                "**{}** \u{2022} {} \u{2022} slots {}/{} {}",
                h.name,
                h.status,
                h.used,
                h.capacity,
                h.latency_ms
                    .map(|l| format!("\u{2022} {l}ms"))
                    .unwrap_or_default()
            )
        })
        .collect();
    send_card(
        ctx,
        ui::list_page(
            "nodes",
            brand,
            "Node health",
            &lines,
            0,
            10,
            "nodehealth",
            "No nodes registered.",
        ),
    )
    .await?;
    Ok(())
}

/// Slot usage per node.
#[poise::command(prefix_command, rename = "node-capacity")]
pub async fn node_capacity(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let nodes = crate::nodes::list(data.db.pool()).await?;
    let mut lines = Vec::new();
    for n in &nodes {
        let used = crate::nodes::used_slots(data.db.pool(), &n.name).await?;
        let pct = if n.capacity > 0 {
            (used as f64 / n.capacity as f64) * 100.0
        } else {
            100.0
        };
        lines.push(format!(
            "**{}**: {}/{} \u{2014} {}",
            n.name,
            used,
            n.capacity,
            ui::tokens::progress_bar(pct, 10)
        ));
    }
    send_card(
        ctx,
        ui::list_page(
            "nodes",
            brand,
            "Node capacity",
            &lines,
            0,
            10,
            "nodecap",
            "No nodes registered.",
        ),
    )
    .await?;
    Ok(())
}

/// What a node supports.
#[poise::command(prefix_command, rename = "node-capabilities")]
pub async fn node_capabilities(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "node-capabilities").await).await?;
        return Ok(());
    };
    match crate::nodes::get(data.db.pool(), &name).await? {
        Some(n) => {
            let desc = format!(
                "Kind: {}\nRuntime: {}\nTags: {}\nKVM: {}\nTunnels: mode={}, pinggy-fallback={}, cloudflared={}",
                n.kind,
                n.runtime,
                if n.tags.is_empty() {
                    "\u{2014}"
                } else {
                    &n.tags
                },
                if n.runtime == "mock" {
                    "emulated"
                } else {
                    "supported"
                },
                data.config.tunnel_mode(),
                data.config.pinggy_enabled,
                data.config.cloudflared_enabled,
            );
            send_card(
                ctx,
                ui::info(
                    "nodes",
                    brand,
                    &format!("Capabilities \u{2022} {name}"),
                    &desc,
                ),
            )
            .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "nodes",
                    brand,
                    &format!("no node '{name}'"),
                    "List nodes with `&node list`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Recent node events.
#[poise::command(prefix_command, rename = "node-logs")]
pub async fn node_logs(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "node-logs").await).await?;
        return Ok(());
    };
    let events = crate::nodes::events(data.db.pool(), &name, 15).await?;
    let lines: Vec<String> = events
        .iter()
        .map(|(text, ts)| format!("<t:{ts}:R> \u{2022} {text}"))
        .collect();
    send_card(
        ctx,
        ui::list_page(
            "nodes",
            brand,
            &format!("Node events \u{2022} {name}"),
            &lines,
            0,
            10,
            "nodelogs",
            "No events recorded.",
        ),
    )
    .await?;
    Ok(())
}

/// CPU/RAM/disk pressure per node (fleet averages).
#[poise::command(prefix_command, rename = "node-resource-health")]
pub async fn node_resource_health(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let nodes = crate::nodes::list(data.db.pool()).await?;
    let mut lines = Vec::new();
    for n in &nodes {
        let vps_rows = sqlx::query_as::<_, crate::vps::models::Vps>(
            "SELECT * FROM vps WHERE node = ? AND status != 'deleted'",
        )
        .bind(&n.name)
        .fetch_all(data.db.pool())
        .await
        .unwrap_or_default();
        let count = vps_rows.len() as f64;
        let cpu = vps_rows.iter().map(|v| v.cpu_pct).sum::<f64>() / count.max(1.0);
        let mem = vps_rows.iter().map(|v| v.mem_pct).sum::<f64>() / count.max(1.0);
        lines.push(format!(
            "**{}** \u{2022} {} vps \u{2022} CPU {} \u{2022} RAM {}",
            n.name,
            vps_rows.len(),
            ui::tokens::progress_bar(cpu, 8),
            ui::tokens::progress_bar(mem, 8),
        ));
    }
    send_card(
        ctx,
        ui::list_page(
            "nodes",
            brand,
            "Node resource health",
            &lines,
            0,
            10,
            "noderes",
            "No nodes registered.",
        ),
    )
    .await?;
    Ok(())
}

/// Increase node capacity.
#[poise::command(prefix_command, rename = "node-slot-add")]
pub async fn node_slot_add(
    ctx: Context<'_>,
    name: Option<String>,
    count: Option<u32>,
) -> Result<(), Error> {
    slot_change(ctx, name, count, true).await
}

/// Decrease node capacity.
#[poise::command(prefix_command, rename = "node-slot-remove")]
pub async fn node_slot_remove(
    ctx: Context<'_>,
    name: Option<String>,
    count: Option<u32>,
) -> Result<(), Error> {
    slot_change(ctx, name, count, false).await
}

async fn slot_change(
    ctx: Context<'_>,
    name: Option<String>,
    count: Option<u32>,
    add: bool,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Owner).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(count)) = (name, count) else {
        send_card(
            ctx,
            usage_card(
                ctx,
                if add {
                    "node-slot-add"
                } else {
                    "node-slot-remove"
                },
            )
            .await,
        )
        .await?;
        return Ok(());
    };
    match crate::nodes::get(data.db.pool(), &name).await? {
        Some(n) => {
            let current = n.capacity as u32;
            let next = if add {
                current.saturating_add(count)
            } else {
                current.saturating_sub(count)
            };
            if next == 0 {
                send_card(
                    ctx,
                    ui::error(
                        "nodes",
                        brand,
                        "capacity cannot reach zero",
                        "Keep at least one slot.",
                        "AUR-E-VAL",
                    ),
                )
                .await?;
                return Ok(());
            }
            crate::nodes::set_capacity(data.db.pool(), &name, next).await?;
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "node-slots",
                &name,
                "ok",
                &format!("{current} -> {next}"),
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "nodes",
                    brand,
                    "Capacity updated",
                    &format!("**{name}** slots: {current} \u{2192} {next}"),
                ),
            )
            .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "nodes",
                    brand,
                    &format!("no node '{name}'"),
                    "List nodes with `&node list`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    let _ = repo::count_active_global(data.db.pool()).await;
    Ok(())
}
