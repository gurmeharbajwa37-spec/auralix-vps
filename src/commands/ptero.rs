//! Optional Pterodactyl panel commands.

use super::{check_permission, send_card, Context, Error};
use crate::ptero;
use crate::security::rbac::Permission;
use crate::ui;

/// Pterodactyl module status.
#[poise::command(prefix_command, rename = "ptero-status")]
pub async fn ptero_status(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let enabled = ptero::enabled();
    let desc = if enabled {
        "Module: **enabled**\nMode: application API (https only)\n\n`&ptero-nodes`, `&ptero-servers`, `&ptero-create` are available.".to_string()
    } else {
        "Module: **disabled**\n\nSet `AURALIX_PTERO_URL` (https) and `AURALIX_PTERO_KEY` to enable. Without them the bot manages VPS through LXD/Incus only.".to_string()
    };
    send_card(ctx, ui::info("ptero", brand, "Pterodactyl status", &desc)).await?;
    Ok(())
}

/// List Pterodactyl nodes.
#[poise::command(prefix_command, rename = "ptero-nodes")]
pub async fn ptero_nodes(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(cfg) = ptero::config_from_env() else {
        send_card(
            ctx,
            ui::error(
                "ptero",
                brand,
                "Pterodactyl is not configured",
                "Set AURALIX_PTERO_URL and AURALIX_PTERO_KEY.",
                "AUR-E-CFG",
            ),
        )
        .await?;
        return Ok(());
    };
    match ptero::list_nodes(&cfg).await {
        Ok(nodes) => {
            let lines: Vec<String> = nodes
                .iter()
                .map(|n| format!("**{}** (id {}) \u{2022} `{}`", n.name, n.id, n.fqdn))
                .collect();
            send_card(
                ctx,
                ui::list_page(
                    "ptero",
                    brand,
                    "Panel nodes",
                    &lines,
                    0,
                    10,
                    "pteronodes",
                    "The panel reports no nodes.",
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "ptero",
                    brand,
                    &e.to_string(),
                    "Check the panel URL and API key.",
                    "AUR-E-RTM",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// List Pterodactyl servers.
#[poise::command(prefix_command, rename = "ptero-servers")]
pub async fn ptero_servers(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(cfg) = ptero::config_from_env() else {
        send_card(
            ctx,
            ui::error(
                "ptero",
                brand,
                "Pterodactyl is not configured",
                "Set AURALIX_PTERO_URL and AURALIX_PTERO_KEY.",
                "AUR-E-CFG",
            ),
        )
        .await?;
        return Ok(());
    };
    match ptero::list_servers(&cfg).await {
        Ok(servers) => {
            let lines: Vec<String> = servers
                .iter()
                .map(|s| format!("**{}** \u{2022} `{}`", s.name, s.identifier))
                .collect();
            send_card(
                ctx,
                ui::list_page(
                    "ptero",
                    brand,
                    "Panel servers",
                    &lines,
                    0,
                    10,
                    "pteroservers",
                    "The panel reports no servers.",
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "ptero",
                    brand,
                    &e.to_string(),
                    "Check the panel URL and API key.",
                    "AUR-E-RTM",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Create a Pterodactyl server.
#[poise::command(prefix_command, rename = "ptero-create")]
pub async fn ptero_create(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(cfg) = ptero::config_from_env() else {
        send_card(
            ctx,
            ui::error(
                "ptero",
                brand,
                "Pterodactyl is not configured",
                "Set AURALIX_PTERO_URL and AURALIX_PTERO_KEY.",
                "AUR-E-CFG",
            ),
        )
        .await?;
        return Ok(());
    };
    let Some(name) = name else {
        send_card(
            ctx,
            ui::usage(
                "ptero",
                brand,
                "ptero-create",
                &super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await,
                "ptero-create <name>",
                "ptero-create game-1",
                None,
            ),
        )
        .await?;
        return Ok(());
    };
    match ptero::create_server(&cfg, &name).await {
        Ok(server) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "ptero-create",
                &server.name,
                "ok",
                &server.identifier,
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "ptero",
                    brand,
                    "Server created",
                    &format!("**{}** is provisioned (id {}).", server.name, server.id),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "ptero",
                    brand,
                    &e.to_string(),
                    "Verify egg/user defaults in the panel API.",
                    "AUR-E-RTM",
                ),
            )
            .await?;
        }
    }
    Ok(())
}
