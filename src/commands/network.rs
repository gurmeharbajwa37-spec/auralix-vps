//! Port forwarding commands.

use super::{catalog, check_permission, send_card, Context, Error};
use crate::network::ports;
use crate::security::rbac::Permission;
use crate::security::validation;
use crate::ui;
use crate::vps;

async fn usage_card(ctx: Context<'_>, command: &'static str) -> ui::Card {
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let info = catalog::find(command);
    ui::usage(
        "network",
        &data.config.brand,
        command,
        &prefix,
        info.map(|c| c.usage).unwrap_or(command),
        info.map(|c| c.example).unwrap_or(command),
        None,
    )
}

/// List open ports of a VPS.
#[poise::command(prefix_command, rename = "ports")]
pub async fn ports(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "ports").await).await?;
        return Ok(());
    };
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    match vps::get_owned_or_admin(&data.db, &name, &actor).await {
        Ok(row) => {
            let list = ports::list_ports(data.db.pool(), &row.id).await?;
            let lines: Vec<String> = list
                .iter()
                .map(|p| {
                    format!(
                        "`{}/{} ` \u{2022} owner <@{}>",
                        p.port,
                        p.protocol,
                        p.owner_id.as_deref().unwrap_or("-")
                    )
                })
                .collect();
            send_card(
                ctx,
                ui::list_page(
                    "network",
                    brand,
                    &format!("Ports \u{2022} {name}"),
                    &lines,
                    0,
                    10,
                    "ports",
                    "No ports open. Add one with `&ports-add-user`.",
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "network",
                    brand,
                    &e.to_string(),
                    "Check `&myvps`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Open a port on your VPS.
#[poise::command(prefix_command, rename = "ports-add-user", aliases("open-port"))]
pub async fn ports_add_user(
    ctx: Context<'_>,
    name: Option<String>,
    port: Option<u16>,
    protocol: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(port)) = (name, port) else {
        send_card(ctx, usage_card(ctx, "ports-add-user").await).await?;
        return Ok(());
    };
    let proto = protocol.as_deref().unwrap_or("tcp");
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let result = async {
        let row = vps::get_owned_or_admin(&data.db, &name, &actor).await?;
        validation::validate_port(port)?;
        let rt = data.runtimes.for_node(&row.node)?;
        ports::add_port(
            data.db.pool(),
            rt.as_ref(),
            &row.id,
            &row.name,
            port,
            proto,
            ctx.author().id.get(),
        )
        .await
    }
    .await;
    match result {
        Ok(map) => {
            send_card(
                ctx,
                ui::success(
                    "network",
                    brand,
                    "Port opened",
                    &format!(
                        "`{}/{} ` forwarded to **{name}** (device `{}`).",
                        map.host_port, map.protocol, map.device
                    ),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(ctx, ui::error("network", brand, &e.to_string(), "Ports must be 1024-65535 and not reserved. Try `&ports-add-user <name> 3000 tcp`.", "AUR-E-VAL")).await?;
        }
    }
    Ok(())
}

/// Close one of your ports (admin only, mirrors `ports-add-user`).
#[poise::command(prefix_command, rename = "ports-remove-user", aliases("close-port"))]
pub async fn ports_remove_user(
    ctx: Context<'_>,
    name: Option<String>,
    port: Option<u16>,
    protocol: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(port)) = (name, port) else {
        send_card(ctx, usage_card(ctx, "ports-remove-user").await).await?;
        return Ok(());
    };
    let proto = protocol.as_deref().unwrap_or("tcp");
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let result = async {
        let row = vps::get_owned_or_admin(&data.db, &name, &actor).await?;
        let rt = data.runtimes.for_node(&row.node)?;
        ports::remove_port(data.db.pool(), rt.as_ref(), &row.id, &row.name, port, proto).await
    }
    .await;
    match result {
        Ok(()) => {
            send_card(
                ctx,
                ui::success(
                    "network",
                    brand,
                    "Port closed",
                    &format!(
                        "`{port}/{}` removed from **{name}**.",
                        proto.to_ascii_lowercase()
                    ),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "network",
                    brand,
                    &e.to_string(),
                    "List your ports with `&ports <name>`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Revoke all ports granted to a user (admin).
#[poise::command(prefix_command, rename = "ports-revoke")]
pub async fn ports_revoke(
    ctx: Context<'_>,
    name: Option<String>,
    user: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(user)) = (name, user) else {
        send_card(ctx, usage_card(ctx, "ports-revoke").await).await?;
        return Ok(());
    };
    let Ok(target) = validation::validate_snowflake(&user) else {
        send_card(
            ctx,
            ui::error(
                "network",
                brand,
                "invalid user",
                "Mention the user or paste their id.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    };
    match crate::vps::repo::get(data.db.pool(), &name).await? {
        Some(row) => {
            let n = ports::revoke_user_ports(data.db.pool(), &row.id, target).await?;
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "ports-revoke",
                &row.name,
                "ok",
                &format!("user={target} count={n}"),
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "network",
                    brand,
                    "Ports revoked",
                    &format!("Removed {n} port grant(s) from <@{target}> on **{name}**."),
                ),
            )
            .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "network",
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

/// Recreate missing port devices (admin).
#[poise::command(prefix_command, rename = "repair-ports")]
pub async fn repair_ports(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "repair-ports").await).await?;
        return Ok(());
    };
    match crate::vps::repo::get(data.db.pool(), &name).await? {
        Some(row) => {
            let stored = ports::list_ports(data.db.pool(), &row.id).await?;
            let rt = data.runtimes.for_node(&row.node)?;
            let live = rt.port_list(&row.name).await.unwrap_or_default();
            let mut repaired = 0usize;
            for p in &stored {
                let exists = live
                    .iter()
                    .any(|l| l.host_port as i64 == p.port && l.protocol == p.protocol);
                if !exists
                    && rt
                        .port_add(&row.name, p.port as u16, p.port as u16, &p.protocol)
                        .await
                        .is_ok()
                {
                    repaired += 1;
                }
            }
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "repair-ports",
                &row.name,
                "ok",
                &format!("repaired={repaired}"),
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "network",
                    brand,
                    "Ports repaired",
                    &format!("{repaired} device(s) recreated on **{name}**."),
                ),
            )
            .await?;
        }
        None => {
            send_card(
                ctx,
                ui::error(
                    "network",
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
