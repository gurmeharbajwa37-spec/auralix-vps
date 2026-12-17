//! Admin-requested purge: `&purge <vps>` DMs the VPS owner a **Keep** /
//! **Purge** decision. Nothing is deleted unless the owner actively chooses
//! Purge, so "no reply" safely means "keep". The outcome is audited.

use poise::serenity_prelude as serenity;

use crate::commands::interactions::InteractionCtx;
use crate::commands::{check_permission, send_card, Context, Data, Error};
use crate::errors::Result as AResult;
use crate::security::rbac::{Permission, Role};
use crate::ui;
use crate::vps::models::Vps;
use crate::vps::{self, repo};

/// Admin: ask the owner whether to purge a VPS (Keep / Purge buttons by DM).
#[poise::command(prefix_command, rename = "purge", aliases("request-purge"))]
pub async fn purge(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx).await).await?;
        return Ok(());
    };
    let Some(row) = repo::get(data.db.pool(), &name).await? else {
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
        return Ok(());
    };

    let icons = ui::Icons::for_guild(ctx.guild_id());
    let card = decision_card(data, &row, icons);
    let sent = serenity::UserId::new(row.owner_id)
        .direct_message(ctx.http(), card.into_message())
        .await;
    match sent {
        Ok(_) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "purge",
                &row.name,
                "ok",
                "purge decision DM sent to owner",
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "vps",
                    brand,
                    "Purge request sent",
                    &format!(
                        "I DM'd <@{}> a **Keep** / **Purge** choice for **{}**. \
                         Nothing is deleted unless they choose Purge; no reply keeps it.",
                        row.owner_id, row.name
                    ),
                ),
            )
            .await?;
        }
        Err(_) => {
            send_card(
                ctx,
                ui::error(
                    "vps",
                    brand,
                    &format!("could not DM <@{}>", row.owner_id),
                    "The owner may have DMs from server members disabled. Ask them to enable it, then retry `&purge {}`.",
                    "AUR-E-DM",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

async fn usage_card(ctx: Context<'_>) -> ui::Card {
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let info = super::catalog::find("purge");
    ui::usage(
        "vps",
        &data.config.brand,
        "purge",
        &prefix,
        info.map(|c| c.usage).unwrap_or("purge <name>"),
        info.map(|c| c.example).unwrap_or("purge web-1"),
        None,
    )
}

/// The Keep / Purge decision card DM'd to the owner.
fn decision_card(data: &Data, v: &Vps, icons: ui::Icons) -> ui::Card {
    let desc = format!(
        "An administrator has requested to **purge** your VPS **{}**.\n\n\
         **Purge** permanently destroys the instance and all of its data. \
         **Keep** cancels this request and leaves the VPS untouched.\n\n\
         If you do not choose, the VPS is kept.",
        v.name
    );
    let keep_id = format!("aur:purge:keep:{}", v.id);
    let purge_id = format!("aur:purge:purge:{}", v.id);
    ui::Card::new()
        .embed(|_e| {
            ui::card::base_embed(
                format!("{}Purge request", ui::emoji::icon_spaced("warning")),
                desc,
                ui::tokens::WARNING,
                "vps",
                &data.config.brand,
            )
            .field("Instance", format!("**{}**", v.name), true)
            .field(
                "Status",
                format!(
                    "{}**{}**",
                    ui::emoji::icon_spaced(ui::emoji::status_icon_key(&v.status)),
                    ui::tokens::status_label(&v.status)
                ),
                true,
            )
        })
        .components(vec![serenity::CreateActionRow::Buttons(vec![
            icons
                .button(keep_id, "confirm", "", "Keep")
                .style(serenity::ButtonStyle::Success),
            icons
                .button(purge_id, "delete", "", "Purge")
                .style(serenity::ButtonStyle::Danger),
        ])])
}

/// Handle a Keep / Purge press from the owner (or a bot admin).
pub async fn handle_decision(ctx: &InteractionCtx, decision: &str, vps_ref: &str) -> AResult<()> {
    let Some(row) = repo::get(ctx.data.db.pool(), vps_ref).await? else {
        ctx.refuse("This VPS no longer exists.").await;
        return Ok(());
    };
    // Only the owner (or a bot admin) may decide on the purge.
    let actor = crate::commands::actor_for(&ctx.data, ctx.user()).await;
    if row.owner_id != ctx.user() && actor.role() < Role::Admin {
        ctx.refuse("Only the owner of this VPS can decide on its purge.")
            .await;
        return Ok(());
    }

    match decision {
        "keep" => {
            crate::security::audit::record(
                &ctx.data.db,
                ctx.user(),
                None,
                "purge-keep",
                &row.name,
                "ok",
                "owner chose to keep the VPS",
            )
            .await;
            let card = ui::Card::new().embed(|_e| {
                ui::card::base_embed(
                    format!("{}VPS kept", ui::emoji::icon_spaced("confirm")),
                    format!(
                        "**{}** was kept. The purge request was cancelled and nothing was deleted.",
                        row.name
                    ),
                    ui::tokens::SUCCESS,
                    "vps",
                    &ctx.data.config.brand,
                )
            });
            ctx.update_with(card).await;
        }
        "purge" => {
            // Acknowledge immediately (deletion outlives the 3s window), then
            // destroy the instance and report the result on this same card.
            let busy = ui::Card::new().embed(|_e| {
                ui::card::base_embed(
                    format!("{}Purging…", ui::emoji::icon_spaced("working")),
                    format!(
                        "Destroying **{}** and all of its data. This card updates when it is done.",
                        row.name
                    ),
                    ui::tokens::WARNING,
                    "vps",
                    &ctx.data.config.brand,
                )
            });
            ctx.update_with(busy).await;
            match vps::delete(&ctx.data.db, &ctx.data.runtimes, &row).await {
                Ok(()) => {
                    crate::security::audit::record(
                        &ctx.data.db,
                        ctx.user(),
                        None,
                        "purge",
                        &row.name,
                        "ok",
                        "owner chose to purge the VPS",
                    )
                    .await;
                    let card = ui::Card::new().embed(|_e| {
                        ui::card::base_embed(
                            format!("{}VPS purged", ui::emoji::icon_spaced("delete")),
                            format!(
                                "**{}** was permanently deleted. All of its data is gone.",
                                row.name
                            ),
                            ui::tokens::SUCCESS,
                            "vps",
                            &ctx.data.config.brand,
                        )
                    });
                    ctx.edit_message_with(card).await;
                }
                Err(e) => {
                    crate::security::audit::record(
                        &ctx.data.db,
                        ctx.user(),
                        None,
                        "purge",
                        &row.name,
                        "failed",
                        &e.to_string(),
                    )
                    .await;
                    let card = ui::Card::new().embed(|_e| {
                        ui::card::base_embed(
                            format!("{}Purge failed", ui::emoji::icon_spaced("error")),
                            format!("**{e}**\n\nThe VPS was not deleted. Contact an admin."),
                            ui::tokens::ERROR,
                            "vps",
                            &ctx.data.config.brand,
                        )
                    });
                    ctx.edit_message_with(card).await;
                }
            }
        }
        _ => {
            ctx.refuse("Unknown purge choice.").await;
        }
    }
    Ok(())
}
