//! Admin-requested purge with a confirmation deadline: `&purge <vps>` DMs the
//! VPS owner a **Confirm** button. If the owner confirms within [`CONFIRM_WINDOW_SECS`]
//! (12 hours) the VPS is kept; otherwise a background task auto-purges it and
//! DMs a "no confirmation" notice. Both outcomes are delivered by DM and audited.

use poise::serenity_prelude as serenity;

use crate::commands::interactions::InteractionCtx;
use crate::commands::{check_permission, send_card, Context, Data, Error};
use crate::errors::Result as AResult;
use crate::security::rbac::{Permission, Role};
use crate::ui;
use crate::vps::models::Vps;
use crate::vps::{self, repo};

/// How long the owner has to confirm a purge request before it is auto-purged
/// (12 hours).
pub const CONFIRM_WINDOW_SECS: i64 = 12 * 3600;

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
    let deadline = chrono::Utc::now().timestamp() + CONFIRM_WINDOW_SECS;
    // A fresh request supersedes any earlier pending one for this VPS.
    repo::cancel_pending_purges(data.db.pool(), &row.id).await?;
    repo::create_purge_request(
        data.db.pool(),
        &row.id,
        &row.name,
        row.owner_id,
        ctx.author().id.get(),
        ctx.guild_id().map(|g| g.get()),
        deadline,
    )
    .await?;
    let card = decision_card(data, &row, deadline, icons);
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
                "purge confirmation DM sent to owner (12h window)",
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "vps",
                    brand,
                    "Purge request sent",
                    &format!(
                        "I DM'd <@{owner}> a confirmation choice for **{name}**. They have \
                         **12 hours** (until <t:{deadline}:R>) to confirm and keep it; if they \
                         don't confirm in time, **{name}** will be automatically purged.",
                        owner = row.owner_id,
                        name = row.name,
                        deadline = deadline
                    ),
                ),
            )
            .await?;
        }
        Err(_) => {
            // The owner never got the DM: cancel the request so it cannot
            // auto-purge later with no one able to confirm.
            repo::cancel_pending_purges(data.db.pool(), &row.id).await?;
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

/// The confirmation card DM'd to the owner, showing the 12-hour deadline.
fn decision_card(data: &Data, v: &Vps, deadline: i64, icons: ui::Icons) -> ui::Card {
    let desc = format!(
        "An administrator has requested to **purge** your VPS **{}**.\n\n\
         **Confirm** within **12 hours** and the VPS is kept safe. If you do \
         not confirm in time, it will be **permanently deleted**.\n\n\
         You can also **Purge now** to delete it immediately.",
        v.name
    );
    let confirm_id = format!("aur:purge:confirm:{}", v.id);
    let purge_id = format!("aur:purge:purge:{}", v.id);
    ui::Card::new()
        .embed(|_e| {
            ui::card::base_embed(
                format!(
                    "{}Purge confirmation needed",
                    ui::emoji::icon_spaced("warning")
                ),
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
            .field(
                "Confirm by",
                format!("<t:{deadline}:R>  •  <t:{deadline}:F>"),
                false,
            )
        })
        .components(vec![serenity::CreateActionRow::Buttons(vec![
            icons
                .button(confirm_id, "confirm", "", "Confirm & keep")
                .style(serenity::ButtonStyle::Success),
            icons
                .button(purge_id, "delete", "", "Purge now")
                .style(serenity::ButtonStyle::Danger),
        ])])
}

/// Handle a Confirm / Purge press from the owner (or a bot admin).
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
    let request = repo::active_purge_request(ctx.data.db.pool(), &row.id).await?;

    match decision {
        // Confirming inside the window keeps the VPS and cancels the auto-purge.
        "confirm" | "keep" => match request {
            Some(req) => {
                repo::set_purge_status(ctx.data.db.pool(), req.id, "confirmed").await?;
                crate::security::audit::record(
                    &ctx.data.db,
                    ctx.user(),
                    None,
                    "purge-confirm",
                    &row.name,
                    "ok",
                    "owner confirmed within the window; VPS kept",
                )
                .await;
                let card = ui::Card::new().embed(|_e| {
                    ui::card::base_embed(
                        format!("{}Confirmed — VPS kept", ui::emoji::icon_spaced("confirm")),
                        format!(
                            "Thanks, <@{}> — you confirmed in time. **{}** is safe and will \
                             **not** be purged. The deletion request has been cancelled.",
                            ctx.user(),
                            row.name
                        ),
                        ui::tokens::SUCCESS,
                        "vps",
                        &ctx.data.config.brand,
                    )
                });
                ctx.update_with(card).await;
            }
            None => {
                let card = ui::Card::new().embed(|_e| {
                    ui::card::base_embed(
                        "No active purge request",
                        format!(
                            "There is no pending purge request for **{}** (it may have already \
                             been confirmed, purged or cancelled).",
                            row.name
                        ),
                        ui::tokens::INFO,
                        "vps",
                        &ctx.data.config.brand,
                    )
                });
                ctx.update_with(card).await;
            }
        },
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
            let result = vps::delete(&ctx.data.db, &ctx.data.runtimes, &row).await;
            // Close out the request so the deadline task skips it either way.
            if let Some(req) = &request {
                let _ = repo::set_purge_status(ctx.data.db.pool(), req.id, "purged").await;
            }
            match result {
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

/// Build the "no confirmation received" DM body sent to the owner when a purge
/// request lapses past its deadline. Shared by the deadline task.
pub fn no_confirmation_dm_body(vps_name: &str) -> String {
    format!(
        "You did not confirm within **12 hours**, so the purge request for **{vps_name}** was \
         carried out and the VPS has been **permanently deleted**. If you believe this is a \
         mistake, contact an administrator."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirm_window_is_twelve_hours() {
        assert_eq!(CONFIRM_WINDOW_SECS, 12 * 3600);
    }

    #[test]
    fn no_confirmation_notice_names_the_vps() {
        let body = no_confirmation_dm_body("daman-jot-vps-1");
        assert!(body.contains("daman-jot-vps-1"));
        assert!(body.contains("12 hours"));
        assert!(body.contains("permanently deleted"));
    }
}
