//! Unified `&manage` panel.
//!
//! `&manage` / `&manage <vps>` opens a button panel for the author's own
//! instance: start, stop, restart, reinstall, SSH, SSHX, Pinggy, status and
//! health. Bot admins may target another user with `&manage @user` (or
//! `&manage <vps> @user`) and get an admin-only Delete button. Every component
//! handler re-checks ownership, so custom ids cannot be used to touch another
//! user's VPS.

use poise::serenity_prelude as serenity;

use crate::commands::interactions::InteractionCtx;
use crate::commands::{
    actor_for, check_permission, dm, prefix_for, send_card, Context, Data, Error,
};
use crate::errors::{AuralixError, Result as AResult};
use crate::security::rbac::{Actor, Permission, Role};
use crate::security::validation;
use crate::ui;
use crate::vps::models::Vps;
use crate::vps::{self, osimages, repo};

/// Management entry point: `&manage [vps] [@user]`.
#[poise::command(prefix_command, aliases("mng"))]
pub async fn manage(
    ctx: Context<'_>,
    #[description = "VPS name"] name: Option<String>,
    #[description = "Target user (bot admins only)"] user: Option<String>,
) -> std::result::Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let prefix = prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let author = ctx.author().id.get();
    let actor = actor_for(data, author).await;

    let (target_owner, vps_name) = match parse_target(author, name, user) {
        Ok(parsed) => parsed,
        Err(reason) => {
            send_card(
                ctx,
                ui::error(
                    "manage",
                    brand,
                    &reason,
                    &format!("Use `{prefix}manage` or `{prefix}manage <vps> @user`."),
                    "AUR-E-VAL",
                ),
            )
            .await?;
            return Ok(());
        }
    };

    // Targeting somebody else is a bot-admin action.
    if target_owner != author && actor.role() < Role::Admin {
        send_card(
            ctx,
            ui::denied(
                "manage",
                brand,
                "Only bot admins can manage another user's VPS.",
            ),
        )
        .await?;
        return Ok(());
    }

    // A specific VPS was named.
    if let Some(vps_name) = vps_name {
        let Some(vps_row) = repo::get(data.db.pool(), &vps_name).await? else {
            send_card(
                ctx,
                ui::error(
                    "manage",
                    brand,
                    &format!("no VPS named '{vps_name}'"),
                    &format!("Check `{prefix}myvps` for your exact VPS names."),
                    "AUR-E-404",
                ),
            )
            .await?;
            return Ok(());
        };
        let allowed = if target_owner == author {
            can_manage(&actor, vps_row.owner_id)
        } else {
            actor.role() >= Role::Admin && vps_row.owner_id == target_owner
        };
        if !allowed {
            send_card(
                ctx,
                ui::denied(
                    "manage",
                    brand,
                    "You can only manage your own VPS instances.",
                ),
            )
            .await?;
            return Ok(());
        }
        let (live, missing) = refreshed(data, &vps_row).await;
        send_card(ctx, panel_card(data, &actor, &live, missing)).await?;
        return Ok(());
    }

    // No VPS name: list the target owner's instances and let them pick one.
    let list = repo::list_by_owner(data.db.pool(), target_owner).await?;
    if list.is_empty() {
        let (title, desc) = if target_owner == author {
            (
                "No VPS yet",
                format!(
                    "You have no VPS to manage. Create one with `{prefix}create <ram_gb> <cpu> <disk_gb>`."
                ),
            )
        } else {
            (
                "No VPS found",
                format!("<@{target_owner}> has no VPS to manage."),
            )
        };
        send_card(ctx, ui::info("manage", brand, title, &desc)).await?;
        return Ok(());
    }
    if list.len() == 1 {
        let row = &list[0];
        if !can_manage(&actor, row.owner_id) {
            send_card(
                ctx,
                ui::denied(
                    "manage",
                    brand,
                    "You can only manage your own VPS instances.",
                ),
            )
            .await?;
            return Ok(());
        }
        let (live, missing) = refreshed(data, row).await;
        send_card(ctx, panel_card(data, &actor, &live, missing)).await?;
        return Ok(());
    }

    let options: Vec<(String, String, String)> = list
        .iter()
        .take(25)
        .map(|v| {
            (
                v.id.clone(),
                v.name.clone(),
                clip(
                    &format!(
                        "{} \u{2022} {} \u{2022} {}c/{}M/{}G",
                        v.status, v.os, v.cpu, v.memory_mb, v.disk_gb
                    ),
                    100,
                ),
            )
        })
        .collect();
    let title = if target_owner == author {
        "Manage VPS".to_string()
    } else {
        format!("Manage VPS \u{2022} <@{target_owner}>")
    };
    let desc = format!(
        "{} instances found. Pick one to open its management panel.",
        list.len()
    );
    let card = ui::info("manage", brand, &title, &desc)
        .components(vec![ui::components::manage_pick_select(&options)]);
    send_card(ctx, card).await?;
    Ok(())
}

/// Parse `[vps] [@user]` arguments. A lone mention (or numeric user id) in the
/// first slot is treated as the target user: `&manage @user`.
pub fn parse_target(
    author: u64,
    name: Option<String>,
    user: Option<String>,
) -> std::result::Result<(u64, Option<String>), String> {
    let parse_user = |raw: &str| validation::validate_snowflake(raw).map_err(|e| e.to_string());
    match (name, user) {
        (None, None) => Ok((author, None)),
        (None, Some(u)) => Ok((parse_user(&u)?, None)),
        (Some(first), None) => {
            if looks_like_user_arg(&first) {
                Ok((parse_user(&first)?, None))
            } else {
                Ok((author, Some(first)))
            }
        }
        (Some(n), Some(u)) => Ok((parse_user(&u)?, Some(n))),
    }
}

/// Whether a single argument token names a Discord user (mention or id).
fn looks_like_user_arg(token: &str) -> bool {
    let t = token.trim();
    t.starts_with("<@")
        || (!t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) && t.parse::<u64>().is_ok())
}

/// Whether `actor` may manage a VPS owned by `owner_id`: owners may manage
/// their own instances; bot admins (including config owners) may manage any.
pub fn can_manage(actor: &Actor, owner_id: u64) -> bool {
    actor.role() >= Role::Admin || actor.user_id == owner_id
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn clip(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('\u{2026}');
        out
    }
}

/// Live metrics + whether the runtime reports the instance as missing.
async fn refreshed(data: &Data, v: &Vps) -> (Vps, bool) {
    let Ok(rt) = data.runtimes.for_node(&v.node) else {
        return (v.clone(), false);
    };
    let missing = matches!(rt.info(&v.name).await, Err(AuralixError::NotFound(_)));
    let live = match rt.metrics(&v.name).await {
        Ok(m) => vps::with_metrics(v, m),
        Err(_) => v.clone(),
    };
    (live, missing)
}

/// Build the full management panel card for `v`, refreshing live metrics.
/// Used by `&manage` and by the Manage button on VPS cards.
pub async fn open_card(data: &Data, user: u64, v: &Vps) -> ui::Card {
    let actor = actor_for(data, user).await;
    let (live, missing) = refreshed(data, v).await;
    panel_card(data, &actor, &live, missing)
}

fn panel_card(data: &Data, actor: &Actor, v: &Vps, missing: bool) -> ui::Card {
    let brand = &data.config.brand;
    let icon = ui::tokens::icon_for_status(&v.status);
    let score = v.health_score();
    let expiry = match v.expires_at {
        Some(exp) => ui::tokens::countdown(exp, now()),
        None => "never".into(),
    };
    let mut desc = format!(
        "Status: **{}** \u{2022} Health: **{score}/100** ({})\nOS: **{}** (`{}`) \u{2022} Expiry: {expiry}",
        v.status,
        crate::vps::health::score_label(score),
        v.os,
        v.image,
    );
    if missing {
        desc.push_str(
            "\n\n\u{26A0} The runtime instance is missing. Press **Reinstall** to recreate it.",
        );
    }
    ui::Card::new()
        .embed(|_e| {
            ui::card::base_embed(
                format!("{icon} Manage \u{2022} {}", v.name),
                desc.as_str(),
                ui::tokens::ACCENT,
                "manage",
                brand,
            )
            .field("Owner", format!("<@{}>", v.owner_id), true)
            .field("Node", v.node.clone(), true)
            .field("Runtime", v.runtime.clone(), true)
            .field(
                "Resources",
                format!(
                    "{} vCPU \u{2022} {} MiB \u{2022} {} GiB",
                    v.cpu, v.memory_mb, v.disk_gb
                ),
                true,
            )
            .field("ID", format!("`{}`", v.id), true)
        })
        .components(ui::components::manage_action_rows(
            &v.id,
            actor.role() >= Role::Admin,
        ))
}

fn action_notice(
    data: &Data,
    actor: &Actor,
    v: &Vps,
    color: u32,
    title: &str,
    desc: &str,
) -> ui::Card {
    ui::Card::new()
        .embed(|_e| ui::card::base_embed(title, desc, color, "manage", &data.config.brand))
        .components(ui::components::manage_action_rows(
            &v.id,
            actor.role() >= Role::Admin,
        ))
}

async fn audit(ctx: &InteractionCtx, action: &str, target: &str, detail: &str) {
    crate::security::audit::record(
        &ctx.data.db,
        ctx.user(),
        ctx.interaction.guild_id.map(|g| g.get()),
        action,
        target,
        "ok",
        detail,
    )
    .await;
}

fn selected_string(ctx: &InteractionCtx) -> Option<String> {
    match &ctx.interaction.data.kind {
        serenity::ComponentInteractionDataKind::StringSelect { values } => values.first().cloned(),
        _ => None,
    }
}

fn fail_card(data: &Data, vps_id: &str, title: &str, err: &AuralixError) -> ui::Card {
    let next = match err {
        AuralixError::NotFound(_) => {
            "The instance is missing in the runtime. Press **Reinstall** to recreate it, or **Back to panel**."
        }
        _ => "Retry, or press **Back to panel**.",
    };
    ui::Card::new()
        .embed(|_e| {
            ui::card::base_embed(
                title,
                format!("**{err}**\n\n{next}"),
                ui::tokens::ERROR,
                "manage",
                &data.config.brand,
            )
        })
        .components(vec![ui::components::manage_back_row(vps_id)])
}

/// Show a private failure card. When `deferred` is true the ephemeral
/// interaction response was already deferred, so edit that response;
/// otherwise send a fresh ephemeral card.
async fn fail_notice(
    ctx: &InteractionCtx,
    vps_id: &str,
    title: &str,
    err: &AuralixError,
    deferred: bool,
) {
    let card = fail_card(&ctx.data, vps_id, title, err);
    if deferred {
        ctx.edit_private(card).await;
    } else {
        ctx.respond_private(card).await;
    }
}

/// VPS picker result: open the panel for the chosen instance.
pub async fn handle_pick(ctx: &InteractionCtx) -> AResult<()> {
    let Some(selected) = selected_string(ctx) else {
        ctx.refuse("Pick a VPS from the menu.").await;
        return Ok(());
    };
    let actor = actor_for(&ctx.data, ctx.user()).await;
    let Some(vps_row) = repo::get(ctx.data.db.pool(), &selected).await? else {
        ctx.refuse("That VPS no longer exists.").await;
        return Ok(());
    };
    if !can_manage(&actor, vps_row.owner_id) {
        ctx.refuse("You can only manage your own VPS instances.")
            .await;
        return Ok(());
    }
    let (live, missing) = refreshed(&ctx.data, &vps_row).await;
    ctx.respond_private(panel_card(&ctx.data, &actor, &live, missing))
        .await;
    Ok(())
}

/// Route one `&manage` panel button/select.
pub async fn handle_action(ctx: &InteractionCtx, action: &str, vps_ref: &str) -> AResult<()> {
    let actor = actor_for(&ctx.data, ctx.user()).await;
    let is_admin = actor.role() >= Role::Admin;
    let Some(vps_row) = repo::get(ctx.data.db.pool(), vps_ref).await? else {
        ctx.refuse("This VPS no longer exists.").await;
        return Ok(());
    };
    // Re-check ownership on every press: only the owner or a bot admin may
    // operate on the instance, regardless of who can see the card.
    if !can_manage(&actor, vps_row.owner_id) {
        ctx.refuse("You can only manage your own VPS instances.")
            .await;
        return Ok(());
    }

    match action {
        "refresh" => {
            let (live, missing) = refreshed(&ctx.data, &vps_row).await;
            ctx.respond_private(panel_card(&ctx.data, &actor, &live, missing))
                .await;
        }
        "start" | "stop" | "restart" => {
            let (lifecycle, label, verb) = match action {
                "start" => (vps::LifecycleAction::Start, "manage-start", "Start"),
                "stop" => (
                    vps::LifecycleAction::Stop { force: false },
                    "manage-stop",
                    "Stop",
                ),
                _ => (vps::LifecycleAction::Restart, "manage-restart", "Restart"),
            };
            ctx.defer_private().await;
            match vps::lifecycle(&ctx.data.db, &ctx.data.runtimes, &vps_row, lifecycle).await {
                Ok(updated) => {
                    audit(ctx, label, &updated.name, "").await;
                    let (live, missing) = refreshed(&ctx.data, &updated).await;
                    ctx.edit_private(panel_card(&ctx.data, &actor, &live, missing))
                        .await;
                }
                Err(e) => fail_notice(ctx, &vps_row.id, &format!("{verb} failed"), &e, true).await,
            }
        }
        "reinstall" => {
            let os_label = osimages::find(&vps_row.os)
                .map(|image| image.label.clone())
                .unwrap_or_else(|| vps_row.os.clone());
            let desc = format!(
                "**This permanently erases all data on `{}`.**\n\nCurrent OS: **{os_label}** (`{}`)\n\nIf you confirm, you will choose a new OS to install fresh. Name, owner, resources and expiry stay the same. The root password is rotated and all snapshots are discarded.\n\nPress **Confirm reinstall** to continue, or **Deny** to cancel.",
                vps_row.name, vps_row.os
            );
            let card = ui::Card::new()
                .embed(|_e| {
                    ui::card::base_embed(
                        "Reinstall VPS?",
                        &desc,
                        ui::tokens::WARNING,
                        "manage",
                        &ctx.data.config.brand,
                    )
                })
                .components(ui::components::manage_reinstall_confirm_rows(&vps_row.id));
            ctx.respond_private(card).await;
        }
        "reinstallgo" => {
            let is_kvm = match ctx.data.runtimes.for_node(&vps_row.node) {
                Ok(rt) => rt.info(&vps_row.name).await.map(|i| i.kvm).unwrap_or(false),
                Err(e) => {
                    fail_notice(ctx, &vps_row.id, "Reinstall failed", &e, false).await;
                    return Ok(());
                }
            };
            let images: Vec<(String, String, bool)> = osimages::for_instance(is_kvm)
                .into_iter()
                .map(|img| (img.key.clone(), img.label.clone(), img.key == vps_row.os))
                .collect();
            let current_label = osimages::find(&vps_row.os)
                .map(|image| image.label)
                .unwrap_or_else(|| vps_row.os.clone());
            let mut desc = format!(
                "Choose the OS to install on **{}**.\n\n**Note:** the current disk (**{current_label}**) will be erased and replaced with a fresh install of the OS you select. The root password will be rotated and snapshots discarded.",
                vps_row.name
            );
            if !is_kvm {
                desc.push_str(
                    "\n\nThis instance is a container, so KVM-only images are not available.",
                );
            }
            let card = ui::Card::new()
                .embed(|_e| {
                    ui::card::base_embed(
                        "Select new OS",
                        &desc,
                        ui::tokens::WARNING,
                        "manage",
                        &ctx.data.config.brand,
                    )
                })
                .components(vec![
                    ui::components::manage_os_select(&vps_row.id, &images),
                    ui::components::manage_back_row(&vps_row.id),
                ]);
            ctx.respond_private(card).await;
        }
        "oselect" => {
            let Some(selected) = selected_string(ctx) else {
                ctx.refuse("Pick an OS from the menu.").await;
                return Ok(());
            };
            let Some(image) = osimages::find(&selected).filter(|img| img.key == selected) else {
                ctx.refuse("Unknown OS image.").await;
                return Ok(());
            };
            let Ok(rt) = ctx.data.runtimes.for_node(&vps_row.node) else {
                ctx.refuse("No runtime is configured for this VPS.").await;
                return Ok(());
            };
            let is_kvm = rt.info(&vps_row.name).await.map(|i| i.kvm).unwrap_or(false);
            if image.kvm && !is_kvm {
                ctx.refuse("That image requires a KVM virtual machine; this VPS is a container.")
                    .await;
                return Ok(());
            }
            ctx.defer_private().await;
            match vps::reinstall(
                &ctx.data.db,
                &ctx.data.runtimes,
                &ctx.data.redactor,
                &vps_row,
                &image.key,
            )
            .await
            {
                Ok(updated) => {
                    audit(
                        ctx,
                        "manage-reinstall",
                        &updated.name,
                        &format!("os={}", updated.os),
                    )
                    .await;
                    let desc = format!(
                        "**{}** now has a fresh **{}** (`{}`) install.\n\nAll previous data and snapshots were removed, and the root password was rotated. Press **SSH** to retrieve the new login credentials.",
                        updated.name, image.label, image.key
                    );
                    let card = action_notice(
                        &ctx.data,
                        &actor,
                        &updated,
                        ui::tokens::SUCCESS,
                        "Reinstall complete",
                        &desc,
                    );
                    ctx.edit_private(card).await;
                }
                Err(e) => fail_notice(ctx, &vps_row.id, "Reinstall failed", &e, true).await,
            }
        }
        "ssh" => {
            ctx.defer_private().await;
            ensure_ssh(ctx, &vps_row).await;
            let password = match crate::access::password::ensure_password(
                ctx.data.db.pool(),
                &ctx.data.redactor,
                &vps_row.id,
                "root",
            )
            .await
            {
                Ok(pw) => pw,
                Err(e) => {
                    fail_notice(ctx, &vps_row.id, "SSH failed", &e, true).await;
                    return Ok(());
                }
            };
            let port = crate::access::ssh::ssh_port(&vps_row);
            let body = format!(
                "SSH for **{}**\n\n`{}`\nUser: `root`\nPassword: `{password}`\n\nPort forwards: `&ports {}`",
                vps_row.name,
                crate::access::ssh::ssh_block(&vps_row, port, "root"),
                vps_row.name,
            );
            let dm = dm::dm_or_park(
                &ctx.serenity.http,
                &ctx.data,
                ctx.user(),
                "SSH access",
                &body,
            )
            .await;
            match dm {
                Ok(None) => {
                    audit(ctx, "manage-ssh", &vps_row.name, "delivered by DM").await;
                    let card = action_notice(
                        &ctx.data,
                        &actor,
                        &vps_row,
                        ui::tokens::SUCCESS,
                        "SSH details sent",
                        &format!(
                            "Connection details for **{}** were sent to your DMs.",
                            vps_row.name
                        ),
                    );
                    ctx.edit_private(card).await;
                }
                Ok(Some(token)) => {
                    let desc = format!(
                        "I could not DM you the connection details for **{}**, so I did not post the secret here.\n\nEnable **Direct messages from server members** in your privacy settings, then press **Retry DM**.",
                        vps_row.name
                    );
                    let mut rows = ui::components::manage_action_rows(&vps_row.id, is_admin);
                    rows.push(ui::components::retry_dm_row(&token));
                    let card = ui::Card::new()
                        .embed(|_e| {
                            ui::card::base_embed(
                                "Could not DM SSH details",
                                &desc,
                                ui::tokens::WARNING,
                                "manage",
                                &ctx.data.config.brand,
                            )
                        })
                        .components(rows);
                    ctx.edit_private(card).await;
                }
                Err(e) => fail_notice(ctx, &vps_row.id, "SSH failed", &e, true).await,
            }
        }
        "sshx" => {
            ctx.defer_private().await;
            match crate::access::sshx::start_session(&vps_row).await {
                Ok(url) => {
                    audit(
                        ctx,
                        "manage-sshx",
                        &vps_row.name,
                        "sshx.io session link created",
                    )
                    .await;
                    let body = format!(
                        "SSHX web terminal for **{}** (valid up to 30 minutes):\n\n{}\n\nAnyone with this link can open a web terminal in the VPS guest. Keep the link private.",
                        vps_row.name, url
                    );
                    let dm = dm::dm_or_park(
                        &ctx.serenity.http,
                        &ctx.data,
                        ctx.user(),
                        "SSHX web terminal",
                        &body,
                    )
                    .await;
                    match dm {
                        Ok(None) => {
                            let card = action_notice(
                                &ctx.data,
                                &actor,
                                &vps_row,
                                ui::tokens::SUCCESS,
                                "SSHX session started",
                                &format!(
                                    "A live **sshx.io** web terminal for **{}** was sent to your DMs. The session stays available for up to 30 minutes.",
                                    vps_row.name
                                ),
                            );
                            ctx.edit_private(card).await;
                        }
                        Ok(Some(token)) => {
                            let desc = format!(
                                "I created an **sshx.io** terminal session for **{}** but could not DM you the link, so I did not post it here.\n\nEnable **Direct messages from server members**, then press **Retry DM**.",
                                vps_row.name
                            );
                            let mut rows =
                                ui::components::manage_action_rows(&vps_row.id, is_admin);
                            rows.push(ui::components::retry_dm_row(&token));
                            let card = ui::Card::new()
                                .embed(|_e| {
                                    ui::card::base_embed(
                                        "Could not DM SSHX link",
                                        &desc,
                                        ui::tokens::WARNING,
                                        "manage",
                                        &ctx.data.config.brand,
                                    )
                                })
                                .components(rows);
                            ctx.edit_private(card).await;
                        }
                        Err(e) => {
                            fail_notice(ctx, &vps_row.id, "SSHX failed", &e, true).await;
                        }
                    }
                }
                Err(e) => fail_notice(ctx, &vps_row.id, "SSHX failed", &e, true).await,
            }
        }
        "pinggy" => {
            if !ctx.data.config.pinggy_enabled {
                ctx.refuse("Pinggy is disabled in config.").await;
                return Ok(());
            }
            if !crate::network::pinggy::available() {
                let desc = format!(
                    "The `ssh` tunnel client is not installed on this host, so no tunnel can start for **{}** yet.\n\nAn admin can install `openssh-client`; then press **Pinggy** again.",
                    vps_row.name
                );
                let card = action_notice(
                    &ctx.data,
                    &actor,
                    &vps_row,
                    ui::tokens::WARNING,
                    "Pinggy tunnel unavailable",
                    &desc,
                );
                ctx.respond_private(card).await;
                return Ok(());
            }
            let ports = crate::network::ports::list_ports(ctx.data.db.pool(), &vps_row.id)
                .await
                .unwrap_or_default();
            // SSH (port 22) is always offered for Termius, plus any ports
            // the owner already opened with `&ports-add-user`.
            let mut options: Vec<(u16, String)> = vec![(22, "tcp".to_string())];
            options.extend(ports.iter().filter_map(|p| {
                u16::try_from(p.port)
                    .ok()
                    .filter(|port| *port != 22)
                    .map(|port| (port, p.protocol.clone()))
            }));
            let card = ui::Card::new()
                .embed(|_e| {
                    ui::card::base_embed(
                        "Pinggy tunnel",
                        format!(
                            "Pick what to expose on **{}** through Pinggy. **SSH (port 22)** is for connecting from Termius; the public address is sent to your DMs only.",
                            vps_row.name
                        ),
                        ui::tokens::INFO,
                        "manage",
                        &ctx.data.config.brand,
                    )
                })
                .components(vec![
                    ui::components::manage_pinggy_select(&vps_row.id, &options),
                    ui::components::manage_back_row(&vps_row.id),
                ]);
            ctx.respond_private(card).await;
        }
        "pinggypick" => {
            let Some(raw) = selected_string(ctx) else {
                ctx.refuse("Pick a port from the menu.").await;
                return Ok(());
            };
            let Some((port_raw, protocol)) = raw.split_once('/') else {
                ctx.refuse("Invalid port selection.").await;
                return Ok(());
            };
            let Ok(port) = port_raw.parse::<u16>() else {
                ctx.refuse("Invalid port selection.").await;
                return Ok(());
            };
            let protocol = protocol.to_string();
            if protocol != "tcp" {
                ctx.refuse("Pinggy tunnels are TCP only.").await;
                return Ok(());
            }
            // Port 22 (Termius SSH) is always allowed; other ports must be
            // opened first with `&ports-add-user`.
            if port != 22 {
                let ports = crate::network::ports::list_ports(ctx.data.db.pool(), &vps_row.id)
                    .await
                    .unwrap_or_default();
                if !ports
                    .iter()
                    .any(|p| p.port == i64::from(port) && p.protocol == protocol)
                {
                    ctx.refuse("That port is not open on this VPS.").await;
                    return Ok(());
                }
            }
            if !ctx.data.config.pinggy_enabled {
                ctx.refuse("Pinggy is disabled in config.").await;
                return Ok(());
            }
            ctx.defer_private().await;
            match crate::commands::access::open_tunnel(&ctx.data, &vps_row, port).await {
                Ok((endpoint, pw)) => {
                    audit(
                        ctx,
                        "manage-pinggy",
                        &vps_row.name,
                        &format!(
                            "guest port {port} via {}; endpoint withheld",
                            endpoint.provider
                        ),
                    )
                    .await;
                    let body = dm::tunnel_dm_body(
                        &vps_row.name,
                        &endpoint.to_string(),
                        &endpoint.provider,
                        port,
                        pw.as_deref(),
                    );
                    let title = if port == 22 {
                        "Pinggy tunnel — Termius SSH"
                    } else {
                        "Pinggy tunnel"
                    };
                    match dm::dm_or_park(&ctx.serenity.http, &ctx.data, ctx.user(), title, &body)
                        .await
                    {
                        Ok(None) => {
                            let desc = if port == 22 {
                                format!(
                                    "A public SSH tunnel to **{}** is live. Paste the Termius host, port and login from your DMs. I never post the address here.",
                                    vps_row.name
                                )
                            } else {
                                format!(
                                    "A public tunnel to port **{port}** on **{}** is live. The address was sent to your DMs only.",
                                    vps_row.name
                                )
                            };
                            let card = action_notice(
                                &ctx.data,
                                &actor,
                                &vps_row,
                                ui::tokens::SUCCESS,
                                "Pinggy tunnel live",
                                &desc,
                            );
                            ctx.edit_private(card).await;
                        }
                        Ok(Some(token)) => {
                            let desc = format!(
                                "A Pinggy tunnel for **{}** is live, but I could not DM you the address, so I did not post it here.\n\nEnable **Direct messages from server members**, then press **Retry DM**.",
                                vps_row.name
                            );
                            let mut rows =
                                ui::components::manage_action_rows(&vps_row.id, is_admin);
                            rows.push(ui::components::retry_dm_row(&token));
                            let card = ui::Card::new()
                                .embed(|_e| {
                                    ui::card::base_embed(
                                        "Could not DM tunnel address",
                                        &desc,
                                        ui::tokens::WARNING,
                                        "manage",
                                        &ctx.data.config.brand,
                                    )
                                })
                                .components(rows);
                            ctx.edit_private(card).await;
                        }
                        Err(e) => {
                            fail_notice(ctx, &vps_row.id, "Pinggy failed", &e, true).await;
                        }
                    }
                }
                Err(e) => fail_notice(ctx, &vps_row.id, "Pinggy failed", &e, true).await,
            }
        }
        "status" => {
            let (live, missing) = refreshed(&ctx.data, &vps_row).await;
            let ports = crate::network::ports::list_ports(ctx.data.db.pool(), &live.id)
                .await
                .map(|p| p.len())
                .unwrap_or(0);
            let snaps = vps::snapshot_list(&ctx.data.db, &ctx.data.runtimes, &live)
                .await
                .map(|s| s.len())
                .unwrap_or(0);
            let expiry = match live.expires_at {
                Some(exp) => ui::tokens::countdown(exp, now()),
                None => "never".into(),
            };
            let score = live.health_score();
            let mut desc = format!(
                "Status: **{}**{}\nID: `{}` \u{2022} Owner: <@{}>\nOS: **{}** (`{}`)\nResources: **{} vCPU \u{2022} {} MiB RAM \u{2022} {} GiB disk**\nNode: **{}** \u{2022} Runtime: **{}**\nExpiry: {expiry}\nOpen ports: {ports} \u{2022} Snapshots: {snaps}\nHealth: **{score}/100** ({})",
                live.status,
                if missing { " (missing in runtime)" } else { "" },
                live.id,
                live.owner_id,
                live.os,
                live.image,
                live.cpu,
                live.memory_mb,
                live.disk_gb,
                live.node,
                live.runtime,
                crate::vps::health::score_label(score),
            );
            if missing {
                desc.push_str(
                    "\n\n\u{26A0} The runtime instance is missing. Press **Reinstall** to recreate it.",
                );
            }
            let card = action_notice(
                &ctx.data,
                &actor,
                &live,
                ui::tokens::ACCENT,
                &format!("VPS status \u{2022} {}", live.name),
                &desc,
            );
            ctx.respond_private(card).await;
        }
        "health" => {
            let (live, missing) = refreshed(&ctx.data, &vps_row).await;
            let score = live.health_score();
            let color = match score {
                80..=100 => ui::tokens::SUCCESS,
                60..=79 => ui::tokens::WARNING,
                _ => ui::tokens::ERROR,
            };
            let desc = format!(
                "Health score: **{score}/100** ({})\nStatus: **{}**{}\nCPU  {} ({:.0}%)\nRAM  {} ({:.0}%)\nDisk {} ({:.0}%)\n\nNext: `&ai-vps {}` \u{2022} `&resource-check {}` \u{2022} `&diagnostics {}` (admin).",
                crate::vps::health::score_label(score),
                live.status,
                if missing { " (missing in runtime)" } else { "" },
                ui::tokens::progress_bar(live.cpu_load_pct(), 10),
                live.cpu_load_pct(),
                ui::tokens::progress_bar(live.mem_load_pct(), 10),
                live.mem_load_pct(),
                ui::tokens::progress_bar(live.disk_load_pct(), 10),
                live.disk_load_pct(),
                live.name,
                live.name,
                live.name,
            );
            let card = action_notice(
                &ctx.data,
                &actor,
                &live,
                color,
                &format!("Health \u{2022} {}", live.name),
                &desc,
            );
            ctx.respond_private(card).await;
        }
        "delete" => {
            if !is_admin {
                ctx.refuse("Only bot admins can delete VPS from the manage panel.")
                    .await;
                return Ok(());
            }
            let desc = format!(
                "Permanently delete **{}** owned by <@{}>?\n\nThis destroys the instance and all data. This cannot be undone.",
                vps_row.name, vps_row.owner_id
            );
            let card = ui::Card::new()
                .embed(|_e| {
                    ui::card::base_embed(
                        "Confirm delete",
                        &desc,
                        ui::tokens::ERROR,
                        "manage",
                        &ctx.data.config.brand,
                    )
                })
                .components(ui::components::manage_delete_confirm_rows(&vps_row.id));
            ctx.respond_private(card).await;
        }
        "deletego" => {
            if !is_admin {
                ctx.refuse("Only bot admins can delete VPS from the manage panel.")
                    .await;
                return Ok(());
            }
            ctx.defer_private().await;
            match vps::delete(&ctx.data.db, &ctx.data.runtimes, &vps_row).await {
                Ok(()) => {
                    audit(
                        ctx,
                        "manage-delete",
                        &vps_row.name,
                        &format!("owner={}", vps_row.owner_id),
                    )
                    .await;
                    let desc = format!(
                        "**{}** (owner <@{}>) was permanently deleted.",
                        vps_row.name, vps_row.owner_id
                    );
                    let card = ui::Card::new().embed(|_e| {
                        ui::card::base_embed(
                            "VPS deleted",
                            &desc,
                            ui::tokens::SUCCESS,
                            "manage",
                            &ctx.data.config.brand,
                        )
                    });
                    ctx.edit_private(card).await;
                }
                Err(e) => fail_notice(ctx, &vps_row.id, "Delete failed", &e, true).await,
            }
        }
        _ => {
            ctx.refuse("Unknown manage action.").await;
        }
    }
    Ok(())
}

/// Best-effort sshd install/configure inside the guest (same as `&ssh`).
async fn ensure_ssh(ctx: &InteractionCtx, v: &Vps) {
    let Ok(rt) = ctx.data.runtimes.for_node(&v.node) else {
        return;
    };
    let _ = crate::access::ssh::ensure_ssh_server(rt.as_ref(), v).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(user_id: u64, role: Role) -> Actor {
        Actor {
            user_id,
            is_config_owner: role >= Role::Owner,
            is_db_admin: role == Role::Admin,
            owns_vps: role >= Role::VpsUser,
        }
    }

    #[test]
    fn owners_only_manage_their_own_instances() {
        let owner = actor(10, Role::VpsUser);
        let other = actor(20, Role::VpsUser);
        let admin = actor(30, Role::Admin);
        let config_owner = actor(40, Role::Owner);
        assert!(can_manage(&owner, 10));
        assert!(!can_manage(&owner, 20));
        assert!(!can_manage(&other, 10));
        assert!(can_manage(&admin, 10));
        assert!(can_manage(&config_owner, 10));
    }

    #[test]
    fn target_parsing_covers_user_and_vps_forms() {
        // &manage → own VPS list
        assert_eq!(parse_target(10, None, None).unwrap(), (10, None));
        // &manage my-vps → own named VPS
        assert_eq!(
            parse_target(10, Some("my-vps".into()), None).unwrap(),
            (10, Some("my-vps".into()))
        );
        // &manage @user → target user's list
        assert_eq!(
            parse_target(10, Some("<@123456789012345678>".into()), None).unwrap(),
            (123456789012345678, None)
        );
        // Nickname mentions resolve too.
        assert_eq!(
            parse_target(10, Some("<@!123456789012345678>".into()), None).unwrap(),
            (123456789012345678, None)
        );
        // Raw numeric ids are accepted as users.
        assert_eq!(
            parse_target(10, Some("123456789012345678".into()), None).unwrap(),
            (123456789012345678, None)
        );
        // &manage my-vps @user → admin target user + named VPS
        assert_eq!(
            parse_target(
                10,
                Some("my-vps".into()),
                Some("<@123456789012345678>".into())
            )
            .unwrap(),
            (123456789012345678, Some("my-vps".into()))
        );
        // Junk mention is rejected.
        assert!(parse_target(10, Some("my-vps".into()), Some("not-a-user".into())).is_err());
    }
}
