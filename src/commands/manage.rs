//! Unified `&manage` panel.
//!
//! `&manage` / `&manage <vps>` opens a button panel for the author's own
//! instance: start, stop, restart, reinstall, SSH, SSHX, Tunnel, status and
//! health. Bot admins may target another user with `&manage @user` (or
//! `&manage <vps> @user`) and get an admin-only Delete button. Every component
//! handler re-checks ownership, so custom ids cannot be used to touch another
//! user's VPS.
//!
//! The panel and every non-secret result are posted **publicly** in the
//! channel (all button/select replies update the original panel message
//! in place), so everyone present can follow along. Secrets — SSH
//! passwords/addresses, SSHX links, tunnel endpoints — are never placed
//! on these cards and still go by DM only. Only refusals to non-owners
//! are ephemeral (they are not panel output).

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
#[poise::command(prefix_command, rename = "manage", aliases("mng"))]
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
    let icons = ui::Icons::for_guild(ctx.guild_id());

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
        send_card(ctx, panel_card(data, &actor, &live, missing, icons)).await?;
        return Ok(());
    }

    // No VPS name: list the target owner's instances and let them pick one.
    let list = repo::list_by_owner(data.db.pool(), target_owner).await?;
    if list.is_empty() {
        send_card(
            ctx,
            no_vps_card(data, target_owner == author, target_owner, &prefix, icons),
        )
        .await?;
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
        send_card(ctx, panel_card(data, &actor, &live, missing, icons)).await?;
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
        format!("{}Manage VPS", ui::emoji::icon_spaced("manage"))
    } else {
        format!(
            "{}Manage VPS  •  <@{target_owner}>",
            ui::emoji::icon_spaced("manage")
        )
    };
    let desc = format!(
        "**{}** instance{} found. Pick one below to open its management panel.",
        list.len(),
        if list.len() == 1 { "" } else { "s" }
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

/// Premium card shown when the target user owns no VPS yet. Leads with the
/// animated brand logo (via `base_embed`) and invites the user to deploy their
/// first instance.
fn no_vps_card(
    data: &Data,
    is_self: bool,
    target_owner: u64,
    prefix: &str,
    _icons: ui::Icons,
) -> ui::Card {
    let brand = &data.config.brand;
    let (title, desc) = if is_self {
        (
            format!(
                "{}You don't own any VPS yet",
                ui::emoji::icon_spaced("manage")
            ),
            "It looks like you haven't deployed a server with **Auralix** yet.\n\n\
             Your own private VPS gives you root access, a dedicated IP-free \
             tunnel for Termius, snapshots, backups and 24/7 uptime — all from \
             this Discord server.\n\n\
             Ready to spin one up?\n"
                .to_string(),
        )
    } else {
        (
            format!("{}No VPS found", ui::emoji::icon_spaced("manage")),
            format!("<@{target_owner}> doesn't own any VPS instances yet."),
        )
    };
    let mut embed = ui::card::base_embed(title, desc, ui::tokens::ACCENT, "manage", brand);
    if is_self {
        embed = embed
            .field(
                "Deploy your first VPS",
                format!(
                    "Run `{prefix}create <ram_gb> <cpu> <disk_gb>` and I'll guide you through it."
                ),
                false,
            )
            .field(
                "Need help?",
                format!("Run `{prefix}help create` or `{prefix}quickhelp` for a walkthrough."),
                false,
            );
    }
    ui::Card::new().embed(|_| embed)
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
/// The info lookup and the metrics probe run concurrently — sequentially
/// they were the bulk of `&manage`'s response latency.
async fn refreshed(data: &Data, v: &Vps) -> (Vps, bool) {
    let Ok(rt) = data.runtimes.for_node(&v.node) else {
        return (v.clone(), false);
    };
    // Never let a stalled runtime API block the manage panel: fall back to
    // the stored row when live info/metrics do not answer promptly.
    let (info, metrics) = tokio::join!(
        tokio::time::timeout(std::time::Duration::from_secs(4), rt.info(&v.name)),
        tokio::time::timeout(std::time::Duration::from_secs(6), rt.metrics(&v.name)),
    );
    let info = match info {
        Ok(result) => result,
        Err(_) => Err(AuralixError::runtime("runtime info timed out")),
    };
    let missing = matches!(info, Err(AuralixError::NotFound(_)));
    let live = match metrics {
        Ok(Ok(m)) => vps::with_metrics(v, m),
        _ => v.clone(),
    };
    (live, missing)
}

/// Build the full management panel card for `v`, refreshing live metrics.
/// Used by `&manage` and by the Manage button on VPS cards.
pub async fn open_card(
    data: &Data,
    user: u64,
    v: &Vps,
    guild: Option<serenity::GuildId>,
) -> ui::Card {
    let actor = actor_for(data, user).await;
    let (live, missing) = refreshed(data, v).await;
    let icons = ui::Icons::for_guild(guild);
    panel_card(data, &actor, &live, missing, icons)
}

/// Human RAM size: whole GiB when exact (8192 MiB -> "8 GiB"), else MiB.
fn format_ram(memory_mb: u32) -> String {
    if memory_mb >= 1024 && memory_mb % 1024 == 0 {
        format!("{} GiB", memory_mb / 1024)
    } else {
        format!("{memory_mb} MiB")
    }
}

/// One-line specs summary, e.g. "2 vCPU • 8 GiB RAM • 50 GiB disk".
fn specs_line(v: &Vps) -> String {
    format!(
        "{} vCPU \u{2022} {} RAM \u{2022} {} GiB disk",
        v.cpu,
        format_ram(v.memory_mb),
        v.disk_gb
    )
}

/// Live usage block with mini progress bars (CPU / RAM / disk).
fn usage_bars(v: &Vps) -> String {
    format!(
        "CPU  {}\nRAM  {}\nDisk {}",
        ui::tokens::progress_bar(v.cpu_load_pct(), 8),
        ui::tokens::progress_bar(v.mem_load_pct(), 8),
        ui::tokens::progress_bar(v.disk_load_pct(), 8),
    )
}

fn panel_card(data: &Data, actor: &Actor, v: &Vps, missing: bool, icons: ui::Icons) -> ui::Card {
    let brand = &data.config.brand;
    let label = ui::tokens::status_label(&v.status);
    let score = v.health_score();
    let health_label = crate::vps::health::score_label(score);
    let expiry = match v.expires_at {
        Some(exp) => ui::tokens::countdown(exp, now()),
        None => "Never expires".into(),
    };
    let guidance = match v.status.as_str() {
        "running" => {
            "Online and accepting connections. Use the buttons below to connect or manage it."
        }
        "stopped" => "Powered off. Press **Start** to bring it back online.",
        "suspended" => "Suspended by an administrator. Contact staff to unsuspend it.",
        "creating" => "Provisioning in progress — it will be ready in a moment.",
        _ => "Use the buttons below to manage this server.",
    };
    let status_icon = match v.status.as_str() {
        "running" => ui::emoji::icon_spaced("start"),
        "stopped" => ui::emoji::icon_spaced("stop"),
        "suspended" => ui::emoji::icon_spaced("suspended"),
        "creating" => ui::emoji::icon_spaced("working"),
        "failed" | "error" => ui::emoji::icon_spaced("error"),
        _ => String::new(),
    };
    let suspended_note = if v.suspended {
        format!("  {}", ui::emoji::icon("suspended"))
    } else {
        String::new()
    };
    let mut desc = format!(
        "{status_icon}**{label}**{suspended_note}  \n**{}**  •  {}\n{}\n",
        v.os,
        specs_line(v),
        guidance
    );
    if missing {
        desc.push_str(&format!(
            "\n{}The runtime instance is missing. Press **Reinstall** to recreate it.",
            ui::emoji::icon_spaced("warning")
        ));
    }
    ui::Card::new()
        .embed(|_e| {
            let mut embed = ui::card::base_embed(
                format!("{}{}", ui::emoji::icon_spaced("manage"), v.name),
                desc.trim(),
                ui::tokens::color_for_status(&v.status),
                "manage",
                brand,
            )
            .field(
                format!("{}Status", ui::emoji::icon_spaced("status")),
                format!("**{label}**\nCreated <t:{}:R>", v.created_at),
                true,
            )
            .field(
                format!("{}System", ui::emoji::icon_spaced("system")),
                format!("**{}**\n`{}`", v.os, v.image),
                true,
            )
            .field(
                format!("{}Resources", ui::emoji::icon_spaced("resources")),
                specs_line(v),
                true,
            )
            .field(
                format!("{}Health", ui::emoji::icon_spaced("health")),
                format!(
                    "{}  •  **{score}/100** {health_label}",
                    ui::tokens::progress_bar(f64::from(score), 8)
                ),
                true,
            )
            .field(
                format!("{}Live usage", ui::emoji::icon_spaced("usage")),
                usage_bars(v),
                false,
            )
            .field(
                format!("{}Expiry", ui::emoji::icon_spaced("expiry")),
                expiry,
                true,
            )
            .field(
                format!("{}Owner", ui::emoji::icon_spaced("owner")),
                format!("<@{}>", v.owner_id),
                true,
            )
            .field(
                format!("{}Node", ui::emoji::icon_spaced("node")),
                format!("**{}**  •  {}\n`{}`", v.node, v.runtime, v.id),
                true,
            );
            // The &manage panel leads with the animated Auralix brand logo
            // instead of a per-status badge; status is still conveyed by the
            // title icon, embed colour and the Status field.
            if let Some(url) = ui::branding::brand_logo() {
                embed = embed.thumbnail(url);
            }
            embed
        })
        .components(ui::components::manage_action_rows(
            &v.id,
            actor.role() >= Role::Admin,
            icons,
        ))
}

fn action_notice(
    data: &Data,
    actor: &Actor,
    v: &Vps,
    color: u32,
    title: &str,
    desc: &str,
    icons: ui::Icons,
) -> ui::Card {
    // Consistent premium footer line so every button response shows which
    // server it acted on, its state and its specs at a glance.
    let context = format!(
        "\n\n-# {}  {}**{}**  •  {}",
        v.name,
        ui::emoji::icon_spaced(ui::emoji::status_icon_key(&v.status)),
        ui::tokens::status_label(&v.status),
        specs_line(v)
    );
    let full_desc = format!("{desc}{context}");
    // Prefix plain titles with the matching outcome icon; titles that already
    // start with an icon are left as-is.
    let starts_with_icon = title
        .chars()
        .next()
        .is_some_and(|c| !c.is_ascii() || c == '<');
    let display_title = if starts_with_icon {
        title.to_string()
    } else if color == ui::tokens::SUCCESS {
        format!("{}{}", ui::emoji::icon_spaced("confirm"), title)
    } else if color == ui::tokens::WARNING || color == ui::tokens::ERROR {
        format!("{}{}", ui::emoji::icon_spaced("warning"), title)
    } else {
        format!("{}{}", ui::emoji::icon_spaced("info"), title)
    };
    ui::Card::new()
        .embed(|_e| {
            let mut embed = ui::card::base_embed(
                display_title.as_str(),
                full_desc.as_str(),
                color,
                "manage",
                &data.config.brand,
            );
            if let Some(url) = ui::branding::status_icon(&v.status) {
                embed = embed.thumbnail(url);
            }
            embed
        })
        .components(ui::components::manage_action_rows(
            &v.id,
            actor.role() >= Role::Admin,
            icons,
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

fn fail_card(
    data: &Data,
    vps_id: &str,
    title: &str,
    err: &AuralixError,
    icons: ui::Icons,
) -> ui::Card {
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
        .components(vec![ui::components::manage_back_row(vps_id, icons)])
}

/// Show a public failure card on the panel message. When `deferred` is
/// true a busy card already replaced the panel, so edit it in place;
/// otherwise replace the panel with the failure card directly.
async fn fail_notice(
    ctx: &InteractionCtx,
    vps_id: &str,
    title: &str,
    err: &AuralixError,
    deferred: bool,
) {
    let icons = ui::Icons::for_guild(ctx.interaction.guild_id);
    let card = fail_card(&ctx.data, vps_id, title, err, icons);
    if deferred {
        ctx.edit_public(card).await;
    } else {
        ctx.respond_public(card).await;
    }
}

/// VPS picker result: open the panel for the chosen instance.
pub async fn handle_pick(ctx: &InteractionCtx) -> AResult<()> {
    let icons = ui::Icons::for_guild(ctx.interaction.guild_id);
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
    ctx.begin_public(ui::busy(
        "manage",
        &ctx.data.config.brand,
        &format!("{}Opening manage panel…", ui::emoji::icon_spaced("manage")),
        &format!("Loading the live status of **{}**.", vps_row.name),
        "a few seconds",
    ))
    .await;
    let (live, missing) = refreshed(&ctx.data, &vps_row).await;
    ctx.edit_public(panel_card(&ctx.data, &actor, &live, missing, icons))
        .await;
    Ok(())
}

/// Route one `&manage` panel button/select.
pub async fn handle_action(ctx: &InteractionCtx, action: &str, vps_ref: &str) -> AResult<()> {
    let icons = ui::Icons::for_guild(ctx.interaction.guild_id);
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
            ctx.begin_public(ui::busy(
                "manage",
                &ctx.data.config.brand,
                &format!("{}Refreshing panel…", ui::emoji::icon_spaced("refresh")),
                &format!("Fetching live metrics for **{}**.", vps_row.name),
                "a few seconds",
            ))
            .await;
            let (live, missing) = refreshed(&ctx.data, &vps_row).await;
            ctx.edit_public(panel_card(&ctx.data, &actor, &live, missing, icons))
                .await;
        }
        "start" | "stop" | "restart" => {
            let (lifecycle, label, verb, busy_title, lifecycle_desc) = match action {
                "start" => (
                    vps::LifecycleAction::Start,
                    "manage-start",
                    "Start",
                    &format!("{}Starting…", ui::emoji::icon_spaced("start")),
                    "Powering on and waiting for the instance to report running.",
                ),
                "stop" => (
                    vps::LifecycleAction::Stop { force: false },
                    "manage-stop",
                    "Stop",
                    &format!("{}Stopping…", ui::emoji::icon_spaced("stop")),
                    "Shutting down gracefully and waiting for the instance to stop.",
                ),
                _ => (
                    vps::LifecycleAction::Restart,
                    "manage-restart",
                    "Restart",
                    &format!("{}Restarting…", ui::emoji::icon_spaced("restart")),
                    "Restarting the instance and waiting for it to come back.",
                ),
            };
            ctx.begin_public(ui::busy(
                "manage",
                &ctx.data.config.brand,
                busy_title,
                &format!("**{}** \u{2014} {lifecycle_desc}", vps_row.name),
                "about 5\u{2013}20 seconds",
            ))
            .await;
            match vps::lifecycle(&ctx.data.db, &ctx.data.runtimes, &vps_row, lifecycle).await {
                Ok(updated) => {
                    audit(ctx, label, &updated.name, "").await;
                    let (live, missing) = refreshed(&ctx.data, &updated).await;
                    ctx.edit_public(panel_card(&ctx.data, &actor, &live, missing, icons))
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
                "This permanently erases all data on **{}**.\n\nIf you confirm, you will choose a new OS to install fresh. Name, owner, resources and expiry stay the same. The root password is rotated and all previous data is discarded.\n\nPress **Confirm reinstall** to continue, or **Deny** to cancel.",
                vps_row.name
            );
            let card = ui::Card::new()
                .embed(|_e| {
                    let mut embed = ui::card::base_embed(
                        format!("{} Reinstall VPS?", ui::emoji::icon_spaced("reinstall")),
                        &desc,
                        ui::tokens::WARNING,
                        "manage",
                        &ctx.data.config.brand,
                    )
                    .field("Instance", format!("**{}**", vps_row.name), true)
                    .field(
                        "Current OS",
                        format!("**{os_label}**\n`{}`", vps_row.os),
                        true,
                    )
                    .field(
                        "Status",
                        format!(
                            "{}**{}**",
                            ui::emoji::icon_spaced(ui::emoji::status_icon_key(&vps_row.status)),
                            ui::tokens::status_label(&vps_row.status)
                        ),
                        true,
                    );
                    if let Some(url) = ui::branding::status_icon(&vps_row.status) {
                        embed = embed.thumbnail(url);
                    }
                    embed
                })
                .components(ui::components::manage_reinstall_confirm_rows(
                    &vps_row.id,
                    icons,
                ));
            ctx.respond_public(card).await;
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
                "Choose the OS to install on **{}**.\n\n**Note:** the current disk (**{current_label}**) will be erased and replaced with a fresh install of the OS you select. The root password will be rotated.",
                vps_row.name
            );
            if !is_kvm {
                desc.push_str(
                    "\n\nThis instance is a container, so KVM-only images are not available.",
                );
            }
            let card = ui::Card::new()
                .embed(|_e| {
                    let mut embed = ui::card::base_embed(
                        format!("{} Select new OS", ui::emoji::icon_spaced("reinstall")),
                        &desc,
                        ui::tokens::WARNING,
                        "manage",
                        &ctx.data.config.brand,
                    )
                    .field("Instance", format!("**{}**", vps_row.name), true)
                    .field("Current OS", format!("**{current_label}**"), true);
                    if let Some(url) = ui::branding::status_icon(&vps_row.status) {
                        embed = embed.thumbnail(url);
                    }
                    embed
                })
                .components(vec![
                    ui::components::manage_os_select(&vps_row.id, &images),
                    ui::components::manage_back_row(&vps_row.id, icons),
                ]);
            ctx.respond_public(card).await;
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
            ctx.begin_public(ui::busy(
                "manage",
                &ctx.data.config.brand,
                &format!("{}Reinstalling…", ui::emoji::icon_spaced("reinstall")),
                &format!(
                    "Erasing **{}** and installing a fresh **{}**. This card updates when the new system is ready; the new root password arrives by DM via **SSH**.",
                    vps_row.name, image.label
                ),
                "about 1\u{2013}3 minutes",
            ))
            .await;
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
                        "**{}** now has a fresh **{}** (`{}`) install.\n\nAll previous data was removed, and the root password was rotated. Press **SSH** to retrieve the new login credentials.",
                        updated.name, image.label, image.key
                    );
                    let card = action_notice(
                        &ctx.data,
                        &actor,
                        &updated,
                        ui::tokens::SUCCESS,
                        "Reinstall complete",
                        &desc,
                        icons,
                    );
                    ctx.edit_public(card).await;
                }
                Err(e) => fail_notice(ctx, &vps_row.id, "Reinstall failed", &e, true).await,
            }
        }
        "ssh" => {
            let direct = ctx.data.config.tunnel_mode() == "direct";
            let ssh_desc = format!(
                "Making sure the SSH server is installed and running in **{}**, then {}.",
                vps_row.name,
                if ctx.data.config.tunnels_enabled() {
                    if direct {
                        "confirming your direct public address and sending your login details by DM"
                    } else {
                        "opening a public tunnel and sending your login details by DM"
                    }
                } else {
                    "sending your login details by DM"
                }
            );
            ctx.begin_public(ui::busy(
                "manage",
                &ctx.data.config.brand,
                &format!("{}Preparing SSH access…", ui::emoji::icon_spaced("ssh")),
                &ssh_desc,
                if ctx.data.config.tunnels_enabled() && !direct {
                    "about 10\u{2013}35 seconds (longer the first time, while OpenSSH installs and the tunnel opens)"
                } else {
                    "about 10\u{2013}30 seconds (longer the first time, while OpenSSH installs)"
                },
            ))
            .await;
            // With tunnels enabled (direct public-IP mode or Pinggy
            // fallback): allocate/reuse the host→guest 22 forward and DM the
            // Termius-ready public address. Container IPs are unreachable
            // from outside, so they are only used when tunnels are disabled.
            // open_tunnel also syncs the guest root password.
            let body = if ctx.data.config.tunnels_enabled() {
                match crate::commands::access::open_tunnel(&ctx.data, &vps_row, 22).await {
                    Ok((endpoint, pw)) => dm::tunnel_dm_body(
                        &vps_row.name,
                        &endpoint.to_string(),
                        &endpoint.provider,
                        22,
                        pw.as_deref(),
                    ),
                    Err(e) => {
                        fail_notice(ctx, &vps_row.id, "SSH failed", &e, true).await;
                        return Ok(());
                    }
                }
            } else {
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
                format!(
                    "SSH for **{}**\n\n`{}`\nUser: `root`\nPassword: `{password}`\n\nPort forwards: `&ports {}`",
                    vps_row.name,
                    crate::access::ssh::ssh_block(&vps_row, port, "root"),
                    vps_row.name,
                )
            };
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
                        icons,
                    );
                    ctx.edit_public(card).await;
                }
                Ok(Some(token)) => {
                    let desc = format!(
                        "I could not DM you the connection details for **{}**, so I did not post the secret here.\n\nEnable **Direct messages from server members** in your privacy settings, then press **Retry DM**.",
                        vps_row.name
                    );
                    let mut rows =
                        vec![ui::components::manage_action_tools_row(&vps_row.id, icons)];
                    rows.push(ui::components::retry_dm_row(&token, icons));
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
                    ctx.edit_public(card).await;
                }
                Err(e) => fail_notice(ctx, &vps_row.id, "SSH failed", &e, true).await,
            }
        }
        "sshx" => {
            ctx.begin_public(ui::busy(
                "manage",
                &ctx.data.config.brand,
                &format!(
                    "{}Starting SSHX web terminal…",
                    ui::emoji::icon_spaced("sshx")
                ),
                &format!(
                    "Opening a live browser terminal in **{}**. The link is sent to your DMs only.",
                    vps_row.name
                ),
                "about 5\u{2013}15 seconds",
            ))
            .await;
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
                                icons,
                            );
                            ctx.edit_public(card).await;
                        }
                        Ok(Some(token)) => {
                            let desc = format!(
                                "I created an **sshx.io** terminal session for **{}** but could not DM you the link, so I did not post it here.\n\nEnable **Direct messages from server members**, then press **Retry DM**.",
                                vps_row.name
                            );
                            let mut rows =
                                vec![ui::components::manage_action_tools_row(&vps_row.id, icons)];
                            rows.push(ui::components::retry_dm_row(&token, icons));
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
                            ctx.edit_public(card).await;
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
            if !ctx.data.config.tunnels_enabled() {
                ctx.refuse("Tunnels are disabled in config.").await;
                return Ok(());
            }
            if ctx.data.config.needs_tunnel_client() && !crate::network::pinggy::available() {
                let desc = format!(
                    "The `ssh` tunnel client is not installed on this host, so no tunnel can start for **{}** yet.\n\nAn admin can install `openssh-client`; then press **Tunnel** again.",
                    vps_row.name
                );
                let card = action_notice(
                    &ctx.data,
                    &actor,
                    &vps_row,
                    ui::tokens::WARNING,
                    "Tunnel unavailable",
                    &desc,
                    icons,
                );
                ctx.respond_public(card).await;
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
            let direct = ctx.data.config.tunnel_mode() == "direct";
            let picker_desc = if direct {
                format!(
                    "Pick what to expose on **{}**. **SSH (port 22)** is for connecting from Termius at your server's direct public address; it is sent to your DMs only and never expires.",
                    vps_row.name
                )
            } else {
                format!(
                    "Pick what to expose on **{}** through Pinggy. **SSH (port 22)** is for connecting from Termius; the public address is sent to your DMs only.",
                    vps_row.name
                )
            };
            let card = ui::Card::new()
                .embed(|_e| {
                    ui::card::base_embed(
                        "Tunnel",
                        picker_desc,
                        ui::tokens::INFO,
                        "manage",
                        &ctx.data.config.brand,
                    )
                })
                .components(vec![
                    ui::components::manage_pinggy_select(&vps_row.id, &options),
                    ui::components::manage_back_row(&vps_row.id, icons),
                ]);
            ctx.respond_public(card).await;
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
                ctx.refuse("Tunnels are TCP only.").await;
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
            if !ctx.data.config.tunnels_enabled() {
                ctx.refuse("Tunnels are disabled in config.").await;
                return Ok(());
            }
            let direct = ctx.data.config.tunnel_mode() == "direct";
            let tunnel_estimate = if direct {
                "about 5\u{2013}15 seconds (first SSH setup can take longer)"
            } else if ctx.data.config.pinggy_proxy.is_some() {
                "usually 5\u{2013}20 seconds (retries automatically once if the network is slow)"
            } else {
                "about 5\u{2013}15 seconds"
            };
            let tunnel_desc = if port == 22 {
                if direct {
                    format!(
                        "Setting up SSH in **{}** (if needed), then confirming your direct public Termius address. It arrives by DM.",
                        vps_row.name
                    )
                } else {
                    format!(
                        "Setting up SSH in **{}** (if needed), forwarding it, then connecting to Pinggy to get your public Termius address. The address arrives by DM.",
                        vps_row.name
                    )
                }
            } else if direct {
                format!(
                    "Publishing port **{port}** of **{}** on this host's public address. It arrives by DM.",
                    vps_row.name
                )
            } else {
                format!(
                    "Connecting to Pinggy to publish port **{port}** of **{}**. The public address arrives by DM.",
                    vps_row.name
                )
            };
            let busy_title = if direct {
                &format!("{}Opening direct tunnel…", ui::emoji::icon_spaced("tunnel"))
            } else {
                &format!(
                    "{}Connecting Pinggy tunnel…",
                    ui::emoji::icon_spaced("tunnel")
                )
            };
            ctx.begin_public(ui::busy(
                "manage",
                &ctx.data.config.brand,
                busy_title,
                &tunnel_desc,
                tunnel_estimate,
            ))
            .await;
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
                        if direct {
                            "Direct SSH address — Termius"
                        } else {
                            "Pinggy tunnel — Termius SSH"
                        }
                    } else if direct {
                        "Direct tunnel"
                    } else {
                        "Pinggy tunnel"
                    };
                    match dm::dm_or_park(&ctx.serenity.http, &ctx.data, ctx.user(), title, &body)
                        .await
                    {
                        Ok(None) => {
                            let word = if direct { "address" } else { "tunnel" };
                            let desc = if port == 22 {
                                format!(
                                    "A public SSH {word} to **{}** is live. Paste the Termius host, port and login from your DMs. I never post the address here.",
                                    vps_row.name
                                )
                            } else {
                                format!(
                                    "A public {word} to port **{port}** on **{}** is live. The address was sent to your DMs only.",
                                    vps_row.name
                                )
                            };
                            let card = action_notice(
                                &ctx.data,
                                &actor,
                                &vps_row,
                                ui::tokens::SUCCESS,
                                if direct {
                                    "Tunnel live"
                                } else {
                                    "Pinggy tunnel live"
                                },
                                &desc,
                                icons,
                            );
                            ctx.edit_public(card).await;
                        }
                        Ok(Some(token)) => {
                            let desc = format!(
                                "A {} for **{}** is live, but I could not DM you the address, so I did not post it here.\n\nEnable **Direct messages from server members**, then press **Retry DM**.",
                                if direct { "direct address" } else { "Pinggy tunnel" },
                                vps_row.name
                            );
                            let mut rows =
                                vec![ui::components::manage_action_tools_row(&vps_row.id, icons)];
                            rows.push(ui::components::retry_dm_row(&token, icons));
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
                            ctx.edit_public(card).await;
                        }
                        Err(e) => {
                            fail_notice(ctx, &vps_row.id, "Tunnel failed", &e, true).await;
                        }
                    }
                }
                Err(e) => fail_notice(ctx, &vps_row.id, "Tunnel failed", &e, true).await,
            }
        }
        "ports" => {
            let ports = crate::network::ports::list_ports(ctx.data.db.pool(), &vps_row.id).await?;
            let desc = if ports.is_empty() {
                format!(
                    "No ports are mapped on **{}** yet.\n\nUse `&ports {}` to view or change port forwards.",
                    vps_row.name, vps_row.name
                )
            } else {
                let lines = ports
                    .iter()
                    .map(|p| format!("\u{2022} **{}/{}**", p.port, p.protocol))
                    .collect::<Vec<_>>()
                    .join("\n");
                format!(
                    "Mapped ports on **{}**:\n{lines}\n\nUse `&ports {}` for the full port manager.",
                    vps_row.name, vps_row.name
                )
            };
            let card = ui::Card::new()
                .embed(|_e| {
                    ui::card::base_embed(
                        format!("{}Ports", ui::emoji::icon_spaced("ports")),
                        desc.as_str(),
                        ui::tokens::INFO,
                        "manage",
                        &ctx.data.config.brand,
                    )
                })
                .components(vec![ui::components::manage_back_row(&vps_row.id, icons)]);
            ctx.respond_public(card).await;
        }
        "status" => {
            ctx.begin_public(ui::busy(
                "manage",
                &ctx.data.config.brand,
                &format!("{}Loading status…", ui::emoji::icon_spaced("status")),
                &format!("Fetching live metrics for **{}**.", vps_row.name),
                "a few seconds",
            ))
            .await;
            let (live, missing) = refreshed(&ctx.data, &vps_row).await;
            let ports = crate::network::ports::list_ports(ctx.data.db.pool(), &live.id)
                .await
                .map(|p| p.len())
                .unwrap_or(0);
            let expiry = match live.expires_at {
                Some(exp) => ui::tokens::countdown(exp, now()),
                None => "Never expires".into(),
            };
            let score = live.health_score();
            let label = ui::tokens::status_label(&live.status);
            let missing_note = if missing {
                format!("  {}missing in runtime", ui::emoji::icon_spaced("warning"))
            } else {
                String::new()
            };
            let mut desc = format!(
                "{sicon}**{label}**{missing_note}  \n\n\
                 {vicon}`{id}`  •  {oicon}<@{owner}>  •  Created <t:{created}:R>\n\
                 {sysicon}**{os}** (`{image}`)\n\
                 {ricon}**{specs}**\n\
                 {nicon}Node **{node}**  •  Runtime **{runtime}**\n\
                 {eicon}Expiry: {expiry}\n\
                 {picon}Open ports: **{ports}**\n\
                 {hicon}Health {bar}  •  **{score}/100** ({health})",
                sicon = ui::emoji::icon_spaced(ui::emoji::status_icon_key(&live.status)),
                label = label,
                missing_note = missing_note,
                vicon = ui::emoji::icon_spaced("vm"),
                id = live.id,
                oicon = ui::emoji::icon_spaced("owner"),
                owner = live.owner_id,
                created = live.created_at,
                sysicon = ui::emoji::icon_spaced("system"),
                os = live.os,
                image = live.image,
                ricon = ui::emoji::icon_spaced("resources"),
                specs = specs_line(&live),
                nicon = ui::emoji::icon_spaced("node"),
                node = live.node,
                runtime = live.runtime,
                eicon = ui::emoji::icon_spaced("expiry"),
                expiry = expiry,
                picon = ui::emoji::icon_spaced("ports"),
                ports = ports,
                hicon = ui::emoji::icon_spaced("health"),
                bar = ui::tokens::progress_bar(f64::from(score), 8),
                score = score,
                health = crate::vps::health::score_label(score),
            );
            if missing {
                desc.push_str(&format!(
                    "\n\n{}The runtime instance is missing. Press **Reinstall** to recreate it.",
                    ui::emoji::icon_spaced("warning")
                ));
            }
            let card = action_notice(
                &ctx.data,
                &actor,
                &live,
                ui::tokens::color_for_status(&live.status),
                &format!(
                    "{}VPS status  •  {}",
                    ui::emoji::icon_spaced("status"),
                    live.name
                ),
                &desc,
                icons,
            );
            ctx.edit_public(card).await;
        }
        "health" => {
            ctx.begin_public(ui::busy(
                "manage",
                &ctx.data.config.brand,
                &format!("{}Loading health…", ui::emoji::icon_spaced("health")),
                &format!("Checking **{}** and scoring its health.", vps_row.name),
                "a few seconds",
            ))
            .await;
            let (live, missing) = refreshed(&ctx.data, &vps_row).await;
            let score = live.health_score();
            let color = match score {
                80..=100 => ui::tokens::SUCCESS,
                60..=79 => ui::tokens::WARNING,
                _ => ui::tokens::ERROR,
            };
            let missing_note = if missing {
                format!("  {}missing in runtime", ui::emoji::icon_spaced("warning"))
            } else {
                String::new()
            };
            let desc = format!(
                "{hicon}**{score}/100**  —  {score_label}\n{bar}\n\n{usage}\n\n\
                 {iicon}**Next steps:** `&ai-vps {name}`  •  `&resource-check {name}`  •  `&diagnostics {name}` (admin)\n\n\
                 {sicon}**{status_label}**{missing_note}  •  {specs}",
                hicon = ui::emoji::icon_spaced("health"),
                score = score,
                score_label = crate::vps::health::score_label(score),
                bar = ui::tokens::progress_bar(f64::from(score), 15),
                usage = usage_bars(&live),
                iicon = ui::emoji::icon_spaced("info"),
                name = live.name,
                sicon = ui::emoji::icon_spaced(ui::emoji::status_icon_key(&live.status)),
                status_label = ui::tokens::status_label(&live.status),
                missing_note = missing_note,
                specs = specs_line(&live),
            );
            let card = action_notice(
                &ctx.data,
                &actor,
                &live,
                color,
                &format!(
                    "{}Health  •  {}",
                    ui::emoji::icon_spaced("health"),
                    live.name
                ),
                &desc,
                icons,
            );
            ctx.edit_public(card).await;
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
                    let mut embed = ui::card::base_embed(
                        format!("{} Confirm delete", ui::emoji::icon_spaced("delete")),
                        &desc,
                        ui::tokens::ERROR,
                        "manage",
                        &ctx.data.config.brand,
                    )
                    .field("Instance", format!("**{}**", vps_row.name), true)
                    .field("Owner", format!("<@{}>", vps_row.owner_id), true)
                    .field(
                        "Status",
                        format!(
                            "{}**{}**",
                            ui::emoji::icon_spaced(ui::emoji::status_icon_key(&vps_row.status)),
                            ui::tokens::status_label(&vps_row.status)
                        ),
                        true,
                    );
                    if let Some(url) = ui::branding::status_icon(&vps_row.status) {
                        embed = embed.thumbnail(url);
                    }
                    embed
                })
                .components(ui::components::manage_delete_confirm_rows(
                    &vps_row.id,
                    icons,
                ));
            ctx.respond_public(card).await;
        }
        "deletego" => {
            if !is_admin {
                ctx.refuse("Only bot admins can delete VPS from the manage panel.")
                    .await;
                return Ok(());
            }
            ctx.begin_public(ui::busy(
                "manage",
                &ctx.data.config.brand,
                &format!("{}Deleting…", ui::emoji::icon_spaced("delete")),
                &format!(
                    "Destroying **{}** and all of its data permanently.",
                    vps_row.name
                ),
                "about 5\u{2013}20 seconds",
            ))
            .await;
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
                    ctx.edit_public(card).await;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_vps() -> Vps {
        Vps {
            id: "vps-test1234".into(),
            name: "web-1".into(),
            owner_id: 42,
            guild_id: None,
            node: "local".into(),
            runtime: "incus".into(),
            image: "images:debian/12".into(),
            os: "Debian 12".into(),
            status: "running".into(),
            cpu: 2,
            memory_mb: 8192,
            disk_gb: 50,
            ip: None,
            port: None,
            meta: "{}".into(),
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            expires_at: None,
            suspended: false,
            source: "free".into(),
            cpu_pct: 10.0,
            mem_pct: 25.0,
            disk_pct: 40.0,
        }
    }

    #[test]
    fn ram_and_specs_formatting() {
        assert_eq!(format_ram(8192), "8 GiB");
        assert_eq!(format_ram(1536), "1536 MiB");
        assert_eq!(format_ram(512), "512 MiB");
        assert!(specs_line(&sample_vps()).contains("2 vCPU"));
        assert!(specs_line(&sample_vps()).contains("8 GiB RAM"));
        assert!(usage_bars(&sample_vps()).contains("CPU"));
    }

    #[tokio::test]
    async fn panel_card_shows_premium_details_without_ip() {
        // panel_card only needs the brand from Data; build a minimal one.
        std::env::set_var("DISCORD_TOKEN", "test-token-1234567890");
        let cfg = std::sync::Arc::new(crate::config::Config::from_env().unwrap());
        let data = Data {
            config: cfg,
            db: crate::db::Db::connect_in_memory().await.unwrap(),
            runtimes: std::sync::Arc::new(crate::runtime::RuntimeRegistry::new()),
            redactor: std::sync::Arc::new(crate::security::redaction::Redactor::new()),
            started_at: chrono::Utc::now(),
            prefixes: std::sync::Arc::new(parking_lot::RwLock::new(
                std::collections::HashMap::new(),
            )),
            card_authors: std::sync::Arc::new(dashmap::DashMap::new()),
        };
        let owner = actor(42, Role::VpsUser);
        let card = panel_card(&data, &owner, &sample_vps(), false, ui::Icons::none());
        let msg = card.clone().into_message();
        let json = serde_json::to_string(&msg).unwrap_or_default();
        assert!(json.contains("web-1"));
        assert!(json.contains("Running"));
        assert!(json.contains("Resources"));
        assert!(json.contains("Live usage"));
        assert!(json.contains("Health"));
        // Buttons are present with their custom ids and plain-text labels; the
        // icon itself lives in the button `emoji` field (application emoji).
        assert!(json.contains("aur:manage:start:vps-test1234"));
        assert!(json.contains("aur:manage:ssh:vps-test1234"));
        assert!(json.contains("\"label\":\"Start\""));
        assert!(json.contains("\"label\":\"SSH\""));
    }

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

    #[tokio::test]
    async fn manage_picker_lists_and_resolves_owners_vps_by_snowflake() {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        const DAMAN: u64 = 1123478598611902485;
        const OTHER: u64 = 1482046005649084628;
        let make = |id: &str, name: &str, owner_id: u64| {
            let mut v = sample_vps();
            v.id = id.into();
            v.name = name.into();
            v.owner_id = owner_id;
            v
        };
        for v in [
            make("vps-4493d3ed", "daman-jot-vps", DAMAN),
            make("vps-db3b8f39", "daman-jot-vps-2", DAMAN),
            make("vps-d8a3dd53", "preeti-05-vps", OTHER),
        ] {
            repo::insert(db.pool(), &v).await.unwrap();
        }
        let mine = repo::list_by_owner(db.pool(), DAMAN).await.unwrap();
        assert_eq!(mine.len(), 2);
        assert_eq!(mine[0].name, "daman-jot-vps");
        assert_eq!(mine[1].name, "daman-jot-vps-2");
        assert!(mine.iter().all(|v| v.owner_id == DAMAN));

        // Picker option value is the VPS id, and selecting it resolves the row.
        let options: Vec<(String, String, String)> = mine
            .iter()
            .map(|v| (v.id.clone(), v.name.clone(), v.status.clone()))
            .collect();
        let json = serde_json::to_string(&ui::components::manage_pick_select(&options))
            .unwrap_or_default();
        assert!(json.contains("vps-4493d3ed"));
        assert!(json.contains("vps-db3b8f39"));
        assert!(!json.contains("vps-d8a3dd53"));

        let daman_user = actor(DAMAN, Role::VpsUser);
        for id in ["vps-4493d3ed", "vps-db3b8f39"] {
            let row = repo::get(db.pool(), id)
                .await
                .unwrap()
                .expect("selected row");
            assert_eq!(row.owner_id, DAMAN);
            assert!(can_manage(&daman_user, row.owner_id));
            assert!(!can_manage(&actor(OTHER, Role::VpsUser), row.owner_id));
        }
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
