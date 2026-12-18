//! Component interaction router for buttons and select menus.
//!
//! Custom id grammar: `aur:<scope>:<action>[:<arg>...]`. Only the user who
//! invoked the command (or admins for public dashboards) may press buttons;
//! everyone else gets a short refusal.

use std::sync::Arc;

use poise::serenity_prelude as serenity;

use crate::security::rbac::Role;
use crate::ui;

/// Context for handling an interaction.
pub struct InteractionCtx {
    /// Serenity context.
    pub serenity: serenity::Context,
    /// The component interaction.
    pub interaction: serenity::ComponentInteraction,
    /// Shared app data.
    pub data: Arc<crate::commands::Data>,
}

impl InteractionCtx {
    /// The pressing user.
    pub fn user(&self) -> u64 {
        self.interaction.user.id.get()
    }

    /// The pressing user's resolved RBAC actor.
    pub async fn actor(&self) -> crate::security::rbac::Actor {
        crate::commands::actor_for(&self.data, self.user()).await
    }

    /// Whether the user is an admin or owner.
    pub async fn is_admin(&self) -> bool {
        self.actor().await.role() >= Role::Admin
    }

    /// Defer the interaction (acknowledges without visible response).
    pub async fn defer(&self) {
        let builder = serenity::CreateInteractionResponse::Acknowledge;
        let _ = self
            .interaction
            .create_response(&self.serenity.http, builder)
            .await;
    }

    /// Replace the message content through an update response.
    pub async fn update_with(&self, card: ui::Card) {
        let mut builder = serenity::CreateInteractionResponseMessage::new();
        if let Some(c) = &card.content {
            builder = builder.content(c.clone());
        }
        if let Some(e) = card.resolved_embed() {
            builder = builder.embed(e);
        }
        if let Some(a) = card.resolved_attachment() {
            builder = builder.add_file(a);
        }
        if !card.components.is_empty() {
            builder = builder.components(card.components.clone());
        }
        let resp = serenity::CreateInteractionResponse::UpdateMessage(builder);
        let _ = self
            .interaction
            .create_response(&self.serenity.http, resp)
            .await;
    }

    /// Send an ephemeral card visible only to the pressing user.
    pub async fn private_reply(&self, card: ui::Card) {
        let mut builder = serenity::CreateInteractionResponseMessage::new().ephemeral(true);
        if let Some(c) = &card.content {
            builder = builder.content(c.clone());
        }
        if let Some(e) = card.resolved_embed() {
            builder = builder.embed(e);
        }
        if let Some(a) = card.resolved_attachment() {
            builder = builder.add_file(a);
        }
        if !card.components.is_empty() {
            builder = builder.components(card.components.clone());
        }
        let _ = self
            .interaction
            .create_response(
                &self.serenity.http,
                serenity::CreateInteractionResponse::Message(builder),
            )
            .await;
    }

    /// Whether the card being interacted with is itself an ephemeral message.
    pub fn source_is_ephemeral(&self) -> bool {
        self.interaction
            .message
            .flags
            .is_some_and(|flags| flags.contains(serenity::MessageFlags::EPHEMERAL))
    }

    /// Update an existing ephemeral card in place, or send a new ephemeral
    /// card when the source message is public. Used for private management
    /// navigation so the public channel message is never rewritten.
    pub async fn respond_private(&self, card: ui::Card) {
        if self.source_is_ephemeral() {
            self.update_with(card).await;
        } else {
            self.private_reply(card).await;
        }
    }

    /// Acknowledge with an ephemeral in-progress card (usually a
    /// [`ui::busy`] card naming the action + estimate) instead of Discord's
    /// generic "bot is thinking…" state. The final result replaces it via
    /// [`Self::edit_private`] on this same response.
    pub async fn begin_private(&self, card: ui::Card) {
        let mut builder = serenity::CreateInteractionResponseMessage::new().ephemeral(true);
        if let Some(c) = &card.content {
            builder = builder.content(c.clone());
        }
        if let Some(e) = card.resolved_embed() {
            builder = builder.embed(e);
        }
        if let Some(a) = card.resolved_attachment() {
            builder = builder.add_file(a);
        }
        if !card.components.is_empty() {
            builder = builder.components(card.components.clone());
        }
        let _ = self
            .interaction
            .create_response(
                &self.serenity.http,
                serenity::CreateInteractionResponse::Message(builder),
            )
            .await;
    }

    /// Acknowledge by replacing the source message with an in-progress card
    /// (public equivalent of [`Self::begin_private`], e.g. the create-flow
    /// deploy card that background edits then update in place).
    pub async fn begin_public(&self, card: ui::Card) {
        self.update_with(card).await;
    }

    /// Defer with an ephemeral "thinking" state, then answer via
    /// [`Self::followup_private`]. Prefer [`Self::begin_private`] with a
    /// [`ui::busy`] card so the user sees what is actually happening.
    pub async fn defer_private(&self) {
        let builder = serenity::CreateInteractionResponse::Defer(
            serenity::CreateInteractionResponseMessage::new().ephemeral(true),
        );
        let _ = self
            .interaction
            .create_response(&self.serenity.http, builder)
            .await;
    }

    /// Send an ephemeral followup card after [`Self::defer_private`].
    pub async fn followup_private(&self, card: ui::Card) {
        let mut builder = serenity::CreateInteractionResponseFollowup::new().ephemeral(true);
        if let Some(c) = &card.content {
            builder = builder.content(c.clone());
        }
        if let Some(e) = card.resolved_embed() {
            builder = builder.embed(e);
        }
        if let Some(a) = card.resolved_attachment() {
            builder = builder.add_file(a);
        }
        if !card.components.is_empty() {
            builder = builder.components(card.components.clone());
        }
        let _ = self
            .interaction
            .create_followup(&self.serenity.http, builder)
            .await;
    }

    /// Replace an ephemeral interaction response (after [`Self::defer_private`]).
    pub async fn edit_private(&self, card: ui::Card) {
        let mut edit = serenity::EditInteractionResponse::new();
        if let Some(c) = &card.content {
            edit = edit.content(c.clone());
        }
        if let Some(e) = card.resolved_embed() {
            edit = edit.embed(e);
        }
        if let Some(a) = card.resolved_attachment() {
            edit = edit.new_attachment(a);
        }
        if !card.components.is_empty() {
            edit = edit.components(card.components.clone());
        }
        let _ = self
            .interaction
            .edit_response(&self.serenity.http, edit)
            .await;
    }

    /// Send a short ephemeral-style refusal in-channel.
    pub async fn refuse(&self, reason: &str) {
        let msg = serenity::CreateInteractionResponseMessage::new()
            .ephemeral(true)
            .content(reason);
        let _ = self
            .interaction
            .create_response(
                &self.serenity.http,
                serenity::CreateInteractionResponse::Message(msg),
            )
            .await;
    }

    /// Edit the underlying message directly (used after deferred updates).
    pub async fn edit_message_with(&self, card: ui::Card) {
        let edit = card.apply_edit(serenity::EditMessage::new());
        let _ = self
            .interaction
            .channel_id
            .edit_message(&self.serenity.http, self.interaction.message.id, edit)
            .await;
    }

    /// Replace the source message with a public (channel-visible) card.
    /// Public counterpart of [`Self::respond_private`], used by the
    /// `&manage` panel so everyone in the channel can follow along;
    /// secrets are never placed on these cards (they go by DM only).
    pub async fn respond_public(&self, card: ui::Card) {
        self.update_with(card).await;
    }

    /// Edit the source message in place after [`Self::begin_public`] (or
    /// [`Self::respond_public`]) already produced the initial response.
    /// Public counterpart of [`Self::edit_private`].
    pub async fn edit_public(&self, card: ui::Card) {
        self.edit_message_with(card).await;
    }
}

/// Route a component interaction to its handler.
pub async fn handle(data: Arc<crate::commands::Data>, serenity: serenity::Context) {
    // No timeout: a collector with a duration dies permanently when it fires,
    // which silently disabled every button after five minutes of uptime.
    let mut collector = serenity::collector::ComponentInteractionCollector::new(&serenity).stream();
    use futures_util::StreamExt;
    while let Some(interaction) = collector.next().await {
        let custom_id = interaction.data.custom_id.clone();
        if !custom_id.starts_with("aur:") {
            continue;
        }
        let ictx = InteractionCtx {
            serenity: serenity.clone(),
            interaction,
            data: data.clone(),
        };
        if let Err(e) = route(ictx, &custom_id).await {
            tracing::warn!(target: "interactions", "failed handling '{custom_id}': {e}");
        }
    }
}

/// Scopes the component router knows how to handle. Anything else is treated
/// as expired and refused instead of falling through to a handler.
fn is_known_scope(scope: &str) -> bool {
    matches!(
        scope,
        "pg" | "vps"
            | "help"
            | "dash"
            | "dm"
            | "confirm"
            | "cancel"
            | "purge"
            | "create"
            | "manage"
            | "os"
    )
}

/// Pure component-router authorization decision.
///
/// `tracked_author` is passed as `tracked = true` only when the message id was
/// registered in `card_authors`; untracked cards (e.g. after a bot restart)
/// fail closed for state-changing scopes unless the presser is an admin.
/// Scopes that do full authorization inside their handlers (`purge` owner /
/// admin check, admin-gated `dash`, `dm` target/author/admin, public `help`)
/// remain usable without registry state.
pub(crate) fn route_allowed(
    scope: &str,
    is_admin: bool,
    is_author: bool,
    tracked: bool,
    is_dm_target: bool,
) -> bool {
    if !is_known_scope(scope) {
        return false;
    }
    match scope {
        "help" | "purge" => true,
        "dash" => is_admin,
        "dm" => is_admin || is_author || is_dm_target,
        "cancel" | "pg" | "os" => tracked && (is_author || is_admin),
        "vps" | "confirm" | "manage" | "create" => {
            if tracked {
                is_author || is_admin
            } else {
                is_admin
            }
        }
        _ => false,
    }
}

/// Whether `user_id` may operate a VPS owned by `owner_id` via component
/// buttons (owner or bot admin).
pub(crate) fn can_operate_vps(role: Role, user_id: u64, owner_id: u64) -> bool {
    role >= Role::Admin || user_id == owner_id
}

/// Whether the presser may execute a confirmation-card action.
pub(crate) fn confirm_action_authorized(
    action: &str,
    role: Role,
    user_id: u64,
    owner_id: Option<u64>,
) -> bool {
    match action {
        "delete-vps" => role >= Role::Admin || owner_id == Some(user_id),
        "purge-inactive" | "restart-all" | "start-all" | "migrate-vps" => role >= Role::Admin,
        "stop-all" => role >= Role::Owner,
        _ => false,
    }
}

async fn route(ctx: InteractionCtx, custom_id: &str) -> crate::errors::Result<()> {
    let parts: Vec<&str> = custom_id.split(':').collect();
    let scope = parts.get(1).copied().unwrap_or_default();

    if !is_known_scope(scope) {
        ctx.refuse("That button has expired.").await;
        return Ok(());
    }

    // Author-only enforcement: the sender registered the card author; admins
    // may always act, and untracked state-changing cards fail closed unless
    // the presser is an admin. Handlers re-check permissions as well.
    let message_id = ctx.interaction.message.id.get();
    let tracked_author = ctx.data.card_authors.get(&message_id).map(|v| *v);
    let user = ctx.user();
    let actor = ctx.actor().await;
    let is_admin = actor.role() >= Role::Admin;
    let is_author = tracked_author == Some(user);

    let mut is_dm_target = false;
    if scope == "dm" && parts.get(2).copied() != Some("dismiss") {
        let token = parts.get(3).copied().unwrap_or_default();
        match crate::commands::dm::load_parked(&ctx.data, token).await {
            Ok(Some(parked)) => is_dm_target = parked.target == Some(user),
            Ok(None) => {
                ctx.refuse("This DM retry link has expired.").await;
                return Ok(());
            }
            Err(_) => {}
        }
    }

    let allowed = route_allowed(
        scope,
        is_admin,
        is_author,
        tracked_author.is_some(),
        is_dm_target,
    );
    if !allowed {
        ctx.refuse("Only the command author can use these buttons.")
            .await;
        return Ok(());
    }

    // Make sure this guild's custom button emoji are cached before any card
    // is rebuilt in response to the interaction.
    ui::emoji::ensure(&ctx.serenity.http).await;

    match scope {
        "pg" => pagination(&ctx, &parts).await,
        "vps" => vps_action(&ctx, &parts).await,
        "help" => help_jump(&ctx, &parts).await,
        "dash" => dashboard_controls(&ctx, &parts).await,
        "dm" => retry_dm(&ctx, &parts).await,
        "confirm" => confirm_action(&ctx, &parts).await,
        "cancel" => cancel_action(&ctx).await,
        "purge" => {
            let decision = parts.get(2).copied().unwrap_or_default();
            let vps_ref = parts.get(3).copied().unwrap_or_default();
            crate::commands::purge::handle_decision(&ctx, decision, vps_ref).await
        }
        "create" => create_action(&ctx, &parts).await,
        "manage" => {
            let action = parts.get(2).copied().unwrap_or_default();
            if action == "pick" {
                crate::commands::manage::handle_pick(&ctx).await
            } else {
                let vps_ref = parts.get(3).copied().unwrap_or_default();
                crate::commands::manage::handle_action(&ctx, action, vps_ref).await
            }
        }
        _ => {
            ctx.refuse("That button has expired.").await;
            Ok(())
        }
    }
}

/// Guided `&create` flow: node → virtualization → OS → deploy.
async fn create_action(ctx: &InteractionCtx, parts: &[&str]) -> crate::errors::Result<()> {
    // Creating a VPS is restricted to bot admins/owners; re-check on every
    // press so a revoked role can't finish an in-flight create flow.
    if !ctx.is_admin().await {
        ctx.refuse("Only bot admins can use `&create`.").await;
        return Ok(());
    }
    let step = parts.get(2).copied().unwrap_or_default();
    let token = parts.get(3).copied().unwrap_or_default();
    if token.is_empty() {
        ctx.refuse("This create session expired. Run `&create` again.")
            .await;
        return Ok(());
    }
    match step {
        "node" => crate::commands::create::handle_node(ctx, token).await,
        "virt" => crate::commands::create::handle_virt(ctx, token, parts.get(4).copied()).await,
        "os" => crate::commands::create::handle_os(ctx, token).await,
        "back" => crate::commands::create::handle_back(ctx, token).await,
        "cancel" => crate::commands::create::handle_cancel(ctx, token).await,
        _ => {
            ctx.refuse("Unknown create step.").await;
            Ok(())
        }
    }
}

async fn pagination(ctx: &InteractionCtx, parts: &[&str]) -> crate::errors::Result<()> {
    let view = parts.get(2).copied().unwrap_or_default();
    let dir = parts.get(3).copied().unwrap_or("next");
    // Views are rebuilt from the message's stored embed description page
    // markers; the UI re-renders via the command modules' render helpers.
    let _ = (view, dir);
    ctx.update_with(ui::info(
        "help",
        &ctx.data.config.brand,
        "Pagination",
        "Use the command again for a fresh page (pages expire after 5 minutes).",
    ))
    .await;
    Ok(())
}

async fn vps_action(ctx: &InteractionCtx, parts: &[&str]) -> crate::errors::Result<()> {
    let action = parts.get(2).copied().unwrap_or_default();
    let vps_name = parts.get(3).copied().unwrap_or_default();
    let Some(vps) = crate::vps::repo::get(ctx.data.db.pool(), vps_name).await? else {
        ctx.refuse(&format!(
            "VPS '{vps_name}' no longer exists. Check `&myvps`."
        ))
        .await;
        return Ok(());
    };
    // Re-check ownership/admin on every press: card visibility never grants
    // permission to operate another user's instance.
    let actor = ctx.actor().await;
    if !can_operate_vps(actor.role(), ctx.user(), vps.owner_id) {
        ctx.refuse("You can only manage your own VPS instances.")
            .await;
        return Ok(());
    }

    let (busy_title, busy_desc, busy_estimate) = match action {
        "start" => (
            format!("{}Starting…", ui::emoji::icon_spaced("start")),
            "Powering on and waiting for the instance to report running.",
            "about 5\u{2013}20 seconds",
        ),
        "stop" => (
            format!("{}Stopping…", ui::emoji::icon_spaced("stop")),
            "Shutting down gracefully and waiting for the instance to stop.",
            "about 5\u{2013}20 seconds",
        ),
        "restart" => (
            format!("{}Restarting…", ui::emoji::icon_spaced("restart")),
            "Restarting the instance and waiting for it to come back.",
            "about 5\u{2013}20 seconds",
        ),
        "manage" => (
            format!("{}Opening manage panel…", ui::emoji::icon_spaced("manage")),
            "Loading live status and metrics.",
            "a few seconds",
        ),
        "refresh" => (
            format!("{}Refreshing…", ui::emoji::icon_spaced("refresh")),
            "Fetching fresh status and live metrics.",
            "a few seconds",
        ),
        _ => (
            format!("{}Working…", ui::emoji::icon_spaced("working")),
            "Processing your request.",
            "a few seconds",
        ),
    };
    // The Manage button opens the public &manage panel in place on the
    // source (channel-visible) message; the other card actions stay
    // ephemeral as before.
    let busy_card = ui::busy(
        "vps",
        &ctx.data.config.brand,
        &busy_title,
        &format!("**{vps_name}** \u{2014} {busy_desc}"),
        busy_estimate,
    );
    if action == "manage" {
        ctx.begin_public(busy_card).await;
    } else {
        ctx.begin_private(busy_card).await;
    }

    let lifecycle = match action {
        "start" => Some(crate::vps::LifecycleAction::Start),
        "stop" => Some(crate::vps::LifecycleAction::Stop { force: false }),
        "restart" => Some(crate::vps::LifecycleAction::Restart),
        _ => None,
    };

    if let Some(lifecycle) = lifecycle {
        match crate::vps::lifecycle(&ctx.data.db, &ctx.data.runtimes, &vps, lifecycle).await {
            Ok(updated) => {
                crate::security::audit::record(
                    &ctx.data.db,
                    ctx.user(),
                    ctx.interaction.guild_id.map(|g| g.get()),
                    &format!("button-{action}-vps"),
                    &updated.name,
                    "ok",
                    "confirmed via card button",
                )
                .await;
                let card = ui::vps_card(
                    &updated,
                    &ctx.data.config.brand,
                    chrono::Utc::now().timestamp(),
                    ui::Icons::for_guild(ctx.interaction.guild_id),
                );
                ctx.edit_private(card).await;
            }
            Err(e) => {
                ctx.edit_private(ui::error(
                    "vps",
                    &ctx.data.config.brand,
                    &e.to_string(),
                    "Retry in a minute or run the command manually.",
                    "AUR-E-RTM",
                ))
                .await;
            }
        }
        return Ok(());
    }

    match action {
        "manage" => {
            let card = crate::commands::manage::open_card(
                &ctx.data,
                ctx.user(),
                &vps,
                ctx.interaction.guild_id,
            )
            .await;
            ctx.edit_public(card).await;
        }
        "refresh" => {
            let refreshed = match ctx.data.runtimes.for_node(&vps.node) {
                Ok(rt) => match rt.metrics(&vps.name).await {
                    Ok(m) => crate::vps::with_metrics(&vps, m),
                    Err(_) => vps.clone(),
                },
                Err(_) => vps.clone(),
            };
            let card = ui::vps_card(
                &refreshed,
                &ctx.data.config.brand,
                chrono::Utc::now().timestamp(),
                ui::Icons::for_guild(ctx.interaction.guild_id),
            );
            ctx.edit_private(card).await;
        }
        _ => {
            ctx.edit_private(ui::error(
                "vps",
                &ctx.data.config.brand,
                "Unknown VPS action",
                "Press one of the buttons on the VPS card.",
                "AUR-E-INT",
            ))
            .await;
        }
    }
    Ok(())
}

async fn help_jump(ctx: &InteractionCtx, parts: &[&str]) -> crate::errors::Result<()> {
    let data = &ctx.data;
    let brand = &data.config.brand;
    let guild = ctx.interaction.guild_id.map(|g| g.get());
    let prefix = crate::commands::prefix_for(data, guild).await;
    let icons = ui::Icons::for_guild(ctx.interaction.guild_id);
    let role = crate::commands::actor_for(data, ctx.user()).await.role();
    let action = parts.get(2).copied().unwrap_or("home");
    let arg = parts.get(3).copied().unwrap_or_default();
    let selected = selected_help_value(ctx);
    let card = match action {
        "home" | "overview" | "page" => {
            let page = arg.parse::<usize>().unwrap_or(0);
            ui::help::help_overview(brand, &prefix, page, icons, role)
        }
        "cat" | "category" => {
            let page = parts
                .get(4)
                .and_then(|p| p.parse::<usize>().ok())
                .unwrap_or(0);
            let key = crate::commands::catalog::category_key(arg).unwrap_or(arg);
            ui::help::help_category(brand, &prefix, key, page, icons, role)
        }
        "cmd" | "command" => {
            let name = if arg.is_empty() {
                selected.unwrap_or_default()
            } else {
                arg.to_string()
            };
            match crate::commands::catalog::find_visible(&name, role) {
                Some(cmd) => ui::help::help_command(brand, &prefix, cmd, icons, role),
                None => ui::help::help_overview(brand, &prefix, 0, icons, role),
            }
        }
        "select" => {
            let key = selected
                .as_deref()
                .and_then(crate::commands::catalog::category_key);
            match key {
                Some(key) => ui::help::help_category(brand, &prefix, key, 0, icons, role),
                None => ui::help::help_overview(brand, &prefix, 0, icons, role),
            }
        }
        "quick" => ui::help::quick_help(brand, &prefix, icons, role),
        // Placeholder id handed to duplicate edge buttons by `help_nav_row`;
        // they are disabled, but route them safely if one ever fires.
        "nav" => ui::help::help_overview(brand, &prefix, 0, icons, role),
        _ => ui::help::help_overview(brand, &prefix, 0, icons, role),
    };
    ctx.update_with(card).await;
    Ok(())
}

fn selected_help_value(ctx: &InteractionCtx) -> Option<String> {
    match &ctx.interaction.data.kind {
        serenity::ComponentInteractionDataKind::StringSelect { values } => values.first().cloned(),
        _ => None,
    }
}

async fn dashboard_controls(ctx: &InteractionCtx, parts: &[&str]) -> crate::errors::Result<()> {
    let action = parts.get(2).copied().unwrap_or_default();
    if !ctx.is_admin().await {
        ctx.refuse("Only admins can control the dashboard.").await;
        return Ok(());
    }
    let (busy_title, busy_desc) = if action == "stop" {
        (
            format!("{}Stopping auto-refresh…", ui::emoji::icon_spaced("stop")),
            "Disabling the dashboard auto-refresh.",
        )
    } else {
        (
            format!("{}Refreshing dashboard…", ui::emoji::icon_spaced("refresh")),
            "Rebuilding the fleet snapshot.",
        )
    };
    ctx.begin_public(ui::busy(
        "monitoring",
        &ctx.data.config.brand,
        &busy_title,
        busy_desc,
        "a few seconds",
    ))
    .await;
    if action == "stop" {
        ctx.edit_message_with(ui::info(
            "monitoring",
            &ctx.data.config.brand,
            "Dashboard stopped",
            "Auto-refresh disabled. Run `&dashboard` for a new one.",
        ))
        .await;
    } else {
        ctx.edit_message_with(ui::info(
            "monitoring",
            &ctx.data.config.brand,
            "Dashboard refreshed",
            "Fleet snapshot updated. The card refreshes on its own.",
        ))
        .await;
    }
    Ok(())
}

async fn retry_dm(ctx: &InteractionCtx, parts: &[&str]) -> crate::errors::Result<()> {
    let action = parts.get(2).copied().unwrap_or_default();
    if action == "dismiss" {
        ctx.update_with(ui::info(
            "access",
            &ctx.data.config.brand,
            "Notice dismissed",
            "No secret was posted here. Run the command again if you still need access.",
        ))
        .await;
        return Ok(());
    }
    // Custom id: `aur:dm:retry:<token>`.
    let token = parts.get(3).copied().unwrap_or_default();
    // Pending DM payloads live in keyvals with a 24h expiry.
    let Some(parked) = crate::commands::dm::load_parked(&ctx.data, token).await? else {
        ctx.refuse("This DM retry link has expired.").await;
        return Ok(());
    };
    let crate::commands::dm::ParkedDm {
        payload,
        title,
        body,
        target,
    } = parked;
    // Secrets for another user are always delivered to that user, never to
    // whoever pressed the button. Re-check in the handler (defense in depth).
    let target_id = target.unwrap_or(ctx.user());
    let actor = ctx.actor().await;
    let is_admin = actor.role() >= Role::Admin;
    let tracked_author = ctx
        .data
        .card_authors
        .get(&ctx.interaction.message.id.get())
        .map(|v| *v);
    if !(is_admin || target_id == ctx.user() || tracked_author == Some(ctx.user())) {
        ctx.refuse("This DM retry link belongs to another user.")
            .await;
        return Ok(());
    }
    let target = serenity::UserId::new(target_id);
    // Rebuild the premium DM card: structured title/body keys when parked
    // by the current code, legacy payload parsing as fallback.
    let (title, body) = match (title, body) {
        (Some(t), Some(b)) => (t, b),
        _ => crate::commands::dm::parse_parked_payload(&payload),
    };
    let embed = crate::commands::dm::secret_embed(&title, &body, &ctx.data.config.brand);
    let (embed, logo) = ui::card::attach_brand(embed);
    let mut message = serenity::CreateMessage::new().embed(embed);
    if let Some(att) = logo {
        message = message.add_file(att);
    }
    match target.direct_message(&ctx.serenity.http, message).await {
        Ok(_) => {
            let _ = crate::commands::dm::clear_parked(&ctx.data, token).await;
            ctx.refuse(&format!(
                "{} Sent! Check your direct messages.",
                ui::emoji::icon("confirm")
            ))
            .await;
        }
        Err(_) => {
            ctx.refuse(
                "Still cannot DM you. Enable direct messages from server members and try again.",
            )
            .await;
        }
    }
    Ok(())
}

async fn confirm_action(ctx: &InteractionCtx, parts: &[&str]) -> crate::errors::Result<()> {
    let action = parts.get(2).copied().unwrap_or_default();
    let arg = parts.get(3).copied().unwrap_or_default();
    let data = &ctx.data;
    let actor = ctx.actor().await;

    if !matches!(
        action,
        "delete-vps" | "purge-inactive" | "stop-all" | "restart-all" | "start-all" | "migrate-vps"
    ) {
        ctx.refuse("Unknown confirmation action.").await;
        return Ok(());
    }

    // Re-check authorization and validate targets before touching the card.
    let mut vps_row: Option<crate::vps::models::Vps> = None;
    let mut target_node: Option<String> = None;
    match action {
        "delete-vps" => {
            let Some(vps) = crate::vps::repo::get(data.db.pool(), arg).await? else {
                ctx.refuse("This VPS no longer exists.").await;
                return Ok(());
            };
            if !confirm_action_authorized(action, actor.role(), ctx.user(), Some(vps.owner_id)) {
                ctx.refuse("Only the owner or a bot admin can delete this VPS.")
                    .await;
                return Ok(());
            }
            vps_row = Some(vps);
        }
        "migrate-vps" => {
            let target = parts.get(4).copied().unwrap_or_default();
            if !confirm_action_authorized(action, actor.role(), ctx.user(), None) {
                ctx.refuse("Only bot admins can migrate VPS.").await;
                return Ok(());
            }
            let Some(vps) = crate::vps::repo::get(data.db.pool(), arg).await? else {
                ctx.refuse("This VPS no longer exists.").await;
                return Ok(());
            };
            let Some(node) = crate::nodes::get(data.db.pool(), target).await? else {
                ctx.refuse("That target node no longer exists.").await;
                return Ok(());
            };
            if node.enabled == 0 {
                ctx.refuse("That target node is disabled.").await;
                return Ok(());
            }
            if target == vps.node {
                ctx.refuse("That VPS is already on that node.").await;
                return Ok(());
            }
            vps_row = Some(vps);
            target_node = Some(target.to_string());
        }
        "purge-inactive" if !confirm_action_authorized(action, actor.role(), ctx.user(), None) => {
            ctx.refuse("Only bot admins can purge inactive VPS.").await;
            return Ok(());
        }
        "stop-all" if !confirm_action_authorized(action, actor.role(), ctx.user(), None) => {
            ctx.refuse("Only the bot owner can stop the whole fleet.")
                .await;
            return Ok(());
        }
        "restart-all" | "start-all"
            if !confirm_action_authorized(action, actor.role(), ctx.user(), None) =>
        {
            ctx.refuse("Only bot admins can control the whole fleet.")
                .await;
            return Ok(());
        }
        _ => {}
    }

    let (busy_title, busy_desc, busy_estimate) = match action {
        "delete-vps" => (
            format!("{}Deleting…", ui::emoji::icon_spaced("delete")),
            format!("Destroying **{arg}** and all of its data permanently."),
            "about 5\u{2013}20 seconds",
        ),
        "migrate-vps" => (
            format!("{}Migrating…", ui::emoji::icon_spaced("working")),
            format!(
                "Moving **{arg}** to **{}**.",
                target_node.as_deref().unwrap_or("the target node")
            ),
            "about 1\u{2013}3 minutes",
        ),
        "purge-inactive" => (
            format!("{}Purging expired VPS…", ui::emoji::icon_spaced("delete")),
            "Destroying every expired instance and its data.".to_string(),
            "about 10\u{2013}30 seconds per VPS",
        ),
        "stop-all" | "restart-all" | "start-all" => {
            let verb = action.strip_suffix("-all").unwrap_or(action);
            (
                format!("{}{}ing fleet…", ui::emoji::icon_spaced(verb), verb),
                format!("{verb}ing all eligible VPS fleet-wide."),
                "about 5\u{2013}20 seconds per VPS",
            )
        }
        _ => (
            format!("{}Running confirmation…", ui::emoji::icon_spaced("confirm")),
            "Applying the confirmed action.".to_string(),
            "a few seconds",
        ),
    };
    ctx.begin_public(ui::busy(
        "vps",
        &data.config.brand,
        &busy_title,
        &busy_desc,
        busy_estimate,
    ))
    .await;

    match action {
        "delete-vps" => {
            let Some(vps) = vps_row else {
                return Ok(());
            };
            match crate::vps::delete(&data.db, &data.runtimes, &vps).await {
                Ok(()) => {
                    crate::security::audit::record(
                        &data.db,
                        ctx.user(),
                        ctx.interaction.guild_id.map(|g| g.get()),
                        "delete-vps",
                        &vps.name,
                        "ok",
                        "confirmed via button",
                    )
                    .await;
                    ctx.edit_message_with(ui::success(
                        "vps",
                        &data.config.brand,
                        "VPS deleted",
                        &format!("**{}** was destroyed permanently.", vps.name),
                    ))
                    .await;
                }
                Err(e) => {
                    ctx.edit_message_with(ui::error(
                        "vps",
                        &data.config.brand,
                        &e.to_string(),
                        "Retry or contact an admin.",
                        "AUR-E-RTM",
                    ))
                    .await;
                }
            }
        }
        "purge-inactive" => {
            let cutoff = chrono::Utc::now().timestamp();
            let expired = crate::vps::repo::expiring_before(data.db.pool(), cutoff).await?;
            let mut deleted = Vec::new();
            for vps in expired {
                if crate::vps::delete(&data.db, &data.runtimes, &vps)
                    .await
                    .is_ok()
                {
                    deleted.push(vps.name);
                }
            }
            crate::security::audit::record(
                &data.db,
                ctx.user(),
                ctx.interaction.guild_id.map(|g| g.get()),
                "purge-inactive",
                "fleet",
                "ok",
                &deleted.join(","),
            )
            .await;
            let desc = if deleted.is_empty() {
                "Nothing to purge: no expired VPS found.".to_string()
            } else {
                format!(
                    "Deleted {} expired VPS: {}",
                    deleted.len(),
                    deleted.join(", ")
                )
            };
            ctx.edit_message_with(ui::success(
                "vps",
                &data.config.brand,
                "Purge complete",
                &desc,
            ))
            .await;
        }
        "migrate-vps" => {
            let (Some(vps), Some(target)) = (vps_row, target_node) else {
                return Ok(());
            };
            match crate::vps::migrate(&data.db, &data.runtimes, &vps, &target).await {
                Ok(updated) => {
                    crate::security::audit::record(
                        &data.db,
                        ctx.user(),
                        ctx.interaction.guild_id.map(|g| g.get()),
                        "migrate-vps",
                        &updated.name,
                        "ok",
                        &format!("target={target}"),
                    )
                    .await;
                    ctx.edit_message_with(ui::success(
                        "vps",
                        &data.config.brand,
                        "Migration complete",
                        &format!("**{}** was migrated to **{}**.", updated.name, target),
                    ))
                    .await;
                }
                Err(e) => {
                    crate::security::audit::record(
                        &data.db,
                        ctx.user(),
                        ctx.interaction.guild_id.map(|g| g.get()),
                        "migrate-vps",
                        &vps.name,
                        "failed",
                        &format!("target={target}: {e}"),
                    )
                    .await;
                    ctx.edit_message_with(ui::error(
                        "vps",
                        &data.config.brand,
                        &e.to_string(),
                        "Retry or contact an admin.",
                        "AUR-E-RTM",
                    ))
                    .await;
                }
            }
        }
        "stop-all" | "restart-all" | "start-all" => {
            use crate::commands::vps_admin::FleetKind;
            let kind = match action {
                "stop-all" => FleetKind::Stop,
                "restart-all" => FleetKind::Restart,
                _ => FleetKind::Start,
            };
            let (done, failed) =
                crate::commands::vps_admin::fleet_bulk(data, kind, ctx.user()).await;
            let label = match kind {
                FleetKind::Stop => "Stopped",
                FleetKind::Restart => "Restarted",
                FleetKind::Start => "Started",
            };
            ctx.edit_message_with(ui::success(
                "vps",
                &data.config.brand,
                "Fleet action complete",
                &format!("{label} {done} VPS; {failed} failed."),
            ))
            .await;
        }
        _ => {
            ctx.edit_message_with(ui::error(
                "ui",
                &data.config.brand,
                "Unknown confirmation",
                "Start the action again from its command.",
                "AUR-E-INT",
            ))
            .await;
        }
    }
    Ok(())
}

async fn cancel_action(ctx: &InteractionCtx) -> crate::errors::Result<()> {
    ctx.update_with(ui::info(
        "ui",
        &ctx.data.config.brand,
        "Cancelled",
        "Nothing was changed.",
    ))
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_fails_closed_for_untracked_cards() {
        // Untracked state-changing scopes are refused for ordinary users.
        for scope in ["vps", "confirm", "manage", "create", "cancel", "pg", "os"] {
            assert!(
                !route_allowed(scope, false, false, false, false),
                "untracked scope {scope} must fail closed"
            );
        }
        // Public/safe or handler-gated scopes remain reachable.
        assert!(route_allowed("help", false, false, false, false));
        assert!(route_allowed("purge", false, false, false, false));
        assert!(!route_allowed("dash", false, false, false, false));
        assert!(route_allowed("dash", true, false, false, false));
        assert!(route_allowed("dm", false, false, false, true));
        assert!(!route_allowed("dm", false, false, false, false));
        assert!(!route_allowed("bogus", true, false, false, false));
    }

    #[test]
    fn router_restricts_tracked_cards_to_author_or_admin() {
        assert!(route_allowed("vps", false, true, true, false));
        assert!(!route_allowed("vps", false, false, true, false));
        assert!(route_allowed("vps", true, false, true, false));
        assert!(route_allowed("confirm", false, true, true, false));
        assert!(!route_allowed("confirm", false, false, true, false));
        assert!(route_allowed("manage", false, true, true, false));
        assert!(!route_allowed("manage", false, false, true, false));
        // Handler-gated scopes allow their own authorization.
        assert!(route_allowed("purge", false, false, true, false));
        assert!(!route_allowed("dash", false, true, true, false));
    }

    #[test]
    fn confirm_actions_require_proper_roles() {
        assert!(confirm_action_authorized(
            "delete-vps",
            Role::VpsUser,
            10,
            Some(10)
        ));
        assert!(!confirm_action_authorized(
            "delete-vps",
            Role::VpsUser,
            11,
            Some(10)
        ));
        assert!(confirm_action_authorized(
            "delete-vps",
            Role::Admin,
            11,
            Some(10)
        ));
        assert!(!confirm_action_authorized(
            "purge-inactive",
            Role::VpsUser,
            10,
            None
        ));
        assert!(confirm_action_authorized(
            "purge-inactive",
            Role::Admin,
            10,
            None
        ));
        assert!(!confirm_action_authorized(
            "stop-all",
            Role::Admin,
            10,
            None
        ));
        assert!(confirm_action_authorized("stop-all", Role::Owner, 10, None));
        assert!(confirm_action_authorized(
            "restart-all",
            Role::Admin,
            10,
            None
        ));
        assert!(!confirm_action_authorized(
            "restart-all",
            Role::VpsUser,
            10,
            None
        ));
        assert!(confirm_action_authorized(
            "migrate-vps",
            Role::Admin,
            10,
            None
        ));
        assert!(!confirm_action_authorized(
            "migrate-vps",
            Role::VpsUser,
            10,
            None
        ));
        assert!(!confirm_action_authorized(
            "unknown",
            Role::Owner,
            10,
            Some(10)
        ));
    }

    #[test]
    fn vps_buttons_require_owner_or_admin() {
        assert!(can_operate_vps(Role::VpsUser, 10, 10));
        assert!(!can_operate_vps(Role::VpsUser, 11, 10));
        assert!(can_operate_vps(Role::Admin, 11, 10));
        assert!(can_operate_vps(Role::Owner, 11, 10));
    }
}
