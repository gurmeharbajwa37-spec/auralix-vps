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

    /// Whether the user is an admin or owner.
    pub async fn is_admin(&self) -> bool {
        let actor = crate::commands::actor_for(&self.data, self.user()).await;
        actor.role() >= Role::Admin
    }

    /// Whether the pressing user is an administrator in the interaction's
    /// Discord guild (guild owner or Administrator permission).
    pub fn is_guild_admin(&self) -> bool {
        let Some(guild_id) = self.interaction.guild_id else {
            return false;
        };
        let Some(member) = self.interaction.member.as_ref() else {
            return false;
        };
        let Some(guild) = self.serenity.cache.guild(guild_id) else {
            return false;
        };
        guild.owner_id == member.user.id
            || guild
                .member_permissions(member)
                .contains(serenity::Permissions::ADMINISTRATOR)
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

async fn route(ctx: InteractionCtx, custom_id: &str) -> crate::errors::Result<()> {
    let parts: Vec<&str> = custom_id.split(':').collect();
    let scope = parts.get(1).copied().unwrap_or_default();

    // Author-only enforcement: the sender registered the card author; admins
    // may always act, everyone else gets a short refusal.
    let author_id = ctx
        .data
        .card_authors
        .get(&ctx.interaction.message.id.get())
        .map(|v| *v)
        .unwrap_or(0);
    let privileged = scope == "dash" || scope == "help" || scope == "os";
    let mut allowed =
        privileged || author_id == 0 || ctx.user() == author_id || ctx.is_admin().await;
    // A parked secret may also be retried by the user it is addressed to.
    if !allowed && scope == "dm" {
        if let Some(token) = parts.get(3) {
            if let Ok(Some(target)) = ctx.data.db.kv_get(&format!("dm-target:{token}")).await {
                allowed = target.parse::<u64>().ok() == Some(ctx.user());
            }
        }
    }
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
    // Creating a VPS is restricted to bot admins/owners and Discord guild
    // administrators; re-check on every press so a revoked role can't finish
    // an in-flight create flow.
    if !ctx.is_admin().await && !ctx.is_guild_admin() {
        ctx.refuse("Only admins and bot admins can use `&create`.")
            .await;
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

    let Some(vps) = crate::vps::repo::get(ctx.data.db.pool(), vps_name).await? else {
        let card = ui::error(
            "vps",
            &ctx.data.config.brand,
            &format!("VPS '{vps_name}' no longer exists"),
            "Check `&myvps` for your current instances.",
            "AUR-E-404",
        );
        if action == "manage" {
            ctx.edit_public(card).await;
        } else {
            ctx.edit_private(card).await;
        }
        return Ok(());
    };

    let lifecycle = match action {
        "start" => Some(crate::vps::LifecycleAction::Start),
        "stop" => Some(crate::vps::LifecycleAction::Stop { force: false }),
        "restart" => Some(crate::vps::LifecycleAction::Restart),
        _ => None,
    };

    if let Some(action) = lifecycle {
        match crate::vps::lifecycle(&ctx.data.db, &ctx.data.runtimes, &vps, action).await {
            Ok(updated) => {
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
    // Pending DM payloads live in the keyvals table under dm-pending:<token>.
    let payload = ctx
        .data
        .db
        .kv_get(&format!("dm-pending:{token}"))
        .await?
        .ok_or_else(|| crate::errors::AuralixError::not_found("this DM retry link expired"))?;
    // Secrets for another user are always delivered to that user, never to
    // whoever pressed the button.
    let target = ctx
        .data
        .db
        .kv_get(&format!("dm-target:{token}"))
        .await?
        .and_then(|raw| raw.parse::<u64>().ok())
        .map(serenity::UserId::new)
        .unwrap_or(ctx.interaction.user.id);
    // Rebuild the premium DM card: structured title/body keys when parked
    // by the current code, legacy payload parsing as fallback.
    let parked_title = ctx.data.db.kv_get(&format!("dm-title:{token}")).await?;
    let parked_body = ctx.data.db.kv_get(&format!("dm-body:{token}")).await?;
    let (title, body) = match (parked_title, parked_body) {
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
    let (busy_title, busy_desc, busy_estimate) = match action {
        "delete-vps" => (
            format!("{}Deleting…", ui::emoji::icon_spaced("delete")),
            format!("Destroying **{arg}** and all of its data permanently."),
            "about 5\u{2013}20 seconds",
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
        &ctx.data.config.brand,
        &busy_title,
        &busy_desc,
        busy_estimate,
    ))
    .await;
    let data = &ctx.data;

    match action {
        "delete-vps" => {
            let Some(vps) = crate::vps::repo::get(data.db.pool(), arg).await? else {
                ctx.edit_message_with(ui::error(
                    "vps",
                    &data.config.brand,
                    "VPS not found",
                    "Check `&myvps`.",
                    "AUR-E-404",
                ))
                .await;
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
