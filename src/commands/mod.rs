//! Prefix command framework: shared types, checks and command wiring.
//!
//! All commands are PREFIX commands. No slash commands are registered — ever.

pub mod access;
pub mod admin;
pub mod ai;
pub mod catalog;
pub mod create;
pub mod dm;
pub mod events;
pub mod interactions;
pub mod invites;
pub mod kvm;
pub mod logging;
pub mod manage;
pub mod misc;
pub mod monitoring;
pub mod network;
pub mod nodes;
pub mod plans;
pub mod prefix_cmds;
pub mod ptero;
pub mod purge;
pub mod vps;
pub mod vps_admin;

use std::sync::Arc;
use std::time::Duration;

use poise::serenity_prelude as serenity;

use crate::config::Config;
use crate::db::Db;
use crate::errors::AuralixError;
use crate::runtime::RuntimeRegistry;
use crate::security::redaction::Redactor;

/// Shared application state passed to every command.
#[derive(Clone)]
pub struct Data {
    /// Typed, validated configuration.
    pub config: Arc<Config>,
    /// Database handle.
    pub db: Db,
    /// Runtime registry (mock/lxd/incus).
    pub runtimes: Arc<RuntimeRegistry>,
    /// Secret redactor used by all logging.
    pub redactor: Arc<Redactor>,
    /// Bot start time.
    pub started_at: chrono::DateTime<chrono::Utc>,
    /// Per-guild prefix cache (guild id -> prefix).
    pub prefixes: Arc<parking_lot::RwLock<std::collections::HashMap<u64, String>>>,
    /// Message id -> author id for button authorship enforcement.
    pub card_authors: Arc<dashmap::DashMap<u64, u64>>,
}

/// Send a card and remember its author so only they can press its buttons.
pub async fn send_card(
    ctx: Context<'_>,
    card: crate::ui::Card,
) -> Result<poise::ReplyHandle<'_>, Error> {
    let handle = ctx.send(card.into_reply()).await?;
    if let Ok(msg) = handle.message().await {
        ctx.data()
            .card_authors
            .insert(msg.id.get(), ctx.author().id.get());
    }
    Ok(handle)
}

/// Error type for poise.
pub type Error = AuralixError;

/// Command context.
pub type Context<'a> = poise::Context<'a, Data, Error>;

/// Resolve the effective prefix for a guild (or the default).
pub async fn prefix_for(data: &Data, guild_id: Option<u64>) -> String {
    if let Some(gid) = guild_id {
        if let Some(p) = data.prefixes.read().get(&gid) {
            return p.clone();
        }
        if let Ok(Some(p)) = crate::db::guilds::get_prefix(data.db.pool(), gid).await {
            data.prefixes.write().insert(gid, p.clone());
            return p;
        }
    }
    data.config.default_prefix.clone()
}

/// Central RBAC actor construction for a command invocation.
pub async fn actor_for(data: &Data, user_id: u64) -> crate::security::rbac::Actor {
    use crate::security::rbac::Actor;
    let is_config_owner = data.config.owner_ids.contains(&user_id);
    let is_db_admin = crate::db::admins::is_admin(data.db.pool(), user_id)
        .await
        .unwrap_or(false);
    let owns_vps = crate::vps::repo::count_active_by_owner(data.db.pool(), user_id)
        .await
        .unwrap_or(0)
        > 0;
    Actor {
        user_id,
        is_config_owner,
        is_db_admin,
        owns_vps,
    }
}

/// Whether the invoking user is an administrator in the current Discord
/// guild: the guild owner or a member holding the Administrator permission.
/// Always false in DMs.
pub async fn is_guild_admin(ctx: Context<'_>) -> bool {
    let Some(guild_id) = ctx.guild_id() else {
        return false;
    };
    let Some(member) = ctx.author_member().await else {
        return false;
    };
    let Some(guild) = ctx.cache().guild(guild_id) else {
        return false;
    };
    guild.owner_id == member.user.id
        || guild
            .member_permissions(member.as_ref())
            .contains(serenity::Permissions::ADMINISTRATOR)
}

/// Central permission gate used by every command check.
pub async fn check_permission(
    ctx: Context<'_>,
    permission: crate::security::rbac::Permission,
) -> Result<bool, Error> {
    check_permission_inner(ctx, permission, false).await
}

/// Gate for commands open only to bot admins/owners and Discord guild
/// administrators (guild owner or Administrator permission).
pub async fn check_admin_or_guild_admin(ctx: Context<'_>) -> Result<bool, Error> {
    check_permission_inner(ctx, crate::security::rbac::Permission::Admin, true).await
}

async fn check_permission_inner(
    ctx: Context<'_>,
    permission: crate::security::rbac::Permission,
    allow_guild_admin: bool,
) -> Result<bool, Error> {
    // Prime this guild's custom button emoji before any card is built.
    crate::ui::emoji::ensure(ctx.http()).await;
    let user_id = ctx.author().id.get();
    // Rate limit: per-user global bucket (burst 8 / 30s) — cheap and central.
    if let Some(wait) =
        crate::security::ratelimit::shared().check(user_id, "global", 8, Duration::from_secs(30))
    {
        return Err(AuralixError::RateLimited(wait.as_secs().max(1)));
    }
    let actor = actor_for(ctx.data(), user_id).await;
    let allowed = actor.satisfies(permission)
        || (allow_guild_admin
            && permission == crate::security::rbac::Permission::Admin
            && is_guild_admin(ctx).await);
    if !allowed {
        let section = section_of(&ctx);
        let card = crate::ui::denied(
            &section,
            &ctx.data().config.brand,
            &crate::security::rbac::deny_message(permission),
        );
        ctx.send(card.into_reply()).await?;
        return Ok(false);
    }
    // Maintenance mode blocks non-admin commands.
    if permission.min_role() < crate::security::rbac::Role::Admin {
        if let Some(gid) = ctx.guild_id() {
            if crate::db::guilds::is_maintenance(ctx.data().db.pool(), gid.get())
                .await
                .unwrap_or(false)
            {
                let section = section_of(&ctx);
                let card = crate::ui::info(
                    &section,
                    &ctx.data().config.brand,
                    "Maintenance",
                    "This server is in maintenance mode. Admins can still run commands.",
                );
                ctx.send(card.into_reply()).await?;
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Section name used in footers, derived from the invoked command.
pub fn section_of(ctx: &Context<'_>) -> String {
    ctx.command().qualified_name.to_string()
}

/// Global on_error handler producing friendly cards.
pub async fn on_error(error: poise::FrameworkError<'_, Data, Error>) {
    use poise::FrameworkError as FE;
    match error {
        FE::Command { error, ctx, .. } => {
            let section = section_of(&ctx);
            let brand = &ctx.data().config.brand;
            let card = match &error {
                AuralixError::RateLimited(secs) => crate::ui::info(
                    &section,
                    brand,
                    "Slow down",
                    &format!("You are sending commands too fast. Try again in {secs}s."),
                ),
                _ => {
                    let ref_id = crate::security::audit::record(
                        &ctx.data().db,
                        ctx.author().id.get(),
                        ctx.guild_id().map(|g| g.get()),
                        "command_error",
                        &section,
                        "failed",
                        &error.to_string(),
                    )
                    .await;
                    crate::ui::error(
                        &section,
                        brand,
                        &redact(&ctx.data().redactor, &error.to_string()),
                        &next_step_for(&error),
                        &ref_id,
                    )
                }
            };
            let _ = ctx.send(card.into_reply()).await;
        }
        FE::ArgumentParse {
            error, input, ctx, ..
        } => {
            let prefix = prefix_for(ctx.data(), ctx.guild_id().map(|g| g.get())).await;
            let section = section_of(&ctx);
            let name = ctx.command().name.to_string();
            let info = catalog::find(&name);
            let suggestion = catalog::suggest(&name, 3).map(|c| c.name);
            let card = crate::ui::usage(
                &section,
                &ctx.data().config.brand,
                &name,
                &prefix,
                info.map(|c| c.usage).unwrap_or(&name),
                info.map(|c| c.example).unwrap_or(&name),
                suggestion,
            );
            let _ = ctx.send(card.into_reply()).await;
            tracing::debug!(target: "commands", "argument parse failed: {error} input={input:?}");
        }
        FE::CooldownHit {
            remaining_cooldown,
            ctx,
            ..
        } => {
            let section = section_of(&ctx);
            let card = crate::ui::info(
                &section,
                &ctx.data().config.brand,
                "Slow down",
                &format!("Try again in {}s.", remaining_cooldown.as_secs().max(1)),
            );
            let _ = ctx.send(card.into_reply()).await;
        }
        FE::UnknownCommand {
            msg,
            content_start,
            framework,
            ..
        } => {
            let data = framework.user_data;
            let prefix = prefix_for(data, msg.guild_id.map(|g| g.get())).await;
            let raw = &msg.content[content_start as usize..];
            let first = raw.split_whitespace().next().unwrap_or_default();
            let suggestion = catalog::suggest(first, 3).map(|c| c.name);
            let card = crate::ui::usage(
                "help",
                &data.config.brand,
                first,
                &prefix,
                &format!("{first} <args>"),
                suggestion.unwrap_or("help"),
                suggestion,
            );
            let _ = msg
                .channel_id
                .send_message(framework.serenity_context, card.into_message())
                .await;
        }
        other => {
            tracing::warn!(target: "commands", "framework error: {other}");
        }
    }
}

fn next_step_for(error: &AuralixError) -> String {
    match error {
        AuralixError::NotFound(_) => {
            "Check the name with the list command, then try again.".into()
        }
        AuralixError::Validation(_) => {
            "Fix the highlighted problem and run the command again.".into()
        }
        AuralixError::Permission(_) => {
            "Ask an admin if you believe you should have access.".into()
        }
        AuralixError::RateLimited(_) => "Wait the shown time and retry.".into(),
        AuralixError::Runtime(_) | AuralixError::Process(..) => {
            "A background repair may already be running. Retry in a minute or contact an admin with the reference id."
                .into()
        }
        _ => "If this keeps happening, contact an admin with the reference id.".into(),
    }
}

/// Scrub any registered secrets from a user-facing message.
pub fn redact(redactor: &Redactor, text: &str) -> String {
    redactor.scrub(text)
}

/// Parse simple whitespace-separated arguments.
pub fn split_args(raw: &str) -> Vec<String> {
    raw.split_whitespace().map(|s| s.to_string()).collect()
}

/// Raw argument string of a prefix invocation (empty otherwise).
pub fn raw_args(ctx: &Context<'_>) -> String {
    match ctx {
        poise::Context::Prefix(p) => p.args.to_string(),
        poise::Context::Application(_) => String::new(),
    }
}

/// Split raw args into the first token and the remainder.
pub fn split_rest(raw: &str) -> (Option<String>, Option<String>) {
    let mut parts = raw.trim().splitn(2, char::is_whitespace);
    let first = parts
        .next()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let rest = parts
        .next()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    (first, rest)
}

/// Helper for guild id extraction from poise context.
pub fn guild_id_of(ctx: Context<'_>) -> Option<u64> {
    ctx.guild_id().map(|g| g.get())
}

/// Build allowed-mentions that never ping roles/everyone.
pub fn safe_mentions() -> serenity::CreateAllowedMentions {
    serenity::CreateAllowedMentions::new()
        .everyone(false)
        .all_roles(false)
        .all_users(false)
}

/// All registered commands (prefix only).
pub fn command_list() -> Vec<poise::Command<Data, Error>> {
    vec![
        misc::help(),
        misc::quickhelp(),
        misc::commands(),
        misc::ping(),
        misc::about(),
        misc::status(),
        misc::userinfo(),
        prefix_cmds::prefix(),
        prefix_cmds::set_prefix(),
        create::create(),
        vps::deploy_status(),
        vps::myvps(),
        vps::vpsinfo(),
        manage::manage(),
        vps::start(),
        vps::stop(),
        vps::restart_vps(),
        vps::delete_vps(),
        vps::resize_vps(),
        vps::clone_vps(),
        vps::backup_vps(),
        vps::restore_vps(),
        vps::migrate_vps(),
        vps::renew(),
        vps::os_list(),
        vps::list_all(),
        vps::list_all_vps(),
        vps::list_all_stopped(),
        vps::list_all_running(),
        vps::lxc_list(),
        vps::lxc_instance_find(),
        vps_admin::renew_vps(),
        vps_admin::setexpire(),
        vps_admin::removeexpire(),
        vps_admin::extendexpire(),
        vps_admin::days_add(),
        vps_admin::resource_add(),
        vps_admin::suspend_vps(),
        vps_admin::suspend_user(),
        vps_admin::unsuspend_vps(),
        vps_admin::suspension_logs(),
        vps_admin::stop_all(),
        vps_admin::restart_all(),
        vps_admin::start_all(),
        vps_admin::purge_inactive(),
        purge::purge(),
        vps_admin::cleanup_safe(),
        vps_admin::claim(),
        access::ssh_cmd(),
        access::ssh_status(),
        access::password_cmd(),
        access::password_rotate(),
        access::ssh_add_key(),
        access::ssh_keys(),
        access::ssh_remove_key(),
        access::terminal(),
        access::share_terminal(),
        access::share_user(),
        access::share_ruser(),
        access::whitelist(),
        access::pinggy(),
        access::reconnect_pinggy(),
        access::tunnel_status(),
        access::cloudflare_status(),
        access::cloudflare_fix(),
        network::ports(),
        network::ports_add_user(),
        network::ports_remove_user(),
        network::ports_revoke(),
        network::repair_ports(),
        nodes::node(),
        nodes::node_check(),
        nodes::node_health(),
        nodes::node_capacity(),
        nodes::node_capabilities(),
        nodes::node_logs(),
        nodes::node_resource_health(),
        nodes::node_slot_add(),
        nodes::node_slot_remove(),
        kvm::kvm_list(),
        kvm::kvm_status(),
        kvm::kvm_repair(),
        kvm::kvm_selftest(),
        kvm::kvm_cpu_check(),
        kvm::kvm_qga_check(),
        kvm::kvm_network_repair(),
        monitoring::dashboard(),
        monitoring::stats(),
        monitoring::serverstats(),
        monitoring::cpu_monitor(),
        monitoring::bandwidth(),
        monitoring::uptime(),
        monitoring::system_health(),
        monitoring::usage(),
        monitoring::resource_check(),
        monitoring::thresholds(),
        monitoring::set_threshold(),
        monitoring::processes(),
        monitoring::neofetch(),
        monitoring::network_test(),
        monitoring::security_check(),
        monitoring::diagnostics(),
        monitoring::vps_audit(),
        monitoring::vps_audit_all(),
        invites::invite(),
        invites::invite_stats(),
        invites::invite_sync(),
        invites::invite_audit(),
        invites::invite_rewards(),
        invites::invite_reward_add(),
        invites::invite_reward_edit(),
        invites::invite_reward_toggle(),
        invites::invite_reward_remove(),
        plans::plan_list(),
        plans::plan_add(),
        plans::plan_remove(),
        plans::plan_request(),
        plans::plan_requests(),
        plans::plan_close(),
        admin::admin_panel(),
        admin::admin_add(),
        admin::admin_remove(),
        admin::admin_list(),
        admin::admin_vps_policy(),
        admin::permissions(),
        admin::apply_permissions(),
        admin::set_status(),
        admin::motd(),
        admin::maintenance(),
        admin::announce(),
        admin::dm_mass(),
        admin::free_deploy(),
        logging::log_channel(),
        logging::log_vps(),
        logging::log_node(),
        logging::log_config(),
        logging::update_logs(),
        logging::logs_test(),
        ai::ai_check(),
        ai::ai_fix(),
        ai::ai_optimize(),
        ai::ai_vps(),
        ai::ai_fleet(),
        ai::ai_status(),
        ai::ai_agent(),
        ptero::ptero_status(),
        ptero::ptero_nodes(),
        ptero::ptero_servers(),
        ptero::ptero_create(),
        misc::runtime_info(),
        misc::db_backup(),
        misc::db_health(),
        misc::self_check(),
        misc::jobs(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_and_registered_commands_match() {
        let commands = command_list();
        for cmd in &commands {
            let info = catalog::find(&cmd.name).unwrap_or_else(|| {
                panic!("registered command '{}' missing from catalog", cmd.name)
            });
            assert_eq!(info.name, cmd.name.as_ref());
            let mut expected = info.aliases.to_vec();
            let mut actual: Vec<&str> = cmd.aliases.iter().map(|a| a.as_ref()).collect();
            expected.sort_unstable();
            actual.sort_unstable();
            assert_eq!(expected, actual, "alias mismatch for {}", cmd.name);
            assert!(
                !cmd.name.contains("snapshot")
                    && !cmd.aliases.iter().any(|a| a.contains("snapshot")),
                "snapshot command still registered: {}",
                cmd.name
            );
        }
        for info in catalog::COMMANDS {
            assert!(
                commands.iter().any(|c| c.name.as_ref() == info.name),
                "catalog command '{}' has no registered handler",
                info.name
            );
        }
    }
}
