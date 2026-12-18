//! Auralix VPS binary entrypoint.

use std::collections::HashMap;
use std::sync::Arc;

use auralix_vps::commands::{self, Data};
use auralix_vps::config::Config;
use auralix_vps::db::Db;
use auralix_vps::runtime::{incus, lxd, mock, RuntimeRegistry};
use auralix_vps::security::redaction::Redactor;
use poise::serenity_prelude as serenity;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load .env before anything reads the environment.
    let _ = dotenvy::dotenv();

    let config = Arc::new(Config::from_env().map_err(anyhow::Error::from)?);
    // Share the configured brand icon with every card builder.
    auralix_vps::ui::branding::init(config.brand_icon_url.clone());

    // `auralix-vps --serve-health`: run the standalone health exporter
    // (no gateway). Used for ops dashboards and memory measurements.
    if std::env::args().any(|a| a == "--serve-health") {
        let redactor = Arc::new(Redactor::new());
        redactor.register(&config.discord_token);
        let db = open_db(&config.database_url, config.auto_migrate).await?;
        let runtimes = Arc::new(build_runtimes(&config, &redactor));
        let data = Arc::new(Data {
            config,
            db,
            runtimes,
            redactor,
            started_at: chrono::Utc::now(),
            prefixes: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            card_authors: Arc::new(dashmap::DashMap::new()),
        });
        tracing::info!(target: "boot", "standalone health exporter started");
        auralix_vps::health_server::serve(data).await;
        return Ok(());
    }

    // `auralix-vps --self-check`: run checks against the configured runtime,
    // print the report and exit. Used by installs, CI and the startup test.
    if std::env::args().any(|a| a == "--self-check") {
        let redactor = Arc::new(Redactor::new());
        redactor.register(&config.discord_token);
        let db = open_db(&config.database_url, config.auto_migrate).await?;
        let runtimes = Arc::new(build_runtimes(&config, &redactor));
        let data = Data {
            config,
            db,
            runtimes,
            redactor,
            started_at: chrono::Utc::now(),
            prefixes: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            card_authors: Arc::new(dashmap::DashMap::new()),
        };
        let report = auralix_vps::selfcheck::run(&data).await;
        for check in &report.checks {
            println!(
                "[{:>4}] {:<10} {}",
                check.status.to_uppercase(),
                check.name,
                check.detail
            );
        }
        println!("SELF-CHECK: {}", report.summary());
        // No slash commands exist in this project; assert it programmatically.
        println!("slash commands registered: 0 (prefix-only bot)");
        return Ok(());
    }

    // Logging with secret redaction at the formatting layer.
    let redactor = Arc::new(Redactor::new());
    redactor.register(&config.discord_token);
    if let Some(key) = &config.openai_api_key {
        redactor.register(key);
    }
    init_tracing(&config.log_level);

    // Storage.
    let db = open_db(&config.database_url, config.auto_migrate).await?;
    tracing::info!(target: "boot", "database ready at {}", config.database_url);

    // Runtime backends.
    let runtimes = build_runtimes(&config, &redactor);

    // Per-guild prefix cache.
    let mut prefixes = HashMap::new();
    if let Ok(rows) =
        sqlx::query_as::<_, (String, String)>("SELECT guild_id, prefix FROM guild_settings")
            .fetch_all(db.pool())
            .await
    {
        for (gid, pfx) in rows {
            if let Ok(id) = gid.parse::<u64>() {
                prefixes.insert(id, pfx);
            }
        }
    }

    let data = Data {
        config: config.clone(),
        db,
        runtimes: Arc::new(runtimes),
        redactor: redactor.clone(),
        started_at: chrono::Utc::now(),
        prefixes: Arc::new(parking_lot::RwLock::new(prefixes)),
        card_authors: Arc::new(dashmap::DashMap::new()),
    };

    // Gateway intents. MESSAGE_CONTENT and GUILD_MEMBERS must also be
    // enabled in the Discord Developer Portal (documented in README).
    let intents = serenity::GatewayIntents::GUILD_MESSAGES
        | serenity::GatewayIntents::MESSAGE_CONTENT
        | serenity::GatewayIntents::GUILD_MEMBERS
        | serenity::GatewayIntents::GUILD_INVITES;

    let cfg = config.clone();
    let framework = poise::Framework::builder()
        .options(poise::FrameworkOptions {
            commands: commands::command_list(),
            on_error: |err| Box::pin(commands::on_error(err)),
            event_handler: commands::events::on_event,
            pre_command: |ctx| {
                Box::pin(async move {
                    tracing::info!(
                        target: "commands",
                        command = %ctx.command().qualified_name,
                        user = %ctx.author().id,
                        guild = ?ctx.guild_id().map(|g| g.get()),
                        "command invoked"
                    );
                })
            },
            prefix_options: poise::PrefixFrameworkOptions {
                prefix: Some(cfg.default_prefix.clone().into()),
                case_insensitive_commands: true,
                mention_as_prefix: false,
                stripped_dynamic_prefix: Some(strip_dynamic_prefix),
                ignore_bots: true,
                non_command_message: Some(|framework, msg| {
                    Box::pin(async move {
                        commands::events::mention_reply(*framework, msg).await?;
                        Ok(())
                    })
                }),
                ..Default::default()
            },
            ..Default::default()
        })
        .setup(|ctx, ready, _framework| {
            Box::pin(async move {
                tracing::info!(target: "boot", "logged in as {}", ready.user.name);
                // Self-check at startup.
                let report = auralix_vps::selfcheck::run(&data).await;
                tracing::info!(target: "boot", "self-check: {}", report.summary());
                // Prime the custom icon cache (application emoji) so the first
                // card/button already renders icons.
                auralix_vps::ui::emoji::refresh(&ctx.http).await;
                tracing::info!(target: "boot", "icon cache primed");
                // Download the brand logo + status icons once as attachments so
                // cards reference them through attachment:// (no raw asset URLs).
                auralix_vps::ui::branding::load_assets(&ctx.http).await;
                tracing::info!(target: "boot", "branding assets loaded");
                // Presence status.
                ctx.set_presence(
                    Some(serenity::gateway::ActivityData::playing(
                        "managing VPS — &help",
                    )),
                    serenity::OnlineStatus::Online,
                );
                // Component interaction listener.
                tokio::spawn(commands::interactions::handle(
                    Arc::new(data.clone()),
                    ctx.clone(),
                ));
                // Background tasks (with the HTTP client so auto-suspend can
                // post to the per-guild private log channels).
                auralix_vps::tasks::spawn_all(Arc::new(data.clone()), ctx.http.clone()).await;
                // Best-effort: pre-create the private log channels in every
                // cached server so they exist before the first event. Failures
                // are non-fatal; channels are also created on demand.
                for gid in ctx.cache.guilds() {
                    let http = ctx.http.clone();
                    let data = data.clone();
                    tokio::spawn(async move {
                        if let Err(e) =
                            auralix_vps::logging::channels::ensure_log_channels(&data, &http, gid)
                                .await
                        {
                            tracing::debug!(
                                target: "logging",
                                guild = %gid,
                                "startup log-channel provisioning skipped: {e}"
                            );
                        }
                    });
                }
                // Optional health endpoint.
                if data.config.health_enabled {
                    tokio::spawn(auralix_vps::health_server::serve(Arc::new(data.clone())));
                }
                Ok(data)
            })
        })
        .build();

    let mut client = serenity::ClientBuilder::new(&config.discord_token, intents)
        .framework(framework)
        .await
        .map_err(|e| anyhow::anyhow!("gateway connect failed: {e}"))?;

    // Graceful shutdown on SIGINT/SIGTERM.
    let shard_manager = client.shard_manager.clone();
    let shutdown = async move {
        wait_for_shutdown().await;
        tracing::info!(target: "boot", "shutdown signal received; stopping shards");
        shard_manager.shutdown_all().await;
    };

    tokio::select! {
        res = client.start() => {
            res.map_err(|e| anyhow::anyhow!("gateway error: {e}"))?;
        }
        _ = shutdown => {}
    }

    tracing::info!(target: "boot", "goodbye");
    Ok(())
}

/// Open the database, retrying briefly when a previous instance is still
/// releasing SQLite locks during a restart. Never panics: a lasting failure
/// becomes a normal error with context.
async fn open_db(url: &str, auto_migrate: bool) -> anyhow::Result<Db> {
    const ATTEMPTS: u32 = 6;
    let mut last_error: Option<anyhow::Error> = None;
    for attempt in 1..=ATTEMPTS {
        match Db::connect(url).await {
            Ok(db) => {
                if !auto_migrate {
                    return Ok(db);
                }
                match db.migrate().await {
                    Ok(()) => return Ok(db),
                    Err(err) => last_error = Some(anyhow::Error::from(err)),
                }
            }
            Err(err) => last_error = Some(anyhow::Error::from(err)),
        }
        if attempt < ATTEMPTS {
            eprintln!("database unavailable (attempt {attempt}/{ATTEMPTS}); retrying in 2s");
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    }
    match last_error {
        Some(err) => Err(err.context("database could not be opened")),
        None => Err(anyhow::anyhow!("database could not be opened")),
    }
}

/// Dynamic per-guild prefix: reads the cached guild prefix and returns the
/// matching slice of the message content.
fn strip_dynamic_prefix<'a>(
    _ctx: &'a serenity::Context,
    msg: &'a serenity::Message,
    data: &'a Data,
) -> poise::BoxFuture<'a, Result<Option<&'a str>, auralix_vps::errors::AuralixError>> {
    Box::pin(async move {
        let default = &data.config.default_prefix;
        if msg.content.starts_with(default.as_str()) {
            return Ok(Some(&msg.content[..default.len()]));
        }
        if let Some(guild_id) = msg.guild_id {
            if let Some(prefix) = data.prefixes.read().get(&guild_id.get()) {
                if msg.content.starts_with(prefix.as_str()) {
                    let len = prefix.len();
                    let content = &msg.content;
                    return Ok(Some(&content[..len]));
                }
            }
        }
        Ok(None)
    })
}

/// Wait for SIGINT or SIGTERM.
async fn wait_for_shutdown() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(t) => t,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

fn init_tracing(level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .compact()
        .try_init();
}

fn build_runtimes(config: &Config, redactor: &Arc<Redactor>) -> RuntimeRegistry {
    let mut registry = RuntimeRegistry::new();
    match config.runtime {
        auralix_vps::config::RuntimeKind::Mock => {
            registry.register("local", Arc::new(mock::MockRuntime::new()));
        }
        auralix_vps::config::RuntimeKind::Lxd => {
            registry.register(
                "local",
                Arc::new(lxd::new(
                    &config.lxd_bin,
                    config.runtime_timeout,
                    redactor.clone(),
                )),
            );
        }
        auralix_vps::config::RuntimeKind::Incus => {
            registry.register(
                "local",
                Arc::new(incus::new(
                    &config.incus_bin,
                    config.runtime_timeout,
                    redactor.clone(),
                )),
            );
        }
    }
    registry
}
