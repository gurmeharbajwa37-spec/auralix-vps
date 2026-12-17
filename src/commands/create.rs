//! Guided VPS creation.
//!
//! `&create <ram_gb> <cpu> <disk_gb> [@user]` validates the request, checks
//! quotas for the *target* owner, then walks the author through three
//! component steps — node, virtualization, OS image — before deploying in the
//! background. Secrets still leave the bot only by DM.

use std::sync::Arc;

use poise::serenity_prelude as serenity;

use crate::commands::catalog;
use crate::commands::interactions::InteractionCtx;
use crate::commands::{check_permission, prefix_for, send_card, Context, Data, Error};
use crate::config::RuntimeKind;
use crate::db::{admins, guilds};
use crate::errors::{AuralixError, Result as AResult};
use crate::security::rbac::{Permission, Role};
use crate::security::validation;
use crate::ui;
use crate::vps::createflow::CreateFlow;
use crate::vps::{jobs, osimages, quota, repo};

/// Create a VPS through a guided flow: resources → node → type → OS → deploy.
#[poise::command(prefix_command, rename = "create", aliases("deploy", "new"))]
pub async fn create(
    ctx: Context<'_>,
    #[description = "RAM in GB"] ram_gb: Option<u32>,
    #[description = "CPU cores"] cpu: Option<u32>,
    #[description = "Disk in GB"] disk_gb: Option<u32>,
    #[description = "Target user mention (admins only)"] target: Option<serenity::UserId>,
) -> std::result::Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = data.config.brand.clone();
    let prefix = prefix_for(data, ctx.guild_id().map(|g| g.get())).await;

    let (Some(ram_gb), Some(cpu), Some(disk_gb)) = (ram_gb, cpu, disk_gb) else {
        send_card(
            ctx,
            ui::usage(
                "create",
                &brand,
                "create",
                &prefix,
                "create <ram_gb> <cpu> <disk_gb> [@user]",
                "create 2 2 20 @user",
                catalog::suggest("create", 2).map(|c| c.name),
            ),
        )
        .await?;
        return Ok(());
    };

    // RAM is given in GB by the user; the backend stores MiB.
    let Some(memory_mb) = ram_gb.checked_mul(1024) else {
        send_card(
            ctx,
            ui::error(
                "create",
                &brand,
                "That RAM value is too large.",
                "Try a smaller value, for example `&create 2 2 20`.",
                "AUR-E-RAM",
            ),
        )
        .await?;
        return Ok(());
    };
    if let Err(e) = validation::validate_resources(
        cpu,
        memory_mb,
        disk_gb,
        data.config.max_cpu,
        data.config.max_memory_mb,
        data.config.max_disk_gb,
    ) {
        send_card(
            ctx,
            ui::error(
                "create",
                &brand,
                &e.to_string(),
                "Check `&permissions` or ask an admin for the allowed limits.",
                "AUR-E-RES",
            ),
        )
        .await?;
        return Ok(());
    }

    // Resolve the target owner: an explicit mention, otherwise the author.
    let author = ctx.author().id.get();
    let target = target.map(|id| id.get()).unwrap_or(author);
    let target_is_bot = target != author
        && ctx
            .serenity_context()
            .cache
            .user(serenity::UserId::new(target))
            .map(|user| user.bot)
            .unwrap_or(false);
    if target_is_bot {
        send_card(
            ctx,
            ui::error(
                "create",
                &brand,
                "A VPS cannot be created for a bot account.",
                "Mention a real user, or omit the mention to deploy for yourself.",
                "AUR-E-TGT",
            ),
        )
        .await?;
        return Ok(());
    }

    // Creating for somebody else is an administrative action.
    let actor = crate::commands::actor_for(data, author).await;
    if target != author && actor.role() < Role::Admin {
        send_card(
            ctx,
            ui::denied(
                "create",
                &brand,
                "Only admins can create a VPS for another user.",
            ),
        )
        .await?;
        return Ok(());
    }

    // Quota gate for the target owner.
    let gid = ctx.guild_id().map(|g| g.get());
    let deploy_switch = match gid {
        Some(g) => {
            guilds::deploy_switch(data.db.pool(), Some(g))
                .await
                .unwrap_or(true)
                && data.config.free_deploy
        }
        None => data.config.free_deploy,
    };
    let user_active = repo::count_active_by_owner(data.db.pool(), target).await?;
    let global_active = repo::count_active_global(data.db.pool()).await?;
    let user_limit = admins::user_limit(data.db.pool(), target)
        .await?
        .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
        .unwrap_or(data.config.free_deploy_limit);
    let unlimited = admins::user_unlimited(data.db.pool(), target).await?;
    let decision = quota::check_deploy_quota(
        deploy_switch,
        user_active,
        user_limit,
        unlimited,
        global_active,
        data.config.global_slot_cap,
    );
    if let Err(e) = quota::enforce(decision) {
        send_card(
            ctx,
            ui::error(
                "create",
                &brand,
                &e.to_string(),
                "Delete an old VPS or ask an admin for more slots.",
                "AUR-E-QTA",
            ),
        )
        .await?;
        return Ok(());
    }

    // Name follows the target owner's Discord username, with numbered
    // suffixes when that name is already taken.
    let username = target_username(ctx.serenity_context(), target).await;
    let base_name = crate::vps::createflow::name_for_username(&username);
    let mut vps_name = base_name.clone();
    let mut counter = 2u32;
    while repo::name_taken(data.db.pool(), &vps_name).await? {
        vps_name = crate::vps::createflow::numbered_name(&base_name, counter);
        counter = counter.saturating_add(1);
        if counter > 1000 {
            vps_name = crate::vps::createflow::new_name()?;
            break;
        }
    }
    let flow =
        CreateFlow::new(author, gid, target, memory_mb, cpu, disk_gb)?.with_name(&vps_name)?;
    flow.validate_resources(
        data.config.max_cpu,
        data.config.max_memory_mb,
        data.config.max_disk_gb,
    )?;
    let token = crate::vps::createflow::new_token()?;
    flow.save(&data.db, &token).await?;

    let card = node_card(data, &flow, &token);
    send_card(ctx, card).await?;
    Ok(())
}

/// Resolve a Discord user's username for VPS naming (cache first, then API).
async fn target_username(serenity: &serenity::Context, user_id: u64) -> String {
    let uid = serenity::UserId::new(user_id);
    if let Some(user) = serenity.cache.user(uid) {
        return user.name.clone();
    }
    match serenity.http.get_user(uid).await {
        Ok(user) => user.name,
        Err(_) => format!("user{}", user_id % 10_000),
    }
}

/// Step 1: the user picked a node.
pub async fn handle_node(ctx: &InteractionCtx, token: &str) -> AResult<()> {
    let Some(flow) = CreateFlow::load(&ctx.data.db, token).await? else {
        return expired(ctx).await;
    };
    let raw = selected_values(ctx).into_iter().next().unwrap_or_default();
    let idx = raw.parse::<usize>().unwrap_or(usize::MAX);
    let nodes = ctx.data.runtimes.node_kinds();
    let Some((node, kind)) = nodes.get(idx).cloned() else {
        ctx.refuse("That node is no longer available. Run `&create` again.")
            .await;
        return Ok(());
    };
    let Ok(flow) = flow.with_node(&node) else {
        ctx.refuse("That node name is not usable.").await;
        return Ok(());
    };
    flow.save(&ctx.data.db, token).await?;
    ctx.update_with(virt_card(&ctx.data, &flow, token, kind))
        .await;
    Ok(())
}

/// Step 2: the user picked container or KVM.
pub async fn handle_virt(ctx: &InteractionCtx, token: &str, choice: Option<&str>) -> AResult<()> {
    let Some(flow) = CreateFlow::load(&ctx.data.db, token).await? else {
        return expired(ctx).await;
    };
    let kvm = match choice {
        Some("v") => true,
        Some("c") => false,
        _ => {
            ctx.refuse("Unknown virtualization choice.").await;
            return Ok(());
        }
    };
    if kvm && !kvm_available(node_kind(ctx, flow.node.as_deref())) {
        ctx.refuse(
            "This host cannot run virtual machines (no /dev/kvm). Pick a container instead.",
        )
        .await;
        return Ok(());
    }
    let flow = flow.with_virt(kvm);
    flow.save(&ctx.data.db, token).await?;
    ctx.update_with(os_card(&ctx.data, &flow, token)).await;
    Ok(())
}

/// Navigation back from the OS step to the virtualization choice.
pub async fn handle_back(ctx: &InteractionCtx, token: &str) -> AResult<()> {
    let Some(mut flow) = CreateFlow::load(&ctx.data.db, token).await? else {
        return expired(ctx).await;
    };
    flow.kvm = None;
    flow.image = None;
    flow.save(&ctx.data.db, token).await?;
    let kind = node_kind(ctx, flow.node.as_deref());
    ctx.update_with(virt_card(&ctx.data, &flow, token, kind))
        .await;
    Ok(())
}

/// Step 3: OS picked — acknowledge and deploy in the background.
pub async fn handle_os(ctx: &InteractionCtx, token: &str) -> AResult<()> {
    let Some(flow) = CreateFlow::load(&ctx.data.db, token).await? else {
        return expired(ctx).await;
    };
    let key = selected_values(ctx).into_iter().next().unwrap_or_default();
    let flow = match flow.with_image(&key) {
        Ok(flow) => flow,
        Err(e) => {
            ctx.refuse(&e.to_string()).await;
            return Ok(());
        }
    };
    if !flow.is_complete() {
        ctx.refuse("Pick a node and virtualization first. Run `&create` again.")
            .await;
        return Ok(());
    }
    flow.save(&ctx.data.db, token).await?;

    // Acknowledge within Discord's 3s window with a deploy card that names
    // the job + estimate (not Discord's generic "thinking…"), then deploy
    // in a task so the component collector keeps serving other users. The
    // background editor below keeps updating this same message by stage.
    ctx.begin_public(ui::busy(
        "create",
        &ctx.data.config.brand,
        &format!("{}Deploying your VPS…", ui::emoji::icon_spaced("container")),
        &format!(
            "Creating **{}** ({}) on node **{}** \u{2014} {}. Progress updates here as each stage finishes, and the login details arrive by DM when it is ready.",
            flow.name,
            flow.image.as_deref().unwrap_or("selected image"),
            flow.node.as_deref().unwrap_or("local"),
            flow.summary()
        ),
        "about 30\u{2013}90 seconds (first image download can take longer)",
    ))
    .await;
    let http = ctx.serenity.http.clone();
    let data = ctx.data.clone();
    let channel_id = ctx.interaction.channel_id;
    let message_id = ctx.interaction.message.id;
    let token = token.to_string();
    tokio::spawn(async move {
        run_deploy(http, data, channel_id, message_id, token, flow).await;
    });
    Ok(())
}

/// Cancelled from any step.
pub async fn handle_cancel(ctx: &InteractionCtx, token: &str) -> AResult<()> {
    let _ = CreateFlow::clear(&ctx.data.db, token).await;
    ctx.update_with(ui::info(
        "create",
        &ctx.data.config.brand,
        "Creation cancelled",
        "Nothing was deployed. Run `&create <ram_gb> <cpu> <disk_gb> [@user]` to start again.",
    ))
    .await;
    Ok(())
}

async fn expired(ctx: &InteractionCtx) -> AResult<()> {
    ctx.refuse("This create session expired. Run `&create` again.")
        .await;
    Ok(())
}

/// Values chosen in a string select menu.
fn selected_values(ctx: &InteractionCtx) -> Vec<String> {
    match &ctx.interaction.data.kind {
        serenity::ComponentInteractionDataKind::StringSelect { values } => values.clone(),
        _ => Vec::new(),
    }
}

fn node_kind(ctx: &InteractionCtx, node: Option<&str>) -> RuntimeKind {
    node.and_then(|name| {
        ctx.data
            .runtimes
            .node_kinds()
            .into_iter()
            .find(|(n, _)| n == name)
            .map(|(_, kind)| kind)
    })
    .unwrap_or_else(|| ctx.data.runtimes.local_kind())
}

/// KVM needs `/dev/kvm`; the mock backend simulates it.
fn kvm_available(kind: RuntimeKind) -> bool {
    match kind {
        RuntimeKind::Mock => true,
        RuntimeKind::Lxd | RuntimeKind::Incus => std::path::Path::new("/dev/kvm").exists(),
    }
}

fn step_card(data: &Data, flow: &CreateFlow, title: &str, hint: &str) -> ui::Card {
    ui::Card::new().embed(|_e| {
        ui::card::base_embed(
            title,
            format!("{}\n\n{hint}", flow.summary()),
            ui::tokens::ACCENT,
            "create",
            &data.config.brand,
        )
    })
}

fn node_card(data: &Data, flow: &CreateFlow, token: &str) -> ui::Card {
    let nodes: Vec<(String, String)> = data
        .runtimes
        .node_kinds()
        .into_iter()
        .map(|(name, kind)| (name, kind.as_str().to_string()))
        .collect();
    step_card(
        data,
        flow,
        "Create VPS \u{2022} 1/3 Node",
        "Select the node that will host this instance.",
    )
    .components(vec![
        ui::components::node_select(token, &nodes),
        ui::components::create_nav_row(token, false, ui::Icons::for_guild_id(flow.guild_id)),
    ])
}

fn virt_card(data: &Data, flow: &CreateFlow, token: &str, kind: RuntimeKind) -> ui::Card {
    step_card(
        data,
        flow,
        "Create VPS \u{2022} 2/3 Virtualization",
        "Choose a lightweight container or a full KVM virtual machine.",
    )
    .components(vec![ui::components::create_virt_row(
        token,
        kvm_available(kind),
        ui::Icons::for_guild_id(flow.guild_id),
    )])
}

fn os_card(data: &Data, flow: &CreateFlow, token: &str) -> ui::Card {
    let kvm = flow.kvm.unwrap_or(false);
    let images: Vec<(String, String)> = osimages::catalog()
        .into_iter()
        .filter(|image| kvm || !image.kvm)
        .map(|image| (image.key, image.label))
        .collect();
    step_card(
        data,
        flow,
        "Create VPS \u{2022} 3/3 Operating system",
        "Pick the image to install. Deployment starts immediately after.",
    )
    .components(vec![
        ui::components::create_os_select(token, &images),
        ui::components::create_nav_row(token, true, ui::Icons::for_guild_id(flow.guild_id)),
    ])
}

/// Deploy in the background, editing the step card as work progresses.
async fn run_deploy(
    http: Arc<serenity::Http>,
    data: Arc<Data>,
    channel_id: serenity::ChannelId,
    message_id: serenity::MessageId,
    token: String,
    flow: CreateFlow,
) {
    let brand = data.config.brand.clone();
    let title = format!(
        "{}Deploying {}",
        ui::emoji::icon_spaced("container"),
        flow.name
    );

    // Persist the job first so `&deploy-status` can track it.
    let job_id = match jobs::enqueue(
        data.db.pool(),
        "deploy",
        &serde_json::json!({
            "name": flow.name,
            "image": flow.image,
            "owner": flow.owner_id,
            "node": flow.node,
        }),
        flow.owner_id,
    )
    .await
    {
        Ok(id) => id,
        Err(e) => {
            finish_failure(&http, channel_id, message_id, &brand, &e).await;
            return;
        }
    };

    let image_key = flow.image.clone().unwrap_or_default();
    let image = match osimages::resolve(Some(&image_key)) {
        Ok(image) => image,
        Err(_) => {
            jobs::fail(data.db.pool(), job_id, "unknown image")
                .await
                .ok();
            finish_failure(
                &http,
                channel_id,
                message_id,
                &brand,
                &AuralixError::validation("the selected OS image is no longer available"),
            )
            .await;
            return;
        }
    };
    let node = flow.node.clone().unwrap_or_else(|| "local".to_string());
    let kvm = flow.kvm.unwrap_or(false);

    // Card edits are funneled through one queue so they land in call order:
    // the final VPS card can never be overwritten by a late progress update.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<ui::Card>();
    let editor = {
        let http = http.clone();
        tokio::spawn(async move {
            while let Some(card) = rx.recv().await {
                edit_card(&http, channel_id, message_id, card).await;
            }
        })
    };
    let _ = tx.send(ui::progress(
        "create",
        &brand,
        &title,
        "Queued \u{2014} waiting to start",
        10.0,
    ));

    let progress: crate::vps::ProgressFn = {
        let tx = tx.clone();
        let brand = brand.clone();
        let title = title.clone();
        Arc::new(move |stage: &str, pct: f64| {
            let _ = tx.send(ui::progress("create", &brand, &title, stage, pct));
        })
    };

    let created = crate::vps::create_vps_on(
        &data.config,
        &data.db,
        &data.runtimes,
        &node,
        flow.owner_id,
        flow.guild_id,
        &flow.name,
        &image.image,
        &image.key,
        flow.cpu,
        flow.memory_mb,
        flow.disk_gb,
        kvm,
        "free",
        progress,
    )
    .await;

    let row = match created {
        Ok(row) => row,
        Err(e) => {
            jobs::fail(data.db.pool(), job_id, &e.to_string())
                .await
                .ok();
            let _ = tx.send(ui::error(
                "create",
                &brand,
                &e.to_string(),
                "Fix the problem and run `&create` again. `&self-check` can help diagnose the host.",
                "AUR-E-CRT",
            ));
            drop(tx);
            let _ = editor.await;
            return;
        }
    };

    jobs::finish(
        data.db.pool(),
        job_id,
        &serde_json::json!({"vps": row.name, "id": row.id}),
    )
    .await
    .ok();
    let _ = CreateFlow::clear(&data.db, &token).await;

    let _ = tx.send(ui::progress(
        "create",
        &brand,
        &title,
        "Setting the root password and starting SSH access",
        85.0,
    ));

    // Root password + SSH service, same guarantees as the old deploy path.
    let password =
        crate::access::password::ensure_password(data.db.pool(), &data.redactor, &row.id, "root")
            .await
            .unwrap_or_else(|_| "not-available".to_string());
    let _ = crate::vps::lifecycle(
        &data.db,
        &data.runtimes,
        &row,
        crate::vps::LifecycleAction::Start,
    )
    .await;
    if let Ok(runtime) = data.runtimes.for_node(&row.node) {
        let _ = runtime.set_password(&row.name, "root", &password).await;
    }

    let _ = tx.send(ui::vps_card(
        &row,
        &brand,
        chrono::Utc::now().timestamp(),
        ui::Icons::for_guild_id(flow.guild_id),
    ));
    drop(tx);
    let _ = editor.await;

    // Record the creation in the guild's private log channel, when known.
    if let Some(gid) = flow.guild_id {
        crate::logging::channels::log_event(
            &data,
            &http,
            gid,
            crate::logging::channels::LogKind::Creation,
            &format!("VPS created: {}", row.name),
            &format!(
                "**{}** was created for <@{}>.\nOS: {}\nResources: {} GB RAM / {} vCPU / {} GB disk\nNode: {}",
                row.name,
                flow.owner_id,
                image.label,
                flow.memory_mb / 1024,
                flow.cpu,
                flow.disk_gb,
                row.node
            ),
        )
        .await;
    }

    // A VPS an admin/owner deployed on behalf of another user has no reachable
    // public IP to hand out, so open a Pinggy tunnel and send Termius-ready
    // login details instead of an address. Self-deployed VPS keep the plain
    // address delivery.
    let admin_created = flow.owner_id != flow.author_id;
    let body = if admin_created && data.config.tunnels_enabled() {
        match crate::commands::access::open_tunnel(&data, &row, 22).await {
            Ok((endpoint, _pw)) => crate::commands::dm::tunnel_dm_body(
                &row.name,
                &endpoint.to_string(),
                &endpoint.provider,
                22,
                Some(&password),
            ),
            Err(e) => format!(
                "**{}** is ready, but the public tunnel could not be opened automatically ({e}).\n\n\
                 SSH user: `root`\nPassword: `{password}`\n\n\
                 Run `&ssh {}` — or the **Tunnel** button in `&manage {}` — to get your Termius address.",
                row.name, row.name, row.name
            ),
        }
    } else if admin_created {
        // Public tunnels are disabled in config: hand out the host-internal
        // address as a last resort so the instance is still reachable.
        format!(
            "**{}** is ready.\n\nAddress: `{}`\nSSH user: `root`\nPassword: `{}`\n\n\
             Public tunnels are disabled in config, so this is the host-internal address. Enable a tunnel mode to get a Termius-ready public address.",
            row.name,
            row.ip.as_deref().unwrap_or("<pending-ip>"),
            password,
        )
    } else {
        format!(
            "**{}** is ready.\n\nAddress: `{}`\nSSH user: `root`\nPassword: `{}`\nOS: {} ({})\nResources: {} GB RAM / {} vCPU / {} GB disk\nNode: {}\nJob id: {}",
            row.name,
            row.ip.as_deref().unwrap_or("<pending-ip>"),
            password,
            image.label,
            image.image,
            flow.memory_mb / 1024,
            flow.cpu,
            flow.disk_gb,
            row.node,
            job_id
        )
    };

    match deliver_secret(&http, &data, flow.owner_id, "Your new VPS", &body).await {
        Ok(None) => {}
        Ok(Some(retry_token)) => {
            let card = ui::Card::new()
                .embed(|_e| {
                    ui::card::base_embed(
                        "Connection details not delivered",
                        format!(
                            "I could not DM <@{}>.\n\nAsk them to enable **Direct messages from server members**, then press **Retry DM**.",
                            flow.owner_id
                        ),
                        ui::tokens::WARNING,
                        "create",
                        &brand,
                    )
                })
                .components(vec![ui::components::retry_dm_row(
                    &retry_token,
                    ui::Icons::for_guild_id(flow.guild_id),
                )]);
            let mut message = serenity::CreateMessage::new();
            if let Some(content) = &card.content {
                message = message.content(content.clone());
            }
            if let Some(embed) = &card.embed {
                message = message.embed(embed.clone());
            }
            if !card.components.is_empty() {
                message = message.components(card.components.clone());
            }
            if let Ok(sent) = channel_id.send_message(&http, message).await {
                data.card_authors.insert(sent.id.get(), flow.author_id);
            }
        }
        Err(_) => {}
    }
}

async fn finish_failure(
    http: &serenity::Http,
    channel_id: serenity::ChannelId,
    message_id: serenity::MessageId,
    brand: &str,
    error: &AuralixError,
) {
    edit_card(
        http,
        channel_id,
        message_id,
        ui::error(
            "create",
            brand,
            &error.to_string(),
            "Fix the problem and run `&create` again. `&self-check` can help diagnose the host.",
            "AUR-E-CRT",
        ),
    )
    .await;
}

/// Deliver a secret by DM to a specific user. On failure the payload is parked
/// in the database and `Some(token)` is returned for the retry button.
async fn deliver_secret(
    http: &serenity::Http,
    data: &Data,
    target: u64,
    title: &str,
    body: &str,
) -> AResult<Option<String>> {
    crate::commands::dm::dm_or_park(http, data, target, title, body).await
}

async fn edit_card(
    http: &serenity::Http,
    channel_id: serenity::ChannelId,
    message_id: serenity::MessageId,
    card: ui::Card,
) {
    let edit = card.apply_edit(serenity::EditMessage::new());
    let _ = channel_id.edit_message(http, message_id, edit).await;
}
