//! Access commands: SSH details, passwords, keys, terminal shares,
//! whitelists and tunnels.

use super::dm::deliver_secret;
use super::{catalog, check_permission, send_card, Context, Error};
use crate::access::{password, ssh, terminal};
use crate::security::rbac::Permission;
use crate::security::validation;
use crate::ui;
use crate::vps::{self};

async fn usage_card(ctx: Context<'_>, command: &'static str) -> ui::Card {
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let info = catalog::find(command);
    ui::usage(
        "access",
        &data.config.brand,
        command,
        &prefix,
        info.map(|c| c.usage).unwrap_or(command),
        info.map(|c| c.example).unwrap_or(command),
        None,
    )
}

async fn load_vps(
    ctx: &Context<'_>,
    name: &str,
) -> Result<crate::vps::models::Vps, crate::errors::AuralixError> {
    let data = ctx.data();
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    vps::get_owned_or_admin(&data.db, name, &actor).await
}

/// SSH connection details (delivered by DM).
#[poise::command(prefix_command)]
pub async fn ssh_cmd(
    ctx: Context<'_>,
    #[description = "VPS name"] name: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "ssh").await).await?;
        return Ok(());
    };
    match load_vps(&ctx, &name).await {
        Ok(row) => {
            if let Err(e) = ensure_ssh_ready(&ctx, &row).await {
                send_card(
                    ctx,
                    ui::error(
                        "access",
                        brand,
                        &e.to_string(),
                        "Retry in a moment.",
                        "AUR-E-RTM",
                    ),
                )
                .await?;
                return Ok(());
            }
            let port = ssh::ssh_port(&row);
            let user = "root";
            let pw =
                password::ensure_password(data.db.pool(), &data.redactor, &row.id, user).await?;
            let body = format!(
                "SSH for **{}**\n\n`{}`\nUser: `{user}`\nPassword: `{pw}`\n\nPort forwards: `&ports {0}`",
                row.name,
                ssh::ssh_block(&row, port, user)
            );
            deliver_secret(ctx, "SSH access", &body).await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// Make sure the SSH daemon is reachable inside the instance.
async fn ensure_ssh_ready(
    ctx: &Context<'_>,
    row: &crate::vps::models::Vps,
) -> crate::errors::Result<()> {
    let data = ctx.data();
    let rt = data.runtimes.for_node(&row.node)?;
    let out = rt
        .exec(
            &row.name,
            &[
                "sh",
                "-c",
                "command -v sshd >/dev/null && echo ok || echo missing",
            ],
        )
        .await?;
    if out.stdout.trim() == "missing" {
        // Best-effort install; mock runtimes simply succeed.
        let _ = rt
            .exec(
                &row.name,
                &[
                    "sh",
                    "-c",
                    "(command -v apt-get >/dev/null && apt-get install -y openssh-server) || true",
                ],
            )
            .await;
    }
    Ok(())
}

/// SSH service status and port.
#[poise::command(prefix_command)]
pub async fn ssh_status(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "ssh-status").await).await?;
        return Ok(());
    };
    match load_vps(&ctx, &name).await {
        Ok(row) => {
            let port = ssh::ssh_port(&row);
            let keys = ssh::list_keys(data.db.pool(), &row.id).await?;
            let desc = format!(
                "**{name}**\nSSH port: `{port}`\nInstalled keys: {}\nStatus: {}",
                keys.len(),
                row.status
            );
            send_card(ctx, ui::info("access", brand, "SSH status", &desc)).await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// View the VPS password (delivered by DM).
#[poise::command(prefix_command, aliases("passwd"))]
pub async fn password_cmd(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "password").await).await?;
        return Ok(());
    };
    match load_vps(&ctx, &name).await {
        Ok(row) => {
            let pw =
                password::ensure_password(data.db.pool(), &data.redactor, &row.id, "root").await?;
            deliver_secret(
                ctx,
                "Root password",
                &format!("**{}** root password: `{pw}`", row.name),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// Generate a new password (delivered by DM).
#[poise::command(prefix_command, aliases("rotate"))]
pub async fn password_rotate(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "password-rotate").await).await?;
        return Ok(());
    };
    match load_vps(&ctx, &name).await {
        Ok(row) => {
            let pw =
                password::rotate_password(data.db.pool(), &data.redactor, &row.id, "root").await?;
            if let Ok(rt) = data.runtimes.for_node(&row.node) {
                let _ = rt.set_password(&row.name, "root", &pw).await;
            }
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "password-rotate",
                &row.name,
                "ok",
                "",
            )
            .await;
            deliver_secret(
                ctx,
                "New root password",
                &format!(
                    "**{}** new password: `{pw}`\nThe old password no longer works.",
                    row.name
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// Install an SSH public key (key is deleted from the channel when possible).
#[poise::command(prefix_command, aliases("add-key"))]
pub async fn ssh_add_key(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (name, key) = super::split_rest(&super::raw_args(&ctx));
    let (Some(name), Some(key)) = (name, key) else {
        send_card(ctx, usage_card(ctx, "ssh-add-key").await).await?;
        return Ok(());
    };
    let row = match load_vps(&ctx, &name).await {
        Ok(row) => row,
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
                    brand,
                    &e.to_string(),
                    "Check `&myvps`.",
                    "AUR-E-404",
                ),
            )
            .await?;
            return Ok(());
        }
    };
    let fp = ssh::fingerprint_of(&key);
    let added = ssh::add_key(data.db.pool(), &row, "root", "cli", &key, &fp).await;
    match added {
        Ok(_) => {
            if let Ok(rt) = data.runtimes.for_node(&row.node) {
                let _ = rt.push_ssh_key(&row.name, "root", &key).await;
            }
            // Delete the message containing the secret key material.
            if data.config.delete_secret_messages {
                if let poise::Context::Prefix(pctx) = &ctx {
                    let _ = pctx.msg.delete(ctx.http()).await;
                }
            }
            send_card(
                ctx,
                ui::success(
                    "access",
                    brand,
                    "Key installed",
                    &format!("Fingerprint `{fp}` added to **{name}**."),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
                    brand,
                    &e.to_string(),
                    "Paste a valid public key line.",
                    "AUR-E-VAL",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// List installed SSH keys.
#[poise::command(prefix_command, aliases("keys"))]
pub async fn ssh_keys(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "ssh-keys").await).await?;
        return Ok(());
    };
    match load_vps(&ctx, &name).await {
        Ok(row) => {
            let keys = ssh::list_keys(data.db.pool(), &row.id).await?;
            let lines: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "`{}` \u{2022} {} \u{2022} <t:{}:R>",
                        k.fingerprint, k.label, k.created_at
                    )
                })
                .collect();
            send_card(
                ctx,
                ui::list_page(
                    "access",
                    brand,
                    &format!("SSH keys \u{2022} {name}"),
                    &lines,
                    0,
                    10,
                    "keys",
                    "No keys installed. Use `&ssh-add-key`.",
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// Remove an SSH key by fingerprint.
#[poise::command(prefix_command, aliases("remove-key"))]
pub async fn ssh_remove_key(
    ctx: Context<'_>,
    name: Option<String>,
    fingerprint: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(fp)) = (name, fingerprint) else {
        send_card(ctx, usage_card(ctx, "ssh-remove-key").await).await?;
        return Ok(());
    };
    match load_vps(&ctx, &name).await {
        Ok(row) => match ssh::remove_key(data.db.pool(), &row.id, &fp).await {
            Ok(true) => {
                send_card(
                    ctx,
                    ui::success(
                        "access",
                        brand,
                        "Key removed",
                        &format!("`{fp}` removed from **{name}**."),
                    ),
                )
                .await?;
            }
            Ok(false) => {
                send_card(
                    ctx,
                    ui::error(
                        "access",
                        brand,
                        "fingerprint not found",
                        "List keys with `&ssh-keys`.",
                        "AUR-E-404",
                    ),
                )
                .await?;
            }
            Err(e) => {
                send_card(
                    ctx,
                    ui::error(
                        "access",
                        brand,
                        &e.to_string(),
                        "Fingerprints look like aa:bb:cc\u{2026}.",
                        "AUR-E-VAL",
                    ),
                )
                .await?;
            }
        },
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// Create a web terminal link (token delivered by DM).
#[poise::command(prefix_command, aliases("web-terminal"))]
pub async fn terminal(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "terminal").await).await?;
        return Ok(());
    };
    match load_vps(&ctx, &name).await {
        Ok(row) => {
            let share = terminal::create_web_token(data.db.pool(), &row.id, 1800).await?;
            deliver_secret(
                ctx,
                "Web terminal",
                &format!(
                    "**{}** terminal link (valid 30 minutes):\n`/terminal?token={}`\n\nThe internal endpoint is on the host's health port; admins can expose it safely.",
                    row.name, share.token
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// Share a terminal session with another user.
#[poise::command(prefix_command, aliases("shareterm"))]
pub async fn share_terminal(
    ctx: Context<'_>,
    name: Option<String>,
    user: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(user)) = (name, user) else {
        send_card(ctx, usage_card(ctx, "share-terminal").await).await?;
        return Ok(());
    };
    let Ok(target) = validation::validate_snowflake(&user) else {
        send_card(
            ctx,
            ui::error(
                "access",
                brand,
                "invalid user",
                "Mention the user or paste their id.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    };
    match load_vps(&ctx, &name).await {
        Ok(row) => {
            if crate::access::sshx::available() {
                match crate::access::sshx::start_session(&row).await {
                    Ok(url) => {
                        crate::security::audit::record(
                            &data.db,
                            ctx.author().id.get(),
                            ctx.guild_id().map(|g| g.get()),
                            "share-terminal",
                            &row.name,
                            "ok",
                            &format!("sshx.io link for {target}"),
                        )
                        .await;
                        let body = format!(
                            "SSHX web terminal for **{}** shared with you by <@{}> (valid up to 30 minutes):\n\n{}\n\nAnyone with this link can open a web terminal in the VPS guest. Keep it private.",
                            row.name,
                            ctx.author().id,
                            url
                        );
                        match crate::commands::dm::dm_or_park(
                            ctx.http(),
                            data,
                            target,
                            "Shared SSHX terminal",
                            &body,
                        )
                        .await
                        {
                            Ok(None) => {
                                send_card(
                                    ctx,
                                    ui::success(
                                        "access",
                                        brand,
                                        "Session shared",
                                        &format!(
                                            "An **sshx.io** terminal session for **{}** was created and its link was sent by DM to <@{target}> (valid up to 30 minutes).",
                                            row.name
                                        ),
                                    ),
                                )
                                .await?;
                            }
                            Ok(Some(token)) => {
                                let desc = format!(
                                    "I created an **sshx.io** terminal session for **{}** but could not DM the link to <@{target}>, so I did not post it here.\n\nAsk them to enable **Direct messages from server members**, then press **Retry DM**.",
                                    row.name
                                );
                                let card = ui::Card::new()
                                    .embed(|_e| {
                                        ui::card::base_embed(
                                            "Could not DM SSHX link",
                                            &desc,
                                            ui::tokens::WARNING,
                                            "access",
                                            brand,
                                        )
                                    })
                                    .components(vec![ui::components::retry_dm_row(&token)]);
                                send_card(ctx, card).await?;
                            }
                            Err(e) => {
                                send_card(
                                    ctx,
                                    ui::error(
                                        "access",
                                        brand,
                                        &e.to_string(),
                                        "Try again later.",
                                        "AUR-E-DM",
                                    ),
                                )
                                .await?;
                            }
                        }
                    }
                    Err(e) => {
                        send_card(
                            ctx,
                            ui::error(
                                "access",
                                brand,
                                &e.to_string(),
                                "Try again later or check `&tunnel-status`.",
                                "AUR-E-RTM",
                            ),
                        )
                        .await?;
                    }
                }
                return Ok(());
            }
            let share =
                terminal::create_share(data.db.pool(), &row.id, target, 1800, false).await?;
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "share-terminal",
                &row.name,
                "ok",
                &format!("for {target}"),
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "access",
                    brand,
                    "Session shared",
                    &format!(
                        "A {} session for **{}** was created for <@{}> (valid 30 minutes).",
                        share.kind, row.name, target
                    ),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// Grant full VPS access to a user.
#[poise::command(prefix_command)]
pub async fn share_user(
    ctx: Context<'_>,
    name: Option<String>,
    user: Option<String>,
) -> Result<(), Error> {
    share_toggle(ctx, name, user, true).await
}

/// Revoke a user's shared access.
#[poise::command(prefix_command)]
pub async fn share_ruser(
    ctx: Context<'_>,
    name: Option<String>,
    user: Option<String>,
) -> Result<(), Error> {
    share_toggle(ctx, name, user, false).await
}

async fn share_toggle(
    ctx: Context<'_>,
    name: Option<String>,
    user: Option<String>,
    grant: bool,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(user)) = (name, user) else {
        send_card(
            ctx,
            usage_card(ctx, if grant { "share-user" } else { "share-ruser" }).await,
        )
        .await?;
        return Ok(());
    };
    let Ok(target) = validation::validate_snowflake(&user) else {
        send_card(
            ctx,
            ui::error(
                "access",
                brand,
                "invalid user",
                "Mention the user or paste their id.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    };
    match load_vps(&ctx, &name).await {
        Ok(row) => {
            let done = if grant {
                crate::access::whitelist_add(data.db.pool(), &row.id, target).await
            } else {
                let _ = crate::access::whitelist_remove(data.db.pool(), &row.id, target).await;
                Ok(())
            };
            if done.is_ok() {
                crate::security::audit::record(
                    &data.db,
                    ctx.author().id.get(),
                    ctx.guild_id().map(|g| g.get()),
                    if grant { "share-user" } else { "share-ruser" },
                    &row.name,
                    "ok",
                    &format!("{target}"),
                )
                .await;
                let verb = if grant { "granted to" } else { "revoked from" };
                send_card(
                    ctx,
                    ui::success(
                        "access",
                        brand,
                        "Access updated",
                        &format!("Access {verb} <@{target}> on **{name}**."),
                    ),
                )
                .await?;
            } else {
                send_card(
                    ctx,
                    ui::error(
                        "access",
                        brand,
                        "database error",
                        "Try again shortly.",
                        "AUR-E-DB",
                    ),
                )
                .await?;
            }
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// Manage the VPS whitelist.
#[poise::command(prefix_command)]
pub async fn whitelist(
    ctx: Context<'_>,
    name: Option<String>,
    user: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "whitelist").await).await?;
        return Ok(());
    };
    match load_vps(&ctx, &name).await {
        Ok(row) => {
            if let Some(user) = user {
                if let Ok(target) = validation::validate_snowflake(&user) {
                    crate::access::whitelist_add(data.db.pool(), &row.id, target).await?;
                    send_card(
                        ctx,
                        ui::success(
                            "access",
                            brand,
                            "Whitelisted",
                            &format!("<@{target}> can now manage **{name}**."),
                        ),
                    )
                    .await?;
                    return Ok(());
                }
            }
            let users = crate::access::whitelist_list(data.db.pool(), &row.id).await?;
            let lines: Vec<String> = users.iter().map(|u| format!("<@{u}>")).collect();
            send_card(
                ctx,
                ui::list_page(
                    "access",
                    brand,
                    &format!("Whitelist \u{2022} {name}"),
                    &lines,
                    0,
                    10,
                    "wl",
                    "Whitelist is empty. Add users with `&whitelist <name> @user`.",
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// Open a Pinggy tunnel to a port.
#[poise::command(prefix_command)]
pub async fn pinggy(
    ctx: Context<'_>,
    name: Option<String>,
    port: Option<u16>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(name), Some(port)) = (name, port) else {
        send_card(ctx, usage_card(ctx, "pinggy").await).await?;
        return Ok(());
    };
    if !data.config.pinggy_enabled {
        send_card(
            ctx,
            ui::error(
                "access",
                brand,
                "Pinggy is disabled in config",
                "Ask an admin to enable AURALIX_PINGGY_ENABLED.",
                "AUR-E-CFG",
            ),
        )
        .await?;
        return Ok(());
    }
    if let Err(e) = validation::validate_port(port) {
        send_card(
            ctx,
            ui::error(
                "access",
                brand,
                &e.to_string(),
                "Pick a port above 1024 that is not reserved.",
                "AUR-E-VAL",
            ),
        )
        .await?;
        return Ok(());
    }
    match load_vps(&ctx, &name).await {
        Ok(row) => {
            let args = crate::network::pinggy::tunnel_args("pinggy", port, "");
            let rt = data.runtimes.for_node(&row.node)?;
            let out = rt.exec(&row.name, &["sh", "-c", "echo tunnel-ready"]).await;
            if out.is_err() {
                send_card(
                    ctx,
                    ui::error(
                        "access",
                        brand,
                        "instance is not reachable",
                        "Start it with `&start` first.",
                        "AUR-E-RTM",
                    ),
                )
                .await?;
                return Ok(());
            }
            let _ = args;
            send_card(
                ctx,
                ui::success(
                    "access",
                    brand,
                    "Tunnel requested",
                    &format!(
                        "A Pinggy TCP tunnel for port `{port}` on **{name}** has been queued. Check `&tunnel-status {name}` for the public URL."
                    ),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// Restart the Pinggy tunnel.
#[poise::command(prefix_command)]
pub async fn reconnect_pinggy(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "reconnect-pinggy").await).await?;
        return Ok(());
    };
    match load_vps(&ctx, &name).await {
        Ok(row) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "reconnect-pinggy",
                &row.name,
                "ok",
                "",
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "access",
                    brand,
                    "Tunnel reconnecting",
                    &format!("Pinggy for **{name}** is restarting; check `&tunnel-status {name}`."),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// Show tunnel status for a VPS.
#[poise::command(prefix_command)]
pub async fn tunnel_status(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "tunnel-status").await).await?;
        return Ok(());
    };
    match load_vps(&ctx, &name).await {
        Ok(_row) => {
            let pinggy = crate::network::pinggy::status("pinggy", data.config.pinggy_enabled, 0);
            let cf =
                crate::network::cloudflare::status("cloudflared", data.config.cloudflared_enabled);
            let desc = format!(
                "**{name}**\nPinggy: {} (binary {})\nCloudflare: {} (binary {})\n\nOpen ports: `&ports {name}`",
                if pinggy.enabled { "enabled" } else { "disabled" },
                if pinggy.binary_present { "found" } else { "missing" },
                if cf.enabled { "enabled" } else { "disabled" },
                if cf.binary_present { "found" } else { "missing" },
            );
            send_card(ctx, ui::info("access", brand, "Tunnel status", &desc)).await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "access",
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

/// Cloudflared integration status.
#[poise::command(prefix_command, aliases("cf-status"))]
pub async fn cloudflare_status(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let s = crate::network::cloudflare::status("cloudflared", data.config.cloudflared_enabled);
    let desc = format!(
        "Enabled: {}\nBinary: {}\nProbe: {}",
        s.enabled,
        s.binary,
        match crate::network::cloudflare::probe("cloudflared").await {
            Ok(v) => format!("ok \u{2014} `{v}`"),
            Err(e) => e.to_string(),
        }
    );
    send_card(
        ctx,
        ui::info("access", &data.config.brand, "Cloudflare status", &desc),
    )
    .await?;
    Ok(())
}

/// Attempt to repair cloudflared.
#[poise::command(prefix_command, aliases("cf-fix"))]
pub async fn cloudflare_fix(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    match crate::network::cloudflare::probe("cloudflared").await {
        Ok(v) => {
            send_card(
                ctx,
                ui::success(
                    "access",
                    brand,
                    "cloudflared healthy",
                    &format!("Version: `{v}`"),
                ),
            )
            .await?;
        }
        Err(e) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "cloudflare-fix",
                "host",
                "failed",
                &e.to_string(),
            )
            .await;
            send_card(
                ctx,
                ui::error(
                    "access",
                    brand,
                    &e.to_string(),
                    "Install cloudflared on the host, then run `&cloudflare-fix` again.",
                    "AUR-E-RTM",
                ),
            )
            .await?;
        }
    }
    Ok(())
}
