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
            let handle = send_card(
                ctx,
                ui::busy(
                    "access",
                    brand,
                    "\u{1F511} Preparing SSH access\u{2026}",
                    &format!(
                        "Making sure the SSH server is installed and running in **{}**, then sending your login details by DM.",
                        row.name
                    ),
                    "about 10\u{2013}30 seconds (longer the first time, while OpenSSH installs)",
                ),
            )
            .await?;
            if let Err(e) = ensure_ssh_ready(&ctx, &row).await {
                handle
                    .edit(
                        ctx,
                        ui::error(
                            "access",
                            brand,
                            &e.to_string(),
                            "Retry in a moment.",
                            "AUR-E-RTM",
                        )
                        .into_reply(),
                    )
                    .await?;
                return Ok(());
            }
            let port = ssh::ssh_port(&row);
            let user = "root";
            let pw = match password::ensure_password(data.db.pool(), &data.redactor, &row.id, user)
                .await
            {
                Ok(pw) => pw,
                Err(e) => {
                    handle
                        .edit(
                            ctx,
                            ui::error(
                                "access",
                                brand,
                                &e.to_string(),
                                "Retry in a moment.",
                                "AUR-E-RTM",
                            )
                            .into_reply(),
                        )
                        .await?;
                    return Ok(());
                }
            };
            let body = format!(
                "SSH for **{}**\n\n`{}`\nUser: `{user}`\nPassword: `{pw}`\n\nPort forwards: `&ports {0}`",
                row.name,
                ssh::ssh_block(&row, port, user)
            );
            match deliver_secret(ctx, "SSH access", &body).await {
                Ok(true) => {
                    handle
                        .edit(
                            ctx,
                            ui::success(
                                "access",
                                brand,
                                "SSH details sent",
                                &format!(
                                    "Connection details for **{}** were sent to your DMs.",
                                    row.name
                                ),
                            )
                            .into_reply(),
                        )
                        .await?;
                }
                Ok(false) => {
                    handle
                        .edit(
                            ctx,
                            ui::info(
                                "access",
                                brand,
                                "Could not DM SSH details",
                                "Enable **Direct messages from server members**, then use **Retry DM** on the notice below.",
                            )
                            .into_reply(),
                        )
                        .await?;
                }
                Err(e) => {
                    handle
                        .edit(
                            ctx,
                            ui::error(
                                "access",
                                brand,
                                &e.to_string(),
                                "Retry in a moment.",
                                "AUR-E-RTM",
                            )
                            .into_reply(),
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
    crate::access::ssh::ensure_ssh_server(rt.as_ref(), row).await
}

/// Open a public tunnel to a guest port and return the endpoint (plus the
/// root password for SSH tunnels). Shared by `&pinggy`, `&reconnect-pinggy`
/// and the manage panel Pinggy button. The endpoint is a secret: callers
/// must deliver it by DM only and never log or audit it.
pub(crate) async fn open_tunnel(
    data: &crate::commands::Data,
    row: &crate::vps::models::Vps,
    guest_port: u16,
) -> crate::errors::Result<(crate::network::pinggy::Endpoint, Option<String>)> {
    let rt = data.runtimes.for_node(&row.node)?;
    rt.exec(&row.name, &["sh", "-c", "echo ready"])
        .await
        .map_err(|_| {
            crate::errors::AuralixError::runtime(format!(
                "instance {} is not reachable — start it first, then try again",
                row.name
            ))
        })?;
    if guest_port == 22 {
        // Termius needs a listening sshd that accepts root password login.
        crate::access::ssh::ensure_ssh_server(rt.as_ref(), row).await?;
    }
    let map = crate::network::ports::ensure_tunnel_forward(
        data.db.pool(),
        rt.as_ref(),
        &row.id,
        &row.name,
        guest_port,
    )
    .await?;
    let endpoint = crate::network::pinggy::start_tunnel(
        &row.id,
        map.host_port,
        guest_port,
        data.config.pinggy_proxy.as_deref(),
    )
    .await?;
    let password = if guest_port == 22 {
        let pw = password::ensure_password(data.db.pool(), &data.redactor, &row.id, "root").await?;
        // Keep the guest password in sync with the stored one so the DM'd
        // password actually logs in via Termius.
        if let Err(e) = rt.set_password(&row.name, "root", &pw).await {
            tracing::warn!(target: "access", "set_password for tunnel failed: {e}");
        }
        Some(pw)
    } else {
        None
    };
    Ok((endpoint, password))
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
                let handle = send_card(
                    ctx,
                    ui::busy(
                        "access",
                        brand,
                        "\u{1F310} Starting shared SSHX terminal\u{2026}",
                        &format!(
                            "Opening a live browser terminal in **{}** to share with <@{target}>. The \u{1F510} link goes to them by DM only.",
                            row.name
                        ),
                        "about 5\u{2013}15 seconds",
                    ),
                )
                .await?;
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
                                handle
                                    .edit(
                                        ctx,
                                        ui::success(
                                            "access",
                                            brand,
                                            "Session shared",
                                            &format!(
                                                "An **sshx.io** terminal session for **{}** was created and its link was sent by DM to <@{target}> (valid up to 30 minutes).",
                                                row.name
                                            ),
                                        )
                                        .into_reply(),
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
                                handle.edit(ctx, card.into_reply()).await?;
                            }
                            Err(e) => {
                                handle
                                    .edit(
                                        ctx,
                                        ui::error(
                                            "access",
                                            brand,
                                            &e.to_string(),
                                            "Try again later.",
                                            "AUR-E-DM",
                                        )
                                        .into_reply(),
                                    )
                                    .await?;
                            }
                        }
                    }
                    Err(e) => {
                        handle
                            .edit(
                                ctx,
                                ui::error(
                                    "access",
                                    brand,
                                    &e.to_string(),
                                    "Try again later or check `&tunnel-status`.",
                                    "AUR-E-RTM",
                                )
                                .into_reply(),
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

/// Open a public Pinggy TCP tunnel to a VPS port.
///
/// `&pinggy <name>` exposes the guest SSH server (port 22) so the owner can
/// connect from Termius; `&pinggy <name> <port>` exposes another guest port.
/// The public address is a secret and is only delivered by DM.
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
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "pinggy").await).await?;
        return Ok(());
    };
    // No port = SSH for Termius. Port 22 is allowed explicitly; any other
    // privileged/reserved port is refused.
    let guest_port = port.unwrap_or(22);
    if guest_port != 22 {
        if let Err(e) = validation::validate_port(guest_port) {
            send_card(
                ctx,
                ui::error(
                    "access",
                    brand,
                    &e.to_string(),
                    "Pick a port above 1024 that is not reserved, or omit the port for SSH.",
                    "AUR-E-VAL",
                ),
            )
            .await?;
            return Ok(());
        }
    }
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
    if !crate::network::pinggy::available() {
        send_card(
            ctx,
            ui::error(
                "access",
                brand,
                "Tunnel client unavailable",
                "The `ssh` client is not installed on this host. An admin can install `openssh-client` and retry.",
                "AUR-E-CFG",
            ),
        )
        .await?;
        return Ok(());
    }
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
    let tunnel_estimate = if data.config.pinggy_proxy.is_some() {
        "usually 5\u{2013}20 seconds (retries automatically once if the network is slow)"
    } else {
        "about 5\u{2013}15 seconds"
    };
    let tunnel_desc = if guest_port == 22 {
        format!(
            "Setting up SSH in **{}** (if needed), forwarding it, then connecting to Pinggy to get your public Termius address. The address arrives by DM.",
            row.name
        )
    } else {
        format!(
            "Connecting to Pinggy to publish port **{guest_port}** of **{}**. The public address arrives by DM.",
            row.name
        )
    };
    let handle = send_card(
        ctx,
        ui::busy(
            "access",
            brand,
            "\u{1F517} Connecting Pinggy tunnel\u{2026}",
            &tunnel_desc,
            tunnel_estimate,
        ),
    )
    .await?;
    match open_tunnel(data, &row, guest_port).await {
        Ok((endpoint, pw)) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "pinggy",
                &row.name,
                "ok",
                &format!(
                    "guest port {guest_port} via {}; endpoint withheld",
                    endpoint.provider
                ),
            )
            .await;
            let body = crate::commands::dm::tunnel_dm_body(
                &row.name,
                &endpoint.to_string(),
                &endpoint.provider,
                guest_port,
                pw.as_deref(),
            );
            let title = if guest_port == 22 {
                "Pinggy tunnel — Termius SSH"
            } else {
                "Pinggy tunnel"
            };
            if let Err(e) = deliver_secret(ctx, title, &body).await {
                tracing::warn!(target: "access", "pinggy DM delivery failed: {e}");
            }
            let desc = if guest_port == 22 {
                format!(
                    "A public SSH tunnel to **{}** is live. Your Termius host/port and login were sent to your DMs — I never post them in channels.",
                    row.name
                )
            } else {
                format!(
                    "A public tunnel to port **{guest_port}** on **{}** is live. The address was sent to your DMs — I never post it in channels.",
                    row.name
                )
            };
            handle
                .edit(
                    ctx,
                    ui::success("access", brand, "Pinggy tunnel live", &desc).into_reply(),
                )
                .await?;
        }
        Err(e) => {
            handle
                .edit(
                    ctx,
                    ui::error(
                        "access",
                        brand,
                        "Pinggy tunnel failed",
                        &format!(
                            "{e}\n\nIf the tunnel edge cannot be reached from this host, try again in a minute or ask an admin to check host connectivity."
                        ),
                        "AUR-E-RTM",
                    )
                    .into_reply(),
                )
                .await?;
        }
    }
    Ok(())
}

/// Restart the Pinggy tunnel (fresh public address, delivered by DM).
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
    // Reconnect the SSH tunnel (port 22), replacing any existing one.
    crate::network::pinggy::stop_tunnel(&row.id).await;
    let reconnect_estimate = if data.config.pinggy_proxy.is_some() {
        "usually 5\u{2013}20 seconds (retries automatically once if the network is slow)"
    } else {
        "about 5\u{2013}15 seconds"
    };
    let handle = send_card(
        ctx,
        ui::busy(
            "access",
            brand,
            "\u{1F517} Reconnecting Pinggy tunnel\u{2026}",
            &format!(
                "Closing the old tunnel to **{}** and opening a fresh public SSH address. It arrives by DM.",
                row.name
            ),
            reconnect_estimate,
        ),
    )
    .await?;
    match open_tunnel(data, &row, 22).await {
        Ok((endpoint, pw)) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "reconnect-pinggy",
                &row.name,
                "ok",
                &format!("guest port 22 via {}; endpoint withheld", endpoint.provider),
            )
            .await;
            let body = crate::commands::dm::tunnel_dm_body(
                &row.name,
                &endpoint.to_string(),
                &endpoint.provider,
                22,
                pw.as_deref(),
            );
            if let Err(e) = deliver_secret(ctx, "Pinggy tunnel — Termius SSH", &body).await {
                tracing::warn!(target: "access", "reconnect-pinggy DM delivery failed: {e}");
            }
            handle
                .edit(
                    ctx,
                    ui::success(
                        "access",
                        brand,
                        "Tunnel refreshed",
                        &format!(
                            "A fresh public SSH tunnel for **{}** is live. The new Termius address was sent to your DMs.",
                            row.name
                        ),
                    )
                    .into_reply(),
                )
                .await?;
        }
        Err(e) => {
            handle
                .edit(
                    ctx,
                    ui::error(
                        "access",
                        brand,
                        "Pinggy reconnect failed",
                        &e.to_string(),
                        "AUR-E-RTM",
                    )
                    .into_reply(),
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
        Ok(row) => {
            let pinggy = crate::network::pinggy::status(
                "ssh",
                data.config.pinggy_enabled,
                crate::network::pinggy::active_count(),
            );
            let cf =
                crate::network::cloudflare::status("cloudflared", data.config.cloudflared_enabled);
            // The public address is a secret and is never shown here — it
            // only ever goes to the owner's DMs.
            let tunnel_line = match crate::network::pinggy::active_tunnel(&row.id) {
                Some(info) => {
                    let started = chrono::DateTime::from_timestamp(info.started_at, 0)
                        .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
                        .unwrap_or_else(|| info.started_at.to_string());
                    format!(
                        "active via {} to guest port {} (since {started}); address is in the owner's DMs",
                        info.provider, info.guest_port
                    )
                }
                None => format!("none — run `&pinggy {name}` to open one"),
            };
            let desc = format!(
                "**{name}**\nPinggy: {} (ssh client {})\nTunnel: {tunnel_line}\nCloudflare: {} (binary {})\n\nOpen ports: `&ports {name}`",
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
