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

/// Load a VPS for login/access commands (owner, admin, or whitelisted user).
async fn load_accessible_vps(
    ctx: &Context<'_>,
    name: &str,
) -> Result<crate::vps::models::Vps, crate::errors::AuralixError> {
    let data = ctx.data();
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    vps::get_accessible_or_admin(&data.db, name, &actor).await
}

/// SSH connection details (delivered by DM).
#[poise::command(prefix_command, rename = "ssh")]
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
    match load_accessible_vps(&ctx, &name).await {
        Ok(row) => {
            // Reachable SSH: with tunnels enabled (direct public-IP mode or
            // the Pinggy fallback) allocate/reuse the host→guest 22 forward,
            // open the public endpoint and DM the Termius-ready address plus
            // the synced root password. The container's own private IP is
            // only used when tunnels are explicitly disabled.
            if data.config.tunnels_enabled() {
                let direct = data.config.tunnel_mode() == "direct";
                let handle = send_card(
                    ctx,
                    ui::busy(
                        "access",
                        brand,
                        &format!("{}Preparing SSH access…", ui::emoji::icon_spaced("ssh")),
                        &format!(
                            "Making sure SSH is running in **{}**, then {} and sending your Termius login by DM.",
                            row.name,
                            if direct {
                                "confirming your direct public address on this host"
                            } else {
                                "opening a public tunnel to it"
                            }
                        ),
                        if direct {
                            "about 5\u{2013}20 seconds (longer the first time, while OpenSSH installs)"
                        } else {
                            "about 5\u{2013}25 seconds (longer the first time, while OpenSSH installs)"
                        },
                    ),
                )
                .await?;
                match open_tunnel(data, &row, 22).await {
                    Ok((endpoint, pw)) => {
                        let body = crate::commands::dm::tunnel_dm_body(
                            &row.name,
                            &endpoint.to_string(),
                            &endpoint.provider,
                            22,
                            pw.as_deref(),
                        );
                        match deliver_secret(ctx, "SSH access", &body).await {
                            Ok(true) => {
                                let desc = if direct {
                                    format!(
                                        "Your direct Termius address for **{}** was sent to your DMs.",
                                        row.name
                                    )
                                } else {
                                    format!(
                                        "Your public SSH tunnel address for **{}** was sent to your DMs.",
                                        row.name
                                    )
                                };
                                handle
                                    .edit(
                                        ctx,
                                        ui::success("access", brand, "SSH details sent", &desc)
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
                                            "Enable **Direct messages from server members**, then press **Retry DM** on the notice below.",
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
                        let hint = if direct {
                            "Start the VPS first (`&start`), then retry. If SSH still fails, check `&ssh-status`."
                        } else {
                            "Start the VPS first (`&start`), then retry. If the tunnel edge is unreachable, try again in a minute."
                        };
                        handle
                            .edit(
                                ctx,
                                ui::error("access", brand, &e.to_string(), hint, "AUR-E-RTM")
                                    .into_reply(),
                            )
                            .await?;
                    }
                }
                return Ok(());
            }
            let handle = send_card(
                ctx,
                ui::busy(
                    "access",
                    brand,
                    &format!("{}Preparing SSH access…", ui::emoji::icon_spaced("ssh")),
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
/// root password for SSH tunnels). Shared by `&pinggy`, `&tunnel`,
/// `&reconnect-pinggy`, `&ssh` (direct mode) and the manage panel Tunnel
/// button.
///
/// Mode selection: when `AURALIX_PUBLIC_HOST` is configured the endpoint
/// is **direct** — the already-listening-all-interfaces host→guest forward
/// is used as-is, so no tunnel process is started, any number of VPSs can
/// be exposed at once, and the address is stable. Otherwise the free
/// Pinggy SSH-tunnel fallback is used. The endpoint is a secret:
/// callers must deliver it by DM only and never log or audit it.
pub(crate) async fn open_tunnel(
    data: &crate::commands::Data,
    row: &crate::vps::models::Vps,
    guest_port: u16,
) -> crate::errors::Result<(crate::network::pinggy::Endpoint, Option<String>)> {
    let rt = data.runtimes.for_node(&row.node)?;
    // Resolve/reuse the host→guest forward first: remembered forwards keep
    // working even if the runtime API is briefly unavailable under host load.
    let map = crate::network::ports::ensure_tunnel_forward(
        data.db.pool(),
        rt.as_ref(),
        &row.id,
        &row.name,
        row.ip.as_deref(),
        guest_port,
    )
    .await?;
    let mut skip_password_sync = false;
    if guest_port == 22 {
        // Once the guest sshd has been configured for root password login the
        // result is remembered, so later presses skip runtime exec round-trips
        // when the forward already answers with an SSH banner (VPS running).
        let setup_key = format!("ssh-setup:{}", row.id);
        let setup_done = data.db.kv_get(&setup_key).await.ok().flatten().is_some();
        let answers = crate::access::ssh::local_ssh_answers(map.host_port).await;
        skip_password_sync = answers && setup_done;
        let mut ok = skip_password_sync;
        if !ok {
            match crate::access::ssh::ensure_ssh_server(rt.as_ref(), row).await {
                Ok(()) => {
                    let _ = data.db.kv_set(&setup_key, "1").await;
                    ok = true;
                    // Freshly configured: sync the stored password too.
                    skip_password_sync = false;
                }
                Err(e) => {
                    tracing::warn!(target: "access", "SSH setup for {} failed: {e}", row.name);
                    // Do not fail when sshd already answers on the forward
                    // (the runtime DB can transiently time out while the
                    // instance and its proxy device are healthy).
                    ok = answers && crate::access::ssh::local_ssh_answers(map.host_port).await;
                    skip_password_sync = ok;
                }
            }
        }
        if !ok {
            // Do not leave a host forwarder holding a port for an instance
            // that is stopped/unreachable.
            crate::network::ports::stop_host_forward(map.host_port);
            return Err(crate::errors::AuralixError::runtime(format!(
                "SSH is not answering inside {} — start the VPS first (`&start`), then try again",
                row.name
            )));
        }
    }
    let endpoint = if let Some(public_host) = data.config.public_host.as_deref() {
        // Direct: Incus proxy device is already listening on <host>:<port>.
        // Nothing to spawn, nothing to expire, nothing to rate-limit.
        crate::network::pinggy::stop_tunnel(&row.id).await;
        crate::network::pinggy::Endpoint::direct(public_host, map.host_port)
    } else {
        crate::network::pinggy::start_tunnel(
            &row.id,
            map.host_port,
            guest_port,
            data.config.pinggy_proxy.as_deref(),
        )
        .await?
    };
    let password = if guest_port == 22 {
        let pw = password::ensure_password(data.db.pool(), &data.redactor, &row.id, "root").await?;
        // Keep the guest password in sync with the stored one so the DM'd
        // password actually logs in via Termius. Skip the runtime round-trip
        // when sshd setup already succeeded and the password was synced then
        // (password changes sync through their own command).
        if !skip_password_sync {
            if let Err(e) = rt.set_password(&row.name, "root", &pw).await {
                tracing::warn!(target: "access", "set_password for tunnel failed: {e}");
            }
        }
        Some(pw)
    } else {
        None
    };
    Ok((endpoint, password))
}

/// SSH service status and port.
#[poise::command(prefix_command, rename = "ssh-status")]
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
    match load_accessible_vps(&ctx, &name).await {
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
#[poise::command(prefix_command, rename = "password", aliases("passwd"))]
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
    match load_accessible_vps(&ctx, &name).await {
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
#[poise::command(prefix_command, rename = "password-rotate", aliases("rotate"))]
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
                if rt.set_password(&row.name, "root", &pw).await.is_err() {
                    // Let the next SSH/tunnel request re-run setup and sync
                    // the stored password into the guest.
                    let _ = data.db.kv_clear(&format!("ssh-setup:{}", row.id)).await;
                }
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
#[poise::command(prefix_command, rename = "ssh-add-key", aliases("add-key"))]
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
#[poise::command(prefix_command, rename = "ssh-keys", aliases("keys"))]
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
    match load_accessible_vps(&ctx, &name).await {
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
#[poise::command(prefix_command, rename = "ssh-remove-key", aliases("remove-key"))]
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
#[poise::command(prefix_command, rename = "terminal", aliases("web-terminal"))]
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
    match load_accessible_vps(&ctx, &name).await {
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
#[poise::command(prefix_command, rename = "share-terminal", aliases("shareterm"))]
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
                        &format!("{}Starting shared SSHX terminal…", ui::emoji::icon_spaced("sshx")),
                        &format!(
                            "Opening a live browser terminal in **{}** to share with <@{target}>. The link goes to them by DM only.",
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
                                    .components(vec![ui::components::retry_dm_row(
                                        &token,
                                        ui::Icons::for_guild(ctx.guild_id()),
                                    )]);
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

/// Grant VPS login/access-tool permissions to a user.
#[poise::command(prefix_command, rename = "share-user")]
pub async fn share_user(
    ctx: Context<'_>,
    name: Option<String>,
    user: Option<String>,
) -> Result<(), Error> {
    share_toggle(ctx, name, user, true).await
}

/// Revoke a user's shared access.
#[poise::command(prefix_command, rename = "share-ruser")]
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
#[poise::command(prefix_command, rename = "whitelist")]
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
                            &format!("<@{target}> can now use access commands on **{name}**."),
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

/// Open a public tunnel to a VPS port.
///
/// `&pinggy <name>` (alias `&tunnel`) exposes the guest SSH server (port
/// 22) so the owner can connect from Termius; `&pinggy <name> <port>`
/// exposes another guest port. On hosts with a dedicated public IP
/// (`AURALIX_PUBLIC_HOST`) the address is direct and permanent; otherwise
/// a free Pinggy tunnel is opened. The address is a secret and is only
/// delivered by DM.
#[poise::command(prefix_command, rename = "pinggy", aliases("tunnel"))]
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
    if !data.config.tunnels_enabled() {
        send_card(
            ctx,
            ui::error(
                "access",
                brand,
                "Tunnels are disabled in config",
                "Ask an admin to set AURALIX_PUBLIC_HOST (direct IP mode) or enable AURALIX_PINGGY_ENABLED.",
                "AUR-E-CFG",
            ),
        )
        .await?;
        return Ok(());
    }
    if data.config.needs_tunnel_client() && !crate::network::pinggy::available() {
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
    let direct = data.config.tunnel_mode() == "direct";
    let tunnel_estimate = if direct {
        "about 5\u{2013}15 seconds (first SSH setup can take longer)"
    } else if data.config.pinggy_proxy.is_some() {
        "usually 5\u{2013}20 seconds (retries automatically once if the network is slow)"
    } else {
        "about 5\u{2013}15 seconds"
    };
    let tunnel_desc = if guest_port == 22 {
        if direct {
            format!(
                "Setting up SSH in **{}** (if needed), then confirming your direct public Termius address. It arrives by DM.",
                row.name
            )
        } else {
            format!(
                "Setting up SSH in **{}** (if needed), forwarding it, then connecting to Pinggy to get your public Termius address. The address arrives by DM.",
                row.name
            )
        }
    } else if direct {
        format!(
            "Publishing port **{guest_port}** of **{}** on this host's public address. It arrives by DM.",
            row.name
        )
    } else {
        format!(
            "Connecting to Pinggy to publish port **{guest_port}** of **{}**. The public address arrives by DM.",
            row.name
        )
    };
    let busy_title = if direct {
        format!("{}Opening direct tunnel…", ui::emoji::icon_spaced("tunnel"))
    } else {
        format!(
            "{}Connecting Pinggy tunnel…",
            ui::emoji::icon_spaced("tunnel")
        )
    };
    let handle = send_card(
        ctx,
        ui::busy("access", brand, &busy_title, &tunnel_desc, tunnel_estimate),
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
            if let Err(e) = deliver_secret(ctx, title, &body).await {
                tracing::warn!(target: "access", "tunnel DM delivery failed: {e}");
            }
            let desc = if guest_port == 22 {
                format!(
                    "A public SSH {} to **{}** is live. Your Termius host/port and login were sent to your DMs — I never post them in channels.",
                    if direct { "address" } else { "tunnel" },
                    row.name
                )
            } else {
                format!(
                    "A public {} to port **{guest_port}** on **{}** is live. The address was sent to your DMs — I never post it in channels.",
                    if direct { "address" } else { "tunnel" },
                    row.name
                )
            };
            let ok_title = if direct {
                "Tunnel live"
            } else {
                "Pinggy tunnel live"
            };
            handle
                .edit(
                    ctx,
                    ui::success("access", brand, ok_title, &desc).into_reply(),
                )
                .await?;
        }
        Err(e) => {
            let hint = if direct {
                "Start the VPS first (`&start`), then retry. If SSH still fails, check `&ssh-status`."
            } else {
                "If the tunnel edge cannot be reached from this host, try again in a minute or ask an admin to check host connectivity (or set AURALIX_PUBLIC_HOST on a host with a dedicated IP)."
            };
            handle
                .edit(
                    ctx,
                    ui::error(
                        "access",
                        brand,
                        if direct {
                            "Tunnel failed"
                        } else {
                            "Pinggy tunnel failed"
                        },
                        &format!("{e}\n\n{hint}"),
                        "AUR-E-RTM",
                    )
                    .into_reply(),
                )
                .await?;
        }
    }
    Ok(())
}

/// Restart the tunnel (fresh Pinggy address, or the same stable direct
/// address, delivered by DM).
#[poise::command(
    prefix_command,
    rename = "reconnect-pinggy",
    aliases("reconnect-tunnel")
)]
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
    if !data.config.tunnels_enabled() {
        send_card(
            ctx,
            ui::error(
                "access",
                brand,
                "Tunnels are disabled in config",
                "Ask an admin to set AURALIX_PUBLIC_HOST (direct IP mode) or enable AURALIX_PINGGY_ENABLED.",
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
    // In direct mode there is no tunnel process and the allocated host
    // port is reused, so this simply re-confirms the same stable address.
    crate::network::pinggy::stop_tunnel(&row.id).await;
    let direct = data.config.tunnel_mode() == "direct";
    let reconnect_estimate = if direct {
        "about 5\u{2013}15 seconds"
    } else if data.config.pinggy_proxy.is_some() {
        "usually 5\u{2013}20 seconds (retries automatically once if the network is slow)"
    } else {
        "about 5\u{2013}15 seconds"
    };
    let (busy_title, busy_desc) = if direct {
        (
            format!("{}Confirming direct SSH address…", ui::emoji::icon_spaced("tunnel")),
            format!(
                "Re-confirming your direct SSH address for **{}** (it stays the same). It arrives by DM.",
                row.name
            ),
        )
    } else {
        (
            format!("{}Reconnecting Pinggy tunnel…", ui::emoji::icon_spaced("tunnel")),
            format!(
                "Closing the old tunnel to **{}** and opening a fresh public SSH address. It arrives by DM.",
                row.name
            ),
        )
    };
    let handle = send_card(
        ctx,
        ui::busy("access", brand, &busy_title, &busy_desc, reconnect_estimate),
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
            let dm_title = if direct {
                "Direct SSH address — Termius"
            } else {
                "Pinggy tunnel — Termius SSH"
            };
            if let Err(e) = deliver_secret(ctx, dm_title, &body).await {
                tracing::warn!(target: "access", "reconnect-pinggy DM delivery failed: {e}");
            }
            let desc = if direct {
                format!(
                    "Your direct SSH address for **{}** is confirmed (it never changes while the VPS runs). It was sent to your DMs.",
                    row.name
                )
            } else {
                format!(
                    "A fresh public SSH tunnel for **{}** is live. The new Termius address was sent to your DMs.",
                    row.name
                )
            };
            handle
                .edit(
                    ctx,
                    ui::success("access", brand, "Tunnel refreshed", &desc).into_reply(),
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
                        if direct {
                            "Tunnel reconnect failed"
                        } else {
                            "Pinggy reconnect failed"
                        },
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
#[poise::command(prefix_command, rename = "tunnel-status")]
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
    match load_accessible_vps(&ctx, &name).await {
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
            let mode = data.config.tunnel_mode();
            let tunnel_line = if mode == "direct" {
                // Direct mode needs no tunnel process: report whether a
                // stable host port has been allocated for SSH yet. Neither
                // the host port nor the public host is printed here.
                match crate::network::ports::saved_forward_port(data.db.pool(), &row.id, 22).await
                {
                    Some(_) => {
                        "direct on this host's public IP; SSH port allocated (stable address is in the owner's DMs from `&ssh`)".to_string()
                    }
                    None => {
                        format!("direct on this host's public IP; run `&ssh {name}` to allocate your stable Termius address")
                    }
                }
            } else {
                match crate::network::pinggy::active_tunnel(&row.id) {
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
                }
            };
            let desc = format!(
                "**{name}**\nMode: {mode}\nPinggy fallback: {} (ssh client {})\nTunnel: {tunnel_line}\nCloudflare: {} (binary {})\n\nOpen ports: `&ports {name}`",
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
#[poise::command(prefix_command, rename = "cloudflare-status", aliases("cf-status"))]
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
#[poise::command(prefix_command, rename = "cloudflare-fix", aliases("cf-fix"))]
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{VmRuntime, VmSpec};

    fn sample_row() -> crate::vps::models::Vps {
        crate::vps::models::Vps {
            id: "vps-direct-1".into(),
            name: "web-direct-1".into(),
            owner_id: 1,
            guild_id: None,
            node: "local".into(),
            runtime: "mock".into(),
            image: "img".into(),
            os: "debian-12".into(),
            status: "running".into(),
            cpu: 1,
            memory_mb: 512,
            disk_gb: 10,
            ip: Some("10.0.0.9".into()),
            port: None,
            meta: "{}".into(),
            created_at: 0,
            updated_at: 0,
            expires_at: None,
            suspended: false,
            source: "free".into(),
            cpu_pct: 0.0,
            mem_pct: 0.0,
            disk_pct: 0.0,
        }
    }

    #[tokio::test]
    async fn open_tunnel_direct_mode_is_stable_and_needs_no_tunnel_process() {
        // 203.0.113.0/24 is TEST-NET-3 (documentation range): routable
        // shape, guaranteed never a real host.
        std::env::set_var("DISCORD_TOKEN", "test-token-1234567890-abcdefghij");
        std::env::set_var("AURALIX_PUBLIC_HOST", "203.0.113.10");
        std::env::set_var("AURALIX_RUNTIME", "mock");
        let cfg = std::sync::Arc::new(crate::config::Config::from_env().unwrap());
        assert!(cfg.public_host.is_some());
        assert_eq!(cfg.tunnel_mode(), "direct");
        assert!(!cfg.needs_tunnel_client());

        let mock = std::sync::Arc::new(crate::runtime::mock::MockRuntime::new());
        mock.create(&VmSpec {
            name: "web-direct-1".into(),
            image: "i".into(),
            os: "debian-12".into(),
            cpu: 1,
            memory_mb: 512,
            disk_gb: 10,
            kvm: false,
            node: "local".into(),
        })
        .await
        .unwrap();
        let mut registry = crate::runtime::RuntimeRegistry::new();
        let dyn_mock: std::sync::Arc<dyn VmRuntime> = mock.clone();
        registry.register("local", dyn_mock);

        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        let data = crate::commands::Data {
            config: cfg,
            db,
            runtimes: std::sync::Arc::new(registry),
            redactor: std::sync::Arc::new(crate::security::redaction::Redactor::new()),
            started_at: chrono::Utc::now(),
            prefixes: std::sync::Arc::new(parking_lot::RwLock::new(
                std::collections::HashMap::new(),
            )),
            card_authors: std::sync::Arc::new(dashmap::DashMap::new()),
        };

        let row = sample_row();
        let (endpoint, password) = open_tunnel(&data, &row, 22).await.unwrap();
        assert_eq!(endpoint.provider, "Direct");
        assert_eq!(endpoint.host, "203.0.113.10");
        assert!(endpoint.port >= 20000);
        assert!(password.is_some_and(|pw| !pw.is_empty()));
        // No Pinggy tunnel process was registered...
        assert!(crate::network::pinggy::active_tunnel(&row.id).is_none());
        // ...and the allocated forward is remembered for reuse.
        assert_eq!(
            crate::network::ports::saved_forward_port(data.db.pool(), &row.id, 22).await,
            Some(endpoint.port)
        );

        // Second open reuses the same stable address (permanent SSH).
        let (again, _) = open_tunnel(&data, &row, 22).await.unwrap();
        assert_eq!(again, endpoint);

        std::env::remove_var("AURALIX_PUBLIC_HOST");
    }

    #[tokio::test]
    #[ignore = "live host probe; requires incus + tor + live db"]
    async fn live_pinggy_mode_open_tunnel_smoke() {
        std::env::set_var("DISCORD_TOKEN", "test-token-1234567890-abcdefghij");
        std::env::remove_var("AURALIX_PUBLIC_HOST");
        std::env::set_var("AURALIX_RUNTIME", "incus");
        std::env::set_var(
            "AURALIX_DATABASE_URL",
            "sqlite:///root/auralix-vps/data/auralix.db",
        );
        std::env::set_var("AURALIX_PINGGY_PROXY", "127.0.0.1:9050");
        let cfg = std::sync::Arc::new(crate::config::Config::from_env().unwrap());
        assert_eq!(cfg.tunnel_mode(), "pinggy");
        let db = crate::db::Db::connect(&cfg.database_url).await.unwrap();
        let redactor = std::sync::Arc::new(crate::security::redaction::Redactor::new());
        let mut registry = crate::runtime::RuntimeRegistry::new();
        registry.register(
            "local",
            std::sync::Arc::new(crate::runtime::incus::new(
                &cfg.incus_bin,
                cfg.runtime_timeout,
                redactor.clone(),
            )),
        );
        let data = crate::commands::Data {
            config: cfg,
            db,
            runtimes: std::sync::Arc::new(registry),
            redactor,
            started_at: chrono::Utc::now(),
            prefixes: std::sync::Arc::new(parking_lot::RwLock::new(
                std::collections::HashMap::new(),
            )),
            card_authors: std::sync::Arc::new(dashmap::DashMap::new()),
        };
        // The owning user's current VPS must yield a reachable SSH endpoint.
        for name in ["daman-jot-vps-3"] {
            let row = crate::vps::repo::get(data.db.pool(), name)
                .await
                .unwrap()
                .expect("row");
            let started = std::time::Instant::now();
            let (endpoint, pw) = open_tunnel(&data, &row, 22).await.expect("tunnel");
            let elapsed = started.elapsed();
            assert_eq!(endpoint.provider, "Pinggy");
            assert!(endpoint.port >= 22);
            assert!(pw.is_some());
            // The remembered value is the stable host-side forward port
            // (reused across tunnel openings), not Pinggy's ephemeral port.
            let mapped =
                crate::network::ports::saved_forward_port(data.db.pool(), &row.id, 22).await;
            assert!(mapped.is_some_and(|p| p >= 20000));
            // Connect to the public endpoint through Tor (the only egress
            // path from this host) and verify the guest sshd banner.
            let mut child = tokio::process::Command::new("nc")
                .args([
                    "-X",
                    "5",
                    "-x",
                    "127.0.0.1:9050",
                    &endpoint.host,
                    &endpoint.port.to_string(),
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .expect("nc");
            let mut stdout = child.stdout.take().expect("stdout");
            let mut buf = [0u8; 64];
            let mut total = 0usize;
            use tokio::io::AsyncReadExt;
            let read = tokio::time::timeout(std::time::Duration::from_secs(20), async {
                while total < buf.len() {
                    match stdout.read(&mut buf[total..]).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => total += n,
                    }
                    if buf[..total].windows(1).any(|w| w == b"\n") {
                        break;
                    }
                }
            })
            .await;
            let banner = String::from_utf8_lossy(&buf[..total]).into_owned();
            let _ = child.kill().await;
            let _ = child.wait().await;
            crate::network::pinggy::stop_tunnel(&row.id).await;
            println!(
                "LIVE {name}: provider={} in {elapsed:?} banner={:?}",
                endpoint.provider,
                banner.trim(),
            );
            assert!(
                read.is_ok() && banner.starts_with("SSH-2.0"),
                "public endpoint for {name} did not serve SSH: {banner:?}"
            );
        }
    }
}
