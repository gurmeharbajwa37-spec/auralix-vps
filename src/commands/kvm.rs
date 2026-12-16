//! KVM virtual machine administration commands.
//!
//! All handlers act on the real runtime abstraction; they never fabricate a
//! result when the host or guest cannot answer.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use super::{catalog, check_permission, send_card, Context, Error};
use crate::runtime::VmRuntime;
use crate::security::rbac::Permission;
use crate::ui;
use crate::vps::models::Vps;
use crate::vps::repo;

async fn usage_card(ctx: Context<'_>, command: &'static str) -> ui::Card {
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let info = catalog::find(command);
    ui::usage(
        "kvm",
        &data.config.brand,
        command,
        &prefix,
        info.map(|c| c.usage).unwrap_or(command),
        info.map(|c| c.example).unwrap_or(command),
        None,
    )
}

async fn load_target(
    ctx: Context<'_>,
    name: Option<&str>,
    command: &'static str,
) -> Result<Option<(Vps, Arc<dyn VmRuntime>)>, Error> {
    let data = ctx.data();
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, command).await).await?;
        return Ok(None);
    };
    let Some(row) = repo::get(data.db.pool(), name).await? else {
        send_card(
            ctx,
            ui::error(
                "kvm",
                &data.config.brand,
                &format!("No VPS named `{name}`"),
                "Check `&myvps` or `&list-all` for the instance name.",
                "AUR-E-404",
            ),
        )
        .await?;
        return Ok(None);
    };
    let runtime = match data.runtimes.for_node(&row.node) {
        Ok(rt) => rt,
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "kvm",
                    &data.config.brand,
                    &e.to_string(),
                    "Verify the node runtime is registered.",
                    "AUR-E-RTM",
                ),
            )
            .await?;
            return Ok(None);
        }
    };
    Ok(Some((row, runtime)))
}

async fn require_kvm(
    ctx: Context<'_>,
    runtime: &Arc<dyn VmRuntime>,
    name: &str,
) -> Result<bool, Error> {
    match runtime.info(name).await {
        Ok(inst) if inst.kvm => Ok(true),
        Ok(_) => {
            send_card(
                ctx,
                ui::error(
                    "kvm",
                    &ctx.data().config.brand,
                    "That instance is a container, not a KVM virtual machine",
                    "KVM-only diagnostics need an instance created as Virtual machine (KVM).",
                    "AUR-E-KVM",
                ),
            )
            .await?;
            Ok(false)
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "kvm",
                    &ctx.data().config.brand,
                    &e.to_string(),
                    "Check `&kvm-list` and node connectivity.",
                    "AUR-E-RTM",
                ),
            )
            .await?;
            Ok(false)
        }
    }
}

fn cpu_virt_flags() -> Option<Vec<String>> {
    let text = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    let line = text.lines().find(|l| l.starts_with("flags"))?;
    let mut flags = Vec::new();
    for token in line.split_whitespace() {
        if matches!(token, "vmx" | "svm") && !flags.iter().any(|f| f == token) {
            flags.push(token.to_string());
        }
    }
    Some(flags)
}

/// List KVM virtual machines visible to the registered runtimes.
#[poise::command(prefix_command, rename = "kvm-list", aliases("vms"))]
pub async fn kvm_list(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let mut seen = std::collections::HashSet::new();
    let mut lines = Vec::new();
    for (node, _kind) in data.runtimes.node_kinds() {
        let runtime = match data.runtimes.for_node(&node) {
            Ok(rt) => rt,
            Err(_) => continue,
        };
        match runtime.list().await {
            Ok(instances) => {
                for inst in instances.into_iter().filter(|i| i.kvm) {
                    if !seen.insert(inst.name.clone()) {
                        continue;
                    }
                    let ip = inst.ip.as_deref().unwrap_or("no address");
                    lines.push(format!(
                        "**{}** \u{2022} {} \u{2022} `{}` \u{2022} node `{}`",
                        inst.name, inst.status, ip, node
                    ));
                }
            }
            Err(e) => lines.push(format!("**{node}** \u{2014} list failed: {e}")),
        }
    }
    let desc = if lines.is_empty() {
        "No KVM virtual machines found. Create one with `&create` and choose Virtual machine (KVM)."
            .to_string()
    } else {
        lines.join("\n")
    };
    send_card(
        ctx,
        ui::info("kvm", &data.config.brand, "KVM virtual machines", &desc),
    )
    .await?;
    Ok(())
}

/// Show one KVM instance's live status.
#[poise::command(prefix_command, rename = "kvm-status")]
pub async fn kvm_status(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let Some((row, runtime)) = load_target(ctx, name.as_deref(), "kvm-status").await? else {
        return Ok(());
    };
    let card = match runtime.info(&row.name).await {
        Ok(inst) if inst.kvm => ui::info(
            "kvm",
            &ctx.data().config.brand,
            &format!("KVM status \u{2022} {}", row.name),
            &format!(
                "Status: **{}**\nIP: `{}`\nNode: `{}`\nRuntime: `{}`\nKind: KVM virtual machine",
                inst.status,
                inst.ip.as_deref().unwrap_or("not assigned"),
                row.node,
                row.runtime
            ),
        ),
        Ok(_) => ui::error(
            "kvm",
            &ctx.data().config.brand,
            &format!("`{}` is a container", row.name),
            "Use `&vpsinfo` for containers.",
            "AUR-E-KVM",
        ),
        Err(e) => ui::error(
            "kvm",
            &ctx.data().config.brand,
            &e.to_string(),
            "Check `&kvm-list` and node connectivity.",
            "AUR-E-RTM",
        ),
    };
    send_card(ctx, card).await?;
    Ok(())
}

/// Restart and refresh one KVM machine to recover it.
#[poise::command(prefix_command, rename = "kvm-repair")]
pub async fn kvm_repair(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let Some((row, runtime)) = load_target(ctx, name.as_deref(), "kvm-repair").await? else {
        return Ok(());
    };
    if !require_kvm(ctx, &runtime, &row.name).await? {
        return Ok(());
    }
    let data = ctx.data();
    let card = match runtime.restart(&row.name).await {
        Ok(()) => {
            repo::set_status(data.db.pool(), &row.id, "running").await?;
            if let Ok(inst) = runtime.info(&row.name).await {
                if let Some(ip) = inst.ip.as_deref() {
                    repo::set_address(data.db.pool(), &row.id, ip, row.port).await?;
                }
            }
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "kvm-repair",
                &row.name,
                "ok",
                "",
            )
            .await;
            ui::success(
                "kvm",
                &data.config.brand,
                "KVM repaired",
                &format!(
                    "**{}** restarted and its live state was refreshed.",
                    row.name
                ),
            )
        }
        Err(e) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "kvm-repair",
                &row.name,
                "failed",
                "",
            )
            .await;
            ui::error(
                "kvm",
                &data.config.brand,
                &e.to_string(),
                "Check the node daemon and the instance console.",
                "AUR-E-RTM",
            )
        }
    };
    send_card(ctx, card).await?;
    Ok(())
}

/// Restart a KVM machine and wait for it to regain an IP address.
#[poise::command(prefix_command, rename = "kvm-network-repair")]
pub async fn kvm_network_repair(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let Some((row, runtime)) = load_target(ctx, name.as_deref(), "kvm-network-repair").await?
    else {
        return Ok(());
    };
    if !require_kvm(ctx, &runtime, &row.name).await? {
        return Ok(());
    }
    let data = ctx.data();
    let card = match runtime.restart(&row.name).await {
        Ok(()) => {
            repo::set_status(data.db.pool(), &row.id, "running").await?;
            match runtime.wait_ip(&row.name, Duration::from_secs(60)).await {
                Ok(ip) => {
                    repo::set_address(data.db.pool(), &row.id, &ip, row.port).await?;
                    crate::security::audit::record(
                        &data.db,
                        ctx.author().id.get(),
                        ctx.guild_id().map(|g| g.get()),
                        "kvm-network-repair",
                        &row.name,
                        "ok",
                        "",
                    )
                    .await;
                    ui::success(
                        "kvm",
                        &data.config.brand,
                        "KVM network repaired",
                        &format!("**{}** restarted and reported `{ip}`.", row.name),
                    )
                }
                Err(e) => {
                    crate::security::audit::record(
                        &data.db,
                        ctx.author().id.get(),
                        ctx.guild_id().map(|g| g.get()),
                        "kvm-network-repair",
                        &row.name,
                        "failed",
                        "",
                    )
                    .await;
                    ui::error(
                        "kvm",
                        &data.config.brand,
                        &e.to_string(),
                        "The machine restarted but did not report an address in time; check the NIC config.",
                        "AUR-E-NET",
                    )
                }
            }
        }
        Err(e) => ui::error(
            "kvm",
            &data.config.brand,
            &e.to_string(),
            "Check the node daemon and the instance console.",
            "AUR-E-RTM",
        ),
    };
    send_card(ctx, card).await?;
    Ok(())
}

/// Check whether the QEMU guest agent is active inside a KVM machine.
#[poise::command(prefix_command, rename = "kvm-qga-check")]
pub async fn kvm_qga_check(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let Some((row, runtime)) = load_target(ctx, name.as_deref(), "kvm-qga-check").await? else {
        return Ok(());
    };
    if !require_kvm(ctx, &runtime, &row.name).await? {
        return Ok(());
    }
    let data = ctx.data();
    let card = match runtime
        .exec(&row.name, &["systemctl", "is-active", "qemu-guest-agent"])
        .await
    {
        Ok(out) => {
            let state = out.stdout.trim();
            if out.ok() && state == "active" {
                ui::success(
                    "kvm",
                    &data.config.brand,
                    "QEMU guest agent active",
                    &format!("`qemu-guest-agent` is **active** inside **{}**.", row.name),
                )
            } else {
                let detail = if state.is_empty() {
                    out.stderr.trim()
                } else {
                    state
                };
                ui::info(
                    "kvm",
                    &data.config.brand,
                    "QEMU guest agent not active",
                    &format!(
                        "`qemu-guest-agent` did not report active inside **{}** (exit {}).\n{}",
                        row.name,
                        out.code,
                        if detail.is_empty() {
                            "No output from the guest."
                        } else {
                            detail
                        }
                    ),
                )
            }
        }
        Err(e) => ui::error(
            "kvm",
            &data.config.brand,
            &e.to_string(),
            "Ensure the machine is running and reachable from the node.",
            "AUR-E-RTM",
        ),
    };
    send_card(ctx, card).await?;
    Ok(())
}

/// Verify host KVM capabilities.
#[poise::command(prefix_command, rename = "kvm-selftest")]
pub async fn kvm_selftest(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let has_dev_kvm = Path::new("/dev/kvm").exists();
    let daemon = match data.runtimes.for_node("local") {
        Ok(rt) => match rt.ping().await {
            Ok(()) => format!("**{}** daemon reachable", rt.kind().as_str()),
            Err(e) => format!("daemon probe failed: {e}"),
        },
        Err(e) => format!("no local runtime: {e}"),
    };
    let cpu = match cpu_virt_flags() {
        Some(flags) if !flags.is_empty() => format!("`{}` flag present", flags.join("`, `")),
        Some(_) => "no `vmx`/`svm` flag in /proc/cpuinfo".to_string(),
        None => "could not read /proc/cpuinfo".to_string(),
    };
    let desc = format!(
        "Runtime: **{}**\nDaemon: {daemon}\n`/dev/kvm`: {}\nCPU virtualization: {cpu}",
        data.runtimes.local_kind().as_str(),
        if has_dev_kvm { "present" } else { "missing" }
    );
    send_card(
        ctx,
        ui::info("kvm", &data.config.brand, "KVM self-test", &desc),
    )
    .await?;
    Ok(())
}

/// Check host CPU virtualization support.
#[poise::command(prefix_command, rename = "kvm-cpu-check")]
pub async fn kvm_cpu_check(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let card = match cpu_virt_flags() {
        Some(flags) if !flags.is_empty() => ui::success(
            "kvm",
            &data.config.brand,
            "CPU virtualization supported",
            &format!(
                "Hardware virtualization flag(s) detected in `/proc/cpuinfo`: `{}`.",
                flags.join("`, `")
            ),
        ),
        Some(_) => ui::info(
            "kvm",
            &data.config.brand,
            "CPU virtualization flag not found",
            "`/proc/cpuinfo` has no `vmx`/`svm` flag. KVM may be unavailable on this host.",
        ),
        None => ui::error(
            "kvm",
            &data.config.brand,
            "Could not read /proc/cpuinfo",
            "Run this command on the host that runs the bot.",
            "AUR-E-CPU",
        ),
    };
    send_card(ctx, card).await?;
    Ok(())
}
