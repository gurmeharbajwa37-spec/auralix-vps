//! Plan commands.

use super::{catalog, check_permission, send_card, Context, Error};
use crate::plans;
use crate::security::rbac::Permission;
use crate::ui;

async fn usage_card(ctx: Context<'_>, command: &'static str) -> ui::Card {
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let info = catalog::find(command);
    ui::usage(
        "plans",
        &data.config.brand,
        command,
        &prefix,
        info.map(|c| c.usage).unwrap_or(command),
        info.map(|c| c.example).unwrap_or(command),
        None,
    )
}

/// List available plans.
#[poise::command(prefix_command, rename = "plans")]
pub async fn plan_list(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let gid = ctx.guild_id().map(|g| g.get());
    let rows = plans::list_plans(data.db.pool(), gid)
        .await
        .unwrap_or_default();
    let lines: Vec<String> = rows
        .iter()
        .map(|p| {
            format!(
                "**{}** (`{}`) \u{2022} {} vCPU \u{2022} {} MiB \u{2022} {} GiB",
                p.name, p.code, p.cpu, p.memory_mb, p.disk_gb
            )
        })
        .collect();
    send_card(
        ctx,
        ui::list_page(
            "plans",
            brand,
            "Available plans",
            &lines,
            0,
            10,
            "plans",
            "No plans configured yet. Admins add them with `&plan-add`.",
        ),
    )
    .await?;
    Ok(())
}

/// Add a plan.
#[poise::command(prefix_command, rename = "plan-add")]
pub async fn plan_add(
    ctx: Context<'_>,
    code: Option<String>,
    cpu: Option<u32>,
    memory: Option<u32>,
    disk: Option<u32>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(code), Some(cpu), Some(memory), Some(disk)) = (code, cpu, memory, disk) else {
        send_card(ctx, usage_card(ctx, "plan-add").await).await?;
        return Ok(());
    };
    let gid = ctx.guild_id().map(|g| g.get());
    match plans::add_plan(data.db.pool(), gid, &code, &code, cpu, memory, disk).await {
        Ok(_) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                gid,
                "plan-add",
                &code,
                "ok",
                &format!("{cpu}/{memory}/{disk}"),
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "plans",
                    brand,
                    "Plan added",
                    &format!("**{code}**: {cpu} vCPU \u{2022} {memory} MiB \u{2022} {disk} GiB"),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "plans",
                    brand,
                    &e.to_string(),
                    "Codes are 1-24 chars; resources must be positive.",
                    "AUR-E-VAL",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Remove a plan.
#[poise::command(prefix_command, rename = "plan-remove")]
pub async fn plan_remove(ctx: Context<'_>, code: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(code) = code else {
        send_card(ctx, usage_card(ctx, "plan-remove").await).await?;
        return Ok(());
    };
    let gid = ctx.guild_id().map(|g| g.get());
    match plans::remove_plan(data.db.pool(), gid, &code).await {
        Ok(true) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                gid,
                "plan-remove",
                &code,
                "ok",
                "",
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "plans",
                    brand,
                    "Plan removed",
                    &format!("`{code}` is no longer offered."),
                ),
            )
            .await?;
        }
        Ok(false) => {
            send_card(
                ctx,
                ui::error(
                    "plans",
                    brand,
                    &format!("no plan '{code}'"),
                    "List plans with `&plans`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "plans",
                    brand,
                    &e.to_string(),
                    "Try again shortly.",
                    "AUR-E-DB",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// Request a plan upgrade (opens a modal-free request with note).
#[poise::command(prefix_command, rename = "plan-request")]
pub async fn plan_request(
    ctx: Context<'_>,
    code: Option<String>,
    #[description = "Reason / note"] note: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(code) = code else {
        send_card(ctx, usage_card(ctx, "plan-request").await).await?;
        return Ok(());
    };
    let gid = ctx.guild_id().map(|g| g.get());
    let note_text = note.unwrap_or_else(|| "\u{2014}".into());
    match plans::create_request(
        data.db.pool(),
        gid,
        ctx.author().id.get(),
        &code,
        &note_text,
    )
    .await
    {
        Ok(id) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                gid,
                "plan-request",
                &code,
                "ok",
                &format!("request-{id}"),
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "plans",
                    brand,
                    "Request submitted",
                    &format!("Request `#{id}` for plan `{code}` is open. Admins will review it."),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "plans",
                    brand,
                    &e.to_string(),
                    "Check available plans with `&plans`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}

/// List plan requests (admins).
#[poise::command(prefix_command, rename = "plan-requests")]
pub async fn plan_requests(ctx: Context<'_>, filter: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let open_only = filter
        .as_deref()
        .map(|f| f.eq_ignore_ascii_case("open"))
        .unwrap_or(false);
    let rows = plans::list_requests(data.db.pool(), open_only, 20)
        .await
        .unwrap_or_default();
    let lines: Vec<String> = rows
        .iter()
        .map(|r| {
            format!(
                "`#{}` <@{}> \u{2022} `{}` \u{2022} **{}** \u{2022} <t:{}:R>",
                r.id, r.user_id, r.plan_code, r.status, r.created_at
            )
        })
        .collect();
    send_card(
        ctx,
        ui::list_page(
            "plans",
            brand,
            "Plan requests",
            &lines,
            0,
            10,
            "planreqs",
            "No requests yet.",
        ),
    )
    .await?;
    Ok(())
}

/// Close a plan request.
#[poise::command(prefix_command, rename = "plan-close")]
pub async fn plan_close(
    ctx: Context<'_>,
    id: Option<i64>,
    decision: Option<String>,
    reason: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let (Some(id), Some(decision)) = (id, decision) else {
        send_card(ctx, usage_card(ctx, "plan-close").await).await?;
        return Ok(());
    };
    let approve = matches!(
        decision.to_ascii_lowercase().as_str(),
        "approve" | "approved" | "yes"
    );
    match plans::close_request(
        data.db.pool(),
        id,
        approve,
        ctx.author().id.get(),
        reason.as_deref().unwrap_or(""),
    )
    .await
    {
        Ok(req) => {
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "plan-close",
                &format!("request-{id}"),
                if approve { "approved" } else { "denied" },
                reason.as_deref().unwrap_or(""),
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "plans",
                    brand,
                    if approve {
                        "Request approved"
                    } else {
                        "Request denied"
                    },
                    &format!(
                        "Request `#{id}` from <@{}> for `{}` was {}.",
                        req.user_id, req.plan_code, req.status
                    ),
                ),
            )
            .await?;
        }
        Err(e) => {
            send_card(
                ctx,
                ui::error(
                    "plans",
                    brand,
                    &e.to_string(),
                    "List open requests with `&plan-requests open`.",
                    "AUR-E-404",
                ),
            )
            .await?;
        }
    }
    Ok(())
}
