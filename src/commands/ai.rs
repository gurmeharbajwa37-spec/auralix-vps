//! AI commands: diagnosis, fixes, fleet reports and agent control.

use super::{catalog, check_permission, send_card, Context, Error};
use crate::ai;
use crate::security::rbac::Permission;
use crate::ui;
use crate::vps::repo;

async fn usage_card(ctx: Context<'_>, command: &'static str) -> ui::Card {
    let data = ctx.data();
    let prefix = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let info = catalog::find(command);
    ui::usage(
        "ai",
        &data.config.brand,
        command,
        &prefix,
        info.map(|c| c.usage).unwrap_or(command),
        info.map(|c| c.example).unwrap_or(command),
        None,
    )
}

fn findings_card(findings: &[ai::Finding], title: &str, brand: &str) -> ui::Card {
    if findings.is_empty() {
        return ui::success(
            "ai",
            brand,
            title,
            "No issues detected. All systems nominal.",
        );
    }
    let lines: Vec<String> = findings
        .iter()
        .take(12)
        .map(|f| {
            let icon = match f.severity.as_str() {
                "critical" => ui::emoji::icon_spaced("error"),
                "warning" => ui::emoji::icon_spaced("warning"),
                _ => ui::emoji::icon_spaced("info"),
            };
            format!(
                "{icon}**{}** \u{2022} {}\n\u{2022} {}",
                f.vps, f.message, f.suggestion
            )
        })
        .collect();
    ui::list_page("ai", brand, title, &lines, 0, 10, "ai", "No findings.")
}

/// AI diagnosis of one or all VPS.
#[poise::command(prefix_command, rename = "ai-check")]
pub async fn ai_check(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    match name {
        Some(name) => {
            let actor = super::actor_for(data, ctx.author().id.get()).await;
            match crate::vps::get_owned_or_admin(&data.db, &name, &actor).await {
                Ok(row) => {
                    let m = match data.runtimes.for_node(&row.node) {
                        Ok(rt) => rt.metrics(&row.name).await.unwrap_or_default(),
                        Err(_) => crate::runtime::VmMetrics::default(),
                    };
                    let findings = ai::diagnose(&row, &m);
                    send_card(
                        ctx,
                        findings_card(&findings, &format!("AI check \u{2022} {name}"), brand),
                    )
                    .await?;
                }
                Err(e) => {
                    send_card(
                        ctx,
                        ui::error("ai", brand, &e.to_string(), "Check `&myvps`.", "AUR-E-404"),
                    )
                    .await?;
                }
            }
        }
        None => {
            let rows = repo::list_all(data.db.pool()).await.unwrap_or_default();
            let mut findings = Vec::new();
            for row in rows.iter().take(10) {
                if let Ok(rt) = data.runtimes.for_node(&row.node) {
                    if let Ok(m) = rt.metrics(&row.name).await {
                        findings.extend(ai::diagnose(row, &m));
                    }
                }
            }
            send_card(
                ctx,
                findings_card(&findings, "AI fleet check (first 10 VPS)", brand),
            )
            .await?;
        }
    }
    Ok(())
}

/// Apply AI-suggested fixes.
#[poise::command(prefix_command, rename = "ai-fix")]
pub async fn ai_fix(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "ai-fix").await).await?;
        return Ok(());
    };
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let row = match crate::vps::get_owned_or_admin(&data.db, &name, &actor).await {
        Ok(r) => r,
        Err(e) => {
            send_card(
                ctx,
                ui::error("ai", brand, &e.to_string(), "Check the name.", "AUR-E-404"),
            )
            .await?;
            return Ok(());
        }
    };
    let handle = send_card(
        ctx,
        ui::busy(
            "ai",
            brand,
            &format!("{}Diagnosing…", ui::emoji::icon_spaced("working")),
            &format!("Reading live metrics for **{name}** and applying any safe automatic fixes."),
            "about 5\u{2013}20 seconds (plus startup time if a fix starts the VPS)",
        ),
    )
    .await?;
    let m = match data.runtimes.for_node(&row.node) {
        Ok(rt) => rt.metrics(&row.name).await.unwrap_or_default(),
        Err(_) => crate::runtime::VmMetrics::default(),
    };
    let findings = ai::diagnose(&row, &m);
    let mut applied: Vec<String> = Vec::new();
    for f in &findings {
        let healable = ai::auto_healable(f) && f.rule == "stopped";
        if healable
            && crate::vps::lifecycle(
                &data.db,
                &data.runtimes,
                &row,
                crate::vps::LifecycleAction::Start,
            )
            .await
            .is_ok()
        {
            applied.push("started the VPS".into());
        }
    }
    if applied.is_empty() {
        handle
            .edit(
                ctx,
                ui::info(
                    "ai",
                    brand,
                    "No safe fixes",
                    &format!(
                        "Found {} finding(s), none are auto-healable. Manual suggestions:\n{}",
                        findings.len(),
                        findings
                            .iter()
                            .map(|f| f.suggestion.clone())
                            .collect::<Vec<_>>()
                            .join("\n")
                    ),
                )
                .into_reply(),
            )
            .await?;
    } else {
        crate::security::audit::record(
            &data.db,
            ctx.author().id.get(),
            ctx.guild_id().map(|g| g.get()),
            "ai-fix",
            &row.name,
            "ok",
            &applied.join(", "),
        )
        .await;
        handle
            .edit(
                ctx,
                ui::success("ai", brand, "Fixes applied", &applied.join("\n")).into_reply(),
            )
            .await?;
    }
    Ok(())
}

/// Optimization suggestions for a VPS.
#[poise::command(prefix_command, rename = "ai-optimize")]
pub async fn ai_optimize(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "ai-optimize").await).await?;
        return Ok(());
    };
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let row = match crate::vps::get_owned_or_admin(&data.db, &name, &actor).await {
        Ok(r) => r,
        Err(e) => {
            send_card(
                ctx,
                ui::error("ai", brand, &e.to_string(), "Check the name.", "AUR-E-404"),
            )
            .await?;
            return Ok(());
        }
    };
    let m = match data.runtimes.for_node(&row.node) {
        Ok(rt) => rt.metrics(&row.name).await.unwrap_or_default(),
        Err(_) => crate::runtime::VmMetrics::default(),
    };
    let mut tips: Vec<String> = Vec::new();
    if m.cpu_pct < 15.0 && row.cpu > 1 {
        tips.push(format!(
            "CPU averages {:.0}% \u{2014} consider shrinking to {} vCPU with `&resize-vps`.",
            m.cpu_pct,
            row.cpu - 1
        ));
    }
    if m.mem_pct < 20.0 && row.memory_mb > 512 {
        tips.push(format!(
            "Memory averages {:.0}% \u{2014} consider {} MiB.",
            m.mem_pct,
            row.memory_mb / 2
        ));
    }
    if m.disk_pct > 80.0 {
        tips.push(format!(
            "Disk at {:.0}% \u{2014} grow the disk or clean logs.",
            m.disk_pct
        ));
    }
    if tips.is_empty() {
        tips.push("Resources look well-sized for the current load.".into());
    }
    send_card(
        ctx,
        ui::info(
            "ai",
            brand,
            &format!("Optimize \u{2022} {name}"),
            &tips.join("\n\n"),
        ),
    )
    .await?;
    Ok(())
}

/// AI report for a VPS.
#[poise::command(prefix_command, rename = "ai-vps")]
pub async fn ai_vps(ctx: Context<'_>, name: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::VpsUser).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(name) = name else {
        send_card(ctx, usage_card(ctx, "ai-vps").await).await?;
        return Ok(());
    };
    let actor = super::actor_for(data, ctx.author().id.get()).await;
    let row = match crate::vps::get_owned_or_admin(&data.db, &name, &actor).await {
        Ok(r) => r,
        Err(e) => {
            send_card(
                ctx,
                ui::error("ai", brand, &e.to_string(), "Check `&myvps`.", "AUR-E-404"),
            )
            .await?;
            return Ok(());
        }
    };
    let m = match data.runtimes.for_node(&row.node) {
        Ok(rt) => rt.metrics(&row.name).await.unwrap_or_default(),
        Err(_) => crate::runtime::VmMetrics::default(),
    };
    let findings = ai::diagnose(&row, &m);
    let score = crate::vps::health::health_score(m.cpu_pct, m.mem_pct, m.disk_pct, 0.0, m.uptime_s);
    let body = format!(
        "Health score: **{score}/100** ({})\nFindings: {}\n\n{}",
        crate::vps::health::score_label(score),
        findings.len(),
        findings
            .iter()
            .map(|f| format!("\u{2022} {} \u{2014} {}", f.message, f.suggestion))
            .collect::<Vec<_>>()
            .join("\n")
    );
    send_card(
        ctx,
        ui::info("ai", brand, &format!("AI report \u{2022} {name}"), &body),
    )
    .await?;
    Ok(())
}

/// AI fleet report.
#[poise::command(prefix_command, rename = "ai-fleet")]
pub async fn ai_fleet(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let rows = repo::list_all(data.db.pool()).await.unwrap_or_default();
    let fleet_count = rows.len();
    let handle = send_card(
        ctx,
        ui::busy(
            "ai",
            brand,
            &format!("{}Auditing fleet…", ui::emoji::icon_spaced("working")),
            &format!("Reading live metrics for all {fleet_count} VPS and scoring fleet health."),
            "about 1 second per VPS",
        ),
    )
    .await?;
    let mut total_score = 0u64;
    let mut findings = Vec::new();
    for row in &rows {
        if let Ok(rt) = data.runtimes.for_node(&row.node) {
            if let Ok(m) = rt.metrics(&row.name).await {
                total_score += crate::vps::health::health_score(
                    m.cpu_pct, m.mem_pct, m.disk_pct, 0.0, m.uptime_s,
                ) as u64;
                findings.extend(ai::diagnose(row, &m));
            }
        }
    }
    let avg = if rows.is_empty() {
        0
    } else {
        total_score / rows.len() as u64
    };
    let body = format!(
        "**VPS audited** {}\n**Average health** {avg}/100\n**Findings** {}\n\nAdvisor: {}",
        rows.len(),
        findings.len(),
        if data.config.openai_api_key.is_some() {
            format!("OpenAI enabled ({})", data.config.openai_model)
        } else {
            "rule-based only (no API key configured)".to_string()
        }
    );
    handle
        .edit(
            ctx,
            ui::info("ai", brand, "AI fleet report", &body).into_reply(),
        )
        .await?;
    Ok(())
}

/// AI subsystem status and config.
#[poise::command(prefix_command, rename = "ai-status")]
pub async fn ai_status(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let last = data.db.kv_get("ai-last-heal").await.ok().flatten();
    let desc = format!(
        "Rule-based healing: **enabled**\nBackground agent: **{}**\nInterval: {}s \u{2022} max {}/cycle \u{2022} cooldown {}s\nOpenAI advisor: {}\nLast heal: {}",
        if data.config.ai_enabled { "on" } else { "off" },
        data.config.ai_interval_secs,
        data.config.ai_max_vps_per_cycle,
        data.config.ai_cooldown_secs,
        if data.config.openai_api_key.is_some() { format!("enabled ({})", data.config.openai_model) } else { "disabled".to_string() },
        last.map(|v| format!("<t:{v}:R>")).unwrap_or_else(|| "never".into()),
    );
    send_card(ctx, ui::info("ai", brand, "AI status", &desc)).await?;
    Ok(())
}

/// Toggle the background recovery agent.
#[poise::command(prefix_command, rename = "ai-agent")]
pub async fn ai_agent(ctx: Context<'_>, state: Option<String>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Owner).await? {
        return Ok(());
    }
    let data = ctx.data();
    let brand = &data.config.brand;
    let Some(state) = state else {
        send_card(ctx, usage_card(ctx, "ai-agent").await).await?;
        return Ok(());
    };
    match state.to_ascii_lowercase().as_str() {
        "on" | "off" => {
            let on = state.eq_ignore_ascii_case("on");
            data.db
                .kv_set("ai-agent", if on { "1" } else { "0" })
                .await?;
            crate::security::audit::record(
                &data.db,
                ctx.author().id.get(),
                ctx.guild_id().map(|g| g.get()),
                "ai-agent",
                "loop",
                "ok",
                &state,
            )
            .await;
            send_card(
                ctx,
                ui::success(
                    "ai",
                    brand,
                    "Agent toggled",
                    &format!(
                        "Background recovery is **{}** (takes effect on the next restart).",
                        if on { "ON" } else { "off" }
                    ),
                ),
            )
            .await?;
        }
        _ => {
            send_card(ctx, usage_card(ctx, "ai-agent").await).await?;
        }
    }
    Ok(())
}
