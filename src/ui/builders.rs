//! Typed card builders used by commands: info, success, error, usage,
//! progress, VPS cards, node cards, dashboards and confirm dialogs.

use poise::serenity_prelude as serenity;

use super::card::{base_embed, Card};
use super::components;
use super::tokens;
use crate::vps::models::Vps;

/// Neutral info card.
pub fn info(section: &str, brand: &str, title: &str, description: &str) -> Card {
    Card::new().embed(|_e| base_embed(title, description, tokens::INFO, section, brand))
}

/// Success card.
pub fn success(section: &str, brand: &str, title: &str, description: &str) -> Card {
    Card::new().embed(|_e| base_embed(title, description, tokens::SUCCESS, section, brand))
}

/// Error card with a next step and error reference.
pub fn error(section: &str, brand: &str, message: &str, next_step: &str, reference: &str) -> Card {
    Card::new()
        .embed(|_e| {
            base_embed(
                "Something went wrong",
                format!("**{message}**\n\n{next_step}"),
                tokens::ERROR,
                section,
                brand,
            )
            .field("Reference", format!("`{reference}`"), true)
        })
        .reference(reference.to_string())
}

/// Usage error card with exact usage, example and a suggestion.
pub fn usage(
    section: &str,
    brand: &str,
    command: &str,
    prefix: &str,
    usage: &str,
    example: &str,
    suggestion: Option<&str>,
) -> Card {
    let mut e = base_embed(
        "Check the usage",
        format!(
            "`{prefix}{command}` needs different arguments.\n\n**Usage**\n```\n{prefix}{usage}\n```\n**Example**\n```\n{prefix}{example}\n```"
        ),
        tokens::WARNING,
        section,
        brand,
    );
    if let Some(s) = suggestion {
        e = e.field("Did you mean", format!("`{prefix}{s}`"), true);
    }
    Card::new().embed(|_| e)
}

/// Permission denial card.
pub fn denied(section: &str, brand: &str, reason: &str) -> Card {
    Card::new().embed(|_e| {
        base_embed(
            "Not allowed",
            format!("{reason}\n\nIf you think this is wrong, ask a bot admin."),
            tokens::ERROR,
            section,
            brand,
        )
    })
}

/// Progress card for long operations. Stages are edited in-place.
pub fn progress(section: &str, brand: &str, title: &str, stage: &str, pct: f64) -> Card {
    let bar = tokens::progress_bar(pct, 14);
    Card::new().embed(|_e| {
        base_embed(
            title,
            format!(
                "{}{stage}\n\n{bar}\n\n-# This card updates itself as the job progresses.",
                super::emoji::icon_spaced("working")
            ),
            tokens::ACCENT,
            section,
            brand,
        )
    })
}

/// In-progress ("busy") card shown *before* a long operation starts, so the
/// user always sees a message that matches what is actually happening —
/// e.g. "🔗 Opening direct tunnel…" with an honest time estimate —
/// instead of Discord's generic "bot is thinking…" or silence. Callers
/// edit this same message with the final result card when done.
pub fn busy(section: &str, brand: &str, title: &str, description: &str, estimate: &str) -> Card {
    // A title already carrying a custom icon (`<:name:id>`) or a glyph is left
    // as-is; otherwise prefix the "working" icon (empty when not cached).
    let has_icon = title.starts_with("<:")
        || title.starts_with("<a:")
        || title.chars().next().is_some_and(|c| !c.is_ascii());
    let display_title = if has_icon {
        title.to_string()
    } else {
        format!("{}{}", super::emoji::icon_spaced("working"), title)
    };
    let desc = format!(
        "{description}\n\n{}**Estimated wait:** {estimate}\n-# Please keep this card open \u{2014} it updates itself when the step finishes. No need to press anything again.",
        super::emoji::icon_spaced("expiry")
    );
    Card::new().embed(|_e| base_embed(display_title, desc, tokens::ACCENT, section, brand))
}

/// Result card after a long operation completes.
pub fn result(section: &str, brand: &str, ok: bool, title: &str, description: &str) -> Card {
    let color = if ok { tokens::SUCCESS } else { tokens::ERROR };
    let icon = if ok {
        super::emoji::icon_spaced("confirm")
    } else {
        super::emoji::icon_spaced("error")
    };
    Card::new().embed(|_e| base_embed(title, format!("{icon}{description}"), color, section, brand))
}

/// Confirm dialog with Confirm / Cancel buttons.
pub fn confirm(
    section: &str,
    brand: &str,
    title: &str,
    description: &str,
    confirm_id: &str,
    cancel_id: &str,
    icons: super::Icons,
) -> Card {
    Card::new()
        .embed(|_e| {
            base_embed(
                title,
                format!("{description}\n\nThis action cannot be undone."),
                tokens::WARNING,
                section,
                brand,
            )
        })
        .components(vec![serenity::CreateActionRow::Buttons(vec![
            icons
                .button(confirm_id, "confirm", "\u{2705}", "Confirm")
                .style(serenity::ButtonStyle::Danger),
            icons
                .button(cancel_id, "cancel", "\u{2716}\u{FE0F}", "Cancel")
                .style(serenity::ButtonStyle::Secondary),
            icons
                .button("aur:help:home:0", "help", "\u{2753}", "Help")
                .style(serenity::ButtonStyle::Secondary),
        ])])
}

/// Rich card for a single VPS.
pub fn vps_card(v: &Vps, brand: &str, now_ts: i64, icons: super::Icons) -> Card {
    let icon = super::emoji::icon_spaced(super::emoji::status_icon_key(&v.status));
    let color = tokens::color_for_status(&v.status);
    let expiry = match v.expires_at {
        Some(exp) => tokens::countdown(exp, now_ts),
        None => "no expiry".into(),
    };
    let cpu_pct = v.cpu_load_pct();
    let mem_pct = v.mem_load_pct();
    let disk_pct = v.disk_load_pct();
    Card::new()
        .embed(|_e| {
            let mut embed = base_embed(
                format!("{icon}{}", v.name),
                format!(
                    "Status: **{}**\u{2003}{}\u{2003}Expiry: **{expiry}**",
                    v.status, v.os
                ),
                color,
                "vps",
                brand,
            );
            embed = embed
                .field("Owner", format!("<@{}>", v.owner_id), true)
                .field("Node", v.node.clone(), true)
                .field("Runtime", v.runtime.clone(), true)
                .field(
                    format!("CPU \u{2022} {} vCPU", v.cpu),
                    tokens::progress_bar(cpu_pct, 10),
                    true,
                )
                .field(
                    format!("RAM \u{2022} {} MiB", v.memory_mb),
                    tokens::progress_bar(mem_pct, 10),
                    true,
                )
                .field(
                    format!("Disk \u{2022} {} GiB", v.disk_gb),
                    tokens::progress_bar(disk_pct, 10),
                    true,
                )
                .field("Created", format!("<t:{}:R>", v.created_at), true)
                .field(
                    "Health score",
                    format!("**{}/100**", v.health_score()),
                    true,
                );
            if let Some(url) = super::branding::status_icon(&v.status) {
                embed = embed.thumbnail(url);
            }
            embed
        })
        .components(components::vps_action_rows(&v.id, icons))
}

/// Compact line for lists.
pub fn vps_line(v: &Vps, now_ts: i64) -> String {
    let icon = super::emoji::icon_spaced(super::emoji::status_icon_key(&v.status));
    let expiry = match v.expires_at {
        Some(exp) => tokens::countdown(exp, now_ts),
        None => "\u{221E}".into(),
    };
    format!(
        "{icon}**{}** \u{2022} {} \u{2022} {}c/{}M/{}G \u{2022} {expiry}",
        v.name, v.status, v.cpu, v.memory_mb, v.disk_gb
    )
}

/// Node card.
#[allow(clippy::too_many_arguments)]
pub fn node_card(
    name: &str,
    kind: &str,
    runtime: &str,
    status: &str,
    capacity_used: u32,
    capacity: u32,
    last_seen: i64,
    brand: &str,
) -> Card {
    let icon = if status == "online" {
        super::emoji::icon_spaced("health")
    } else if status == "offline" {
        super::emoji::icon_spaced("error")
    } else {
        super::emoji::icon_spaced("info")
    };
    let load = if capacity > 0 {
        (capacity_used as f64 / capacity as f64) * 100.0
    } else {
        100.0
    };
    Card::new().embed(|_e| {
        base_embed(
            format!("{icon}Node {name}"),
            format!(
                "Kind: **{kind}** \u{2022} Runtime: **{runtime}** \u{2022} Status: **{status}**"
            ),
            tokens::ACCENT,
            "nodes",
            brand,
        )
        .field("Slots", format!("{capacity_used}/{capacity}"), true)
        .field("Load", tokens::progress_bar(load, 10), true)
        .field("Last seen", format!("<t:{last_seen}:R>"), true)
    })
}

/// Dashboard card summarizing the fleet.
#[allow(clippy::too_many_arguments)]
pub fn dashboard(
    brand: &str,
    nodes: &[(String, String, u32, u32)],
    running: u64,
    total: u64,
    alerts: u64,
    cpu_avg: f64,
    mem_avg: f64,
    icons: super::Icons,
) -> Card {
    let mut desc = String::from("### Fleet overview\n");
    for (name, status, used, cap) in nodes {
        desc.push_str(&format!(
            "\u{2022} **{name}** \u{2022} {status} \u{2022} slots {used}/{cap}\n"
        ));
    }
    desc.push_str(&format!(
        "\n**VPS** {running} running / {total} total\n**Open alerts** {alerts}\n\n**CPU avg**\n{}\n**RAM avg**\n{}",
        tokens::progress_bar(cpu_avg, 14),
        tokens::progress_bar(mem_avg, 14),
    ));
    Card::new()
        .embed(|_e| base_embed("Dashboard", desc, tokens::ACCENT, "monitoring", brand))
        .components(vec![components::dashboard_row(icons)])
}

/// Paginated list page with prev/next buttons.
#[allow(clippy::too_many_arguments)]
pub fn list_page(
    section: &str,
    brand: &str,
    title: &str,
    lines: &[String],
    page: usize,
    per_page: usize,
    view: &str,
    empty_text: &str,
) -> Card {
    let total_pages = components::page_count(lines.len(), per_page);
    let page = page.min(total_pages.saturating_sub(1));
    let start = page * per_page;
    let end = (start + per_page).min(lines.len());
    let body = if lines.is_empty() {
        empty_text.to_string()
    } else {
        lines[start..end].join("\n")
    };
    Card::new()
        .embed(|_e| {
            base_embed(title, body, tokens::INFO, section, brand).footer(
                serenity::CreateEmbedFooter::new(format!(
                    "{brand} \u{2022} {section} \u{2022} page {}/{}
",
                    page + 1,
                    total_pages.max(1)
                )),
            )
        })
        .components(vec![components::pagination_row(
            view,
            page,
            total_pages,
            super::Icons::none(),
        )])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_vps() -> Vps {
        Vps {
            id: "vps-1".into(),
            name: "web-1".into(),
            owner_id: 1,
            guild_id: None,
            node: "local".into(),
            runtime: "mock".into(),
            image: "ubuntu:24.04".into(),
            os: "linux".into(),
            status: "running".into(),
            cpu: 2,
            memory_mb: 2048,
            disk_gb: 20,
            ip: Some("10.0.0.5".into()),
            port: None,
            meta: "{}".into(),
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            expires_at: Some(1_700_000_000 + 86400),
            suspended: false,
            source: "free".into(),
            cpu_pct: 12.0,
            mem_pct: 40.0,
            disk_pct: 30.0,
        }
    }

    #[test]
    fn vps_card_renders() {
        let card = vps_card(
            &sample_vps(),
            "Auralix VPS",
            1_700_000_100,
            super::super::Icons::none(),
        );
        assert!(card.embed.is_some());
        assert!(!card.components.is_empty());
    }

    #[test]
    fn busy_card_names_the_action_and_estimate() {
        let card = busy(
            "manage",
            "Auralix VPS",
            "\u{1F517} Connecting Pinggy tunnel\u{2026}",
            "Opening the public tunnel.",
            "about 10\u{2013}35 seconds",
        );
        let json = serde_json::to_string(&card.into_message()).unwrap_or_default();
        assert!(json.contains("Connecting Pinggy tunnel"));
        assert!(json.contains("Estimated wait"));
        assert!(json.contains("10"));
        // Plain titles are prefixed with the "working" icon when the icon
        // cache is populated; with an empty cache (tests) they render clean
        // text and must never carry a Unicode hourglass.
        let card = busy(
            "vps",
            "Auralix VPS",
            "Starting web-1",
            "Powering on.",
            "a few seconds",
        );
        let json = serde_json::to_string(&card.into_message()).unwrap_or_default();
        assert!(json.contains("Starting web-1"));
        assert!(!json.contains('\u{23F3}'));
    }

    #[test]
    fn confirm_card_uses_three_button_row() {
        let card = confirm(
            "vps",
            "Auralix VPS",
            "Delete web-1?",
            "This destroys it.",
            "aur:confirm:delete-vps:web-1",
            "aur:cancel:vps-1",
            super::super::Icons::none(),
        );
        let value = serde_json::to_value(&card.components).expect("json");
        let rows = value.as_array().expect("rows");
        assert_eq!(rows.len(), 1);
        let buttons = rows[0]["components"].as_array().expect("buttons");
        assert_eq!(buttons.len(), components::COMFY_BUTTONS);
        let json = serde_json::to_string(&card.components).expect("json");
        assert!(json.contains("aur:confirm:delete-vps:web-1"));
        assert!(json.contains("aur:cancel:vps-1"));
        assert!(json.contains("aur:help:home:0"));
    }

    #[test]
    fn list_page_paginates() {
        let lines: Vec<String> = (0..25).map(|i| format!("item {i}")).collect();
        let card = list_page("vps", "brand", "t", &lines, 0, 10, "myvps", "empty");
        assert!(card.embed.is_some());
        let card2 = list_page("vps", "brand", "t", &lines, 9, 10, "myvps", "empty");
        assert!(card2.embed.is_some());
    }
}
