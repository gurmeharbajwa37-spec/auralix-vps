//! Discord components: buttons, select menus and pagination helpers.
//!
//! Custom id grammar: `aur:<scope>:<action>[:<arg>...]` — always starts with
//! `aur:` so foreign components are ignored safely.

use poise::serenity_prelude as serenity;

use super::emoji::Icons;

/// Maximum components Discord allows per message.
pub const MAX_ROWS: usize = 5;
/// Maximum buttons per row.
pub const MAX_BUTTONS: usize = 5;
/// Buttons per row used by this bot. Discord squeezes button labels (showing
/// "Rest…", "Delet…") when five text+emoji buttons share one row on narrow
/// clients, so cap rows at three for full labels.
pub const COMFY_BUTTONS: usize = 3;

/// Number of pages for `total` items with `per_page` per page.
pub fn page_count(total: usize, per_page: usize) -> usize {
    if per_page == 0 {
        return 1;
    }
    total.div_ceil(per_page).max(1)
}

/// Build prev/next pagination row with a disabled page indicator between the
/// arrows so every button row in the bot has exactly [`COMFY_BUTTONS`] slots
/// and therefore the same rendered width.
pub fn pagination_row(
    view: &str,
    page: usize,
    total_pages: usize,
    icons: Icons,
) -> serenity::CreateActionRow {
    let total_pages = total_pages.max(1);
    let prev = icons
        .button(format!("aur:pg:{view}:prev"), "back", "\u{25C0}", "Prev")
        .style(serenity::ButtonStyle::Secondary)
        .disabled(page == 0);
    let indicator = serenity::CreateButton::new(format!("aur:pg:{view}:page"))
        .label(format!(
            "Page {}/{}",
            page.min(total_pages - 1) + 1,
            total_pages
        ))
        .style(serenity::ButtonStyle::Secondary)
        .disabled(true);
    let next = icons
        .button(format!("aur:pg:{view}:next"), "next", "\u{25B6}", "Next")
        .style(serenity::ButtonStyle::Secondary)
        .disabled(page + 1 >= total_pages);
    serenity::CreateActionRow::Buttons(vec![prev, indicator, next])
}

/// Standard action rows shown on a VPS card. Every row has exactly three
/// slots so button widths match the rest of the bot.
pub fn vps_action_rows(vps_id: &str, icons: Icons) -> Vec<serenity::CreateActionRow> {
    vec![
        serenity::CreateActionRow::Buttons(vec![
            icons
                .button(
                    format!("aur:vps:start:{vps_id}"),
                    "start",
                    "\u{25B6}\u{FE0F}",
                    "Start",
                )
                .style(serenity::ButtonStyle::Success),
            icons
                .button(
                    format!("aur:vps:stop:{vps_id}"),
                    "stop",
                    "\u{23F9}\u{FE0F}",
                    "Stop",
                )
                .style(serenity::ButtonStyle::Secondary),
            icons
                .button(
                    format!("aur:vps:restart:{vps_id}"),
                    "restart",
                    "\u{1F501}",
                    "Restart",
                )
                .style(serenity::ButtonStyle::Primary),
        ]),
        serenity::CreateActionRow::Buttons(vec![
            icons
                .button(
                    format!("aur:vps:manage:{vps_id}"),
                    "manage",
                    "\u{2699}\u{FE0F}",
                    "Manage",
                )
                .style(serenity::ButtonStyle::Secondary),
            icons
                .button(
                    format!("aur:vps:refresh:{vps_id}"),
                    "refresh",
                    "\u{1F504}",
                    "Refresh",
                )
                .style(serenity::ButtonStyle::Secondary),
            icons
                .button("aur:help:cmd:vpsinfo", "help", "\u{2753}", "Help")
                .style(serenity::ButtonStyle::Secondary),
        ]),
    ]
}

/// Dashboard refresh row.
pub fn dashboard_row(icons: Icons) -> serenity::CreateActionRow {
    serenity::CreateActionRow::Buttons(vec![
        icons
            .button("aur:dash:refresh", "refresh", "\u{1F504}", "Refresh")
            .style(serenity::ButtonStyle::Primary),
        icons
            .button(
                "aur:dash:stop",
                "stop",
                "\u{23F9}\u{FE0F}",
                "Stop auto-refresh",
            )
            .style(serenity::ButtonStyle::Secondary),
        icons
            .button("aur:help:cmd:dashboard", "help", "\u{2753}", "Help")
            .style(serenity::ButtonStyle::Secondary),
    ])
}

/// Retry-DM row shown when secret delivery fails.
pub fn retry_dm_row(job_token: &str, icons: Icons) -> serenity::CreateActionRow {
    serenity::CreateActionRow::Buttons(vec![
        icons
            .button(
                format!("aur:dm:retry:{job_token}"),
                "mail",
                "\u{2709}\u{FE0F}",
                "Retry DM",
            )
            .style(serenity::ButtonStyle::Primary),
        icons
            .button(
                format!("aur:dm:dismiss:{job_token}"),
                "cancel",
                "\u{2716}\u{FE0F}",
                "Dismiss",
            )
            .style(serenity::ButtonStyle::Secondary),
        icons
            .button("aur:help:home:0", "help", "\u{2753}", "Help")
            .style(serenity::ButtonStyle::Secondary),
    ])
}

/// Select menu listing OS choices.
pub fn os_select(oses: &[String]) -> serenity::CreateActionRow {
    let options: Vec<serenity::CreateSelectMenuOption> = oses
        .iter()
        .take(25)
        .map(|os| {
            serenity::CreateSelectMenuOption::new(os.clone(), os.clone())
                .description(format!("Deploy with {os} defaults"))
        })
        .collect();
    serenity::CreateActionRow::SelectMenu(
        serenity::CreateSelectMenu::new(
            "aur:os:select",
            serenity::CreateSelectMenuKind::String { options },
        )
        .placeholder("Pick an OS image"),
    )
}

/// Step 1 of the guided create flow: node selection.
pub fn node_select(token: &str, nodes: &[(String, String)]) -> serenity::CreateActionRow {
    let options: Vec<serenity::CreateSelectMenuOption> = nodes
        .iter()
        .take(25)
        .enumerate()
        .map(|(idx, (name, kind))| {
            serenity::CreateSelectMenuOption::new(name.clone(), idx.to_string())
                .description(format!("runtime: {kind}"))
        })
        .collect();
    serenity::CreateActionRow::SelectMenu(
        serenity::CreateSelectMenu::new(
            format!("aur:create:node:{token}"),
            serenity::CreateSelectMenuKind::String { options },
        )
        .placeholder("Select a node"),
    )
}

/// Step 2 of the guided create flow: container or KVM virtual machine, plus
/// cancel in the same three-button row.
pub fn create_virt_row(
    token: &str,
    kvm_available: bool,
    icons: Icons,
) -> serenity::CreateActionRow {
    let mut kvm = icons
        .button(
            format!("aur:create:virt:{token}:v"),
            "vm",
            "\u{1F5A5}\u{FE0F}",
            "KVM VM",
        )
        .style(serenity::ButtonStyle::Primary);
    if !kvm_available {
        kvm = kvm.disabled(true);
    }
    serenity::CreateActionRow::Buttons(vec![
        icons
            .button(
                format!("aur:create:virt:{token}:c"),
                "container",
                "\u{1F4E6}",
                "Container",
            )
            .style(serenity::ButtonStyle::Success),
        kvm,
        create_cancel_button(token, icons),
    ])
}

/// Step 3 of the guided create flow: OS image selection.
pub fn create_os_select(token: &str, images: &[(String, String)]) -> serenity::CreateActionRow {
    let options: Vec<serenity::CreateSelectMenuOption> = images
        .iter()
        .take(25)
        .map(|(key, label)| {
            serenity::CreateSelectMenuOption::new(label.clone(), key.clone())
                .description(key.clone())
        })
        .collect();
    serenity::CreateActionRow::SelectMenu(
        serenity::CreateSelectMenu::new(
            format!("aur:create:os:{token}"),
            serenity::CreateSelectMenuKind::String { options },
        )
        .placeholder("Select an operating system"),
    )
}

fn create_cancel_button(token: &str, icons: Icons) -> serenity::CreateButton {
    icons
        .button(
            format!("aur:create:cancel:{token}"),
            "cancel",
            "\u{2716}\u{FE0F}",
            "Cancel",
        )
        .style(serenity::ButtonStyle::Secondary)
}

/// Navigation row for guided create steps: Back / Help / Cancel. Back is
/// disabled on the first step.
pub fn create_nav_row(token: &str, can_go_back: bool, icons: Icons) -> serenity::CreateActionRow {
    let back = if can_go_back {
        icons
            .button(
                format!("aur:create:back:{token}"),
                "back",
                "\u{25C0}",
                "Back",
            )
            .style(serenity::ButtonStyle::Secondary)
    } else {
        icons
            .button(
                format!("aur:create:back-disabled:{token}"),
                "back",
                "\u{25C0}",
                "Back",
            )
            .style(serenity::ButtonStyle::Secondary)
            .disabled(true)
    };
    let help = icons
        .button("aur:help:cmd:create", "help", "\u{2753}", "Help")
        .style(serenity::ButtonStyle::Secondary);
    serenity::CreateActionRow::Buttons(vec![back, help, create_cancel_button(token, icons)])
}

/// Action rows for the `&manage` panel. Every row has exactly three buttons so
/// widths match across cards. The destructive Delete button is only included
/// for bot admins (replacing Help on the last row).
pub fn manage_action_rows(
    vps_id: &str,
    include_delete: bool,
    icons: Icons,
) -> Vec<serenity::CreateActionRow> {
    let power = serenity::CreateActionRow::Buttons(vec![
        icons
            .button(
                format!("aur:manage:start:{vps_id}"),
                "start",
                "\u{25B6}\u{FE0F}",
                "Start",
            )
            .style(serenity::ButtonStyle::Success),
        icons
            .button(
                format!("aur:manage:stop:{vps_id}"),
                "stop",
                "\u{23F9}\u{FE0F}",
                "Stop",
            )
            .style(serenity::ButtonStyle::Secondary),
        icons
            .button(
                format!("aur:manage:restart:{vps_id}"),
                "restart",
                "\u{1F501}",
                "Restart",
            )
            .style(serenity::ButtonStyle::Primary),
    ]);
    let maintenance = serenity::CreateActionRow::Buttons(vec![
        icons
            .button(
                format!("aur:manage:reinstall:{vps_id}"),
                "reinstall",
                "\u{1F4BF}",
                "Reinstall",
            )
            .style(serenity::ButtonStyle::Secondary),
        icons
            .button(
                format!("aur:manage:refresh:{vps_id}"),
                "refresh",
                "\u{1F504}",
                "Refresh",
            )
            .style(serenity::ButtonStyle::Secondary),
        icons
            .button(
                format!("aur:manage:ports:{vps_id}"),
                "ports",
                "\u{1F50C}",
                "Ports",
            )
            .style(serenity::ButtonStyle::Secondary),
    ]);
    let access = serenity::CreateActionRow::Buttons(vec![
        icons
            .button(
                format!("aur:manage:ssh:{vps_id}"),
                "ssh",
                "\u{1F511}",
                "SSH",
            )
            .style(serenity::ButtonStyle::Secondary),
        icons
            .button(
                format!("aur:manage:sshx:{vps_id}"),
                "sshx",
                "\u{1F310}",
                "SSHX",
            )
            .style(serenity::ButtonStyle::Secondary),
        icons
            .button(
                format!("aur:manage:pinggy:{vps_id}"),
                "tunnel",
                "\u{1F517}",
                "Tunnel",
            )
            .style(serenity::ButtonStyle::Secondary),
    ]);
    let mut info_buttons = vec![
        icons
            .button(
                format!("aur:manage:status:{vps_id}"),
                "status",
                "\u{1F4CA}",
                "Status",
            )
            .style(serenity::ButtonStyle::Secondary),
        icons
            .button(
                format!("aur:manage:health:{vps_id}"),
                "health",
                "\u{1F49A}",
                "Health",
            )
            .style(serenity::ButtonStyle::Secondary),
    ];
    if include_delete {
        info_buttons.push(
            icons
                .button(
                    format!("aur:manage:delete:{vps_id}"),
                    "delete",
                    "\u{1F5D1}\u{FE0F}",
                    "Delete VPS",
                )
                .style(serenity::ButtonStyle::Danger),
        );
    } else {
        info_buttons.push(
            icons
                .button("aur:help:cmd:manage", "help", "\u{2753}", "Help")
                .style(serenity::ButtonStyle::Secondary),
        );
    }
    let info = serenity::CreateActionRow::Buttons(info_buttons);
    vec![power, maintenance, access, info]
}

/// Compact three-button navigation row used on manage notices and pickers.
pub fn manage_action_tools_row(vps_id: &str, icons: Icons) -> serenity::CreateActionRow {
    manage_nav_row(vps_id, icons)
}

/// Back / Status / Health row that keeps the manage panel close by.
pub fn manage_back_row(vps_id: &str, icons: Icons) -> serenity::CreateActionRow {
    manage_nav_row(vps_id, icons)
}

fn manage_nav_row(vps_id: &str, icons: Icons) -> serenity::CreateActionRow {
    serenity::CreateActionRow::Buttons(vec![
        icons
            .button(
                format!("aur:manage:refresh:{vps_id}"),
                "back",
                "\u{21A9}\u{FE0F}",
                "Back to panel",
            )
            .style(serenity::ButtonStyle::Secondary),
        icons
            .button(
                format!("aur:manage:status:{vps_id}"),
                "status",
                "\u{1F4CA}",
                "Status",
            )
            .style(serenity::ButtonStyle::Secondary),
        icons
            .button(
                format!("aur:manage:health:{vps_id}"),
                "health",
                "\u{1F49A}",
                "Health",
            )
            .style(serenity::ButtonStyle::Secondary),
    ])
}

/// VPS picker shown by `&manage` when the user has more than one instance.
pub fn manage_pick_select(vpses: &[(String, String, String)]) -> serenity::CreateActionRow {
    let options: Vec<serenity::CreateSelectMenuOption> = vpses
        .iter()
        .take(25)
        .map(|(id, label, detail)| {
            serenity::CreateSelectMenuOption::new(label.clone(), id.clone())
                .description(detail.clone())
        })
        .collect();
    serenity::CreateActionRow::SelectMenu(
        serenity::CreateSelectMenu::new(
            "aur:manage:pick",
            serenity::CreateSelectMenuKind::String { options },
        )
        .placeholder("Select a VPS to manage"),
    )
}

/// Confirm/deny buttons for reinstalling a VPS.
pub fn manage_reinstall_confirm_rows(vps_id: &str, icons: Icons) -> Vec<serenity::CreateActionRow> {
    vec![serenity::CreateActionRow::Buttons(vec![
        icons
            .button(
                format!("aur:manage:reinstallgo:{vps_id}"),
                "reinstall",
                "\u{267B}\u{FE0F}",
                "Confirm reinstall",
            )
            .style(serenity::ButtonStyle::Danger),
        icons
            .button(
                format!("aur:manage:refresh:{vps_id}"),
                "cancel",
                "\u{2716}\u{FE0F}",
                "Deny",
            )
            .style(serenity::ButtonStyle::Secondary),
        icons
            .button("aur:help:cmd:manage", "help", "\u{2753}", "Help")
            .style(serenity::ButtonStyle::Secondary),
    ])]
}

/// OS picker shown after confirming a reinstall. Each entry is
/// `(key, label, is_current)`.
pub fn manage_os_select(
    vps_id: &str,
    images: &[(String, String, bool)],
) -> serenity::CreateActionRow {
    let options: Vec<serenity::CreateSelectMenuOption> = images
        .iter()
        .take(25)
        .map(|(key, label, current)| {
            let title = if *current {
                format!("{label} (current)")
            } else {
                label.clone()
            };
            serenity::CreateSelectMenuOption::new(title, key.clone()).description(key.clone())
        })
        .collect();
    serenity::CreateActionRow::SelectMenu(
        serenity::CreateSelectMenu::new(
            format!("aur:manage:oselect:{vps_id}"),
            serenity::CreateSelectMenuKind::String { options },
        )
        .placeholder("Select the new operating system"),
    )
}

/// Confirm/cancel buttons for admin deletion of a VPS.
pub fn manage_delete_confirm_rows(vps_id: &str, icons: Icons) -> Vec<serenity::CreateActionRow> {
    vec![serenity::CreateActionRow::Buttons(vec![
        icons
            .button(
                format!("aur:manage:deletego:{vps_id}"),
                "delete",
                "\u{1F5D1}\u{FE0F}",
                "Confirm delete",
            )
            .style(serenity::ButtonStyle::Danger),
        icons
            .button(
                format!("aur:manage:refresh:{vps_id}"),
                "cancel",
                "\u{2716}\u{FE0F}",
                "Cancel",
            )
            .style(serenity::ButtonStyle::Secondary),
        icons
            .button("aur:help:cmd:delete-vps", "help", "\u{2753}", "Help")
            .style(serenity::ButtonStyle::Secondary),
    ])]
}

/// Port picker for the Tunnel button (direct on public-IP hosts,
/// Pinggy fallback otherwise; custom id keeps the legacy `pinggypick`).
pub fn manage_pinggy_select(vps_id: &str, ports: &[(u16, String)]) -> serenity::CreateActionRow {
    let options: Vec<serenity::CreateSelectMenuOption> = ports
        .iter()
        .take(25)
        .map(|(port, protocol)| {
            let label = if *port == 22 && protocol == "tcp" {
                "SSH (port 22) — Termius".to_string()
            } else {
                format!("Port {port}/{protocol}")
            };
            serenity::CreateSelectMenuOption::new(label, format!("{port}/{protocol}"))
        })
        .collect();
    serenity::CreateActionRow::SelectMenu(
        serenity::CreateSelectMenu::new(
            format!("aur:manage:pinggypick:{vps_id}"),
            serenity::CreateSelectMenuKind::String { options },
        )
        .placeholder("Select the port to expose"),
    )
}

/// Discord select option descriptions are limited to 100 characters.
fn truncate_option(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

/// Select menu for help categories: entries are `(key, display name, count)`.
pub fn help_select(categories: &[(String, String, usize)]) -> serenity::CreateActionRow {
    let options: Vec<serenity::CreateSelectMenuOption> = categories
        .iter()
        .take(25)
        .map(|(key, name, count)| {
            let label = truncate_option(&format!("{name} \u{2022} {count} commands"), 100);
            let description = truncate_option(&format!("Browse the {name} category"), 100);
            serenity::CreateSelectMenuOption::new(label, key.clone()).description(description)
        })
        .collect();
    serenity::CreateActionRow::SelectMenu(
        serenity::CreateSelectMenu::new(
            "aur:help:select",
            serenity::CreateSelectMenuKind::String { options },
        )
        .placeholder("Jump to a category"),
    )
}

/// Select menu for commands shown on a help card: `(name, description)`.
pub fn help_command_select(commands: &[(String, String)]) -> serenity::CreateActionRow {
    let options: Vec<serenity::CreateSelectMenuOption> = commands
        .iter()
        .take(25)
        .map(|(name, description)| {
            serenity::CreateSelectMenuOption::new(truncate_option(name, 100), name.clone())
                .description(truncate_option(description, 100))
        })
        .collect();
    serenity::CreateActionRow::SelectMenu(
        serenity::CreateSelectMenu::new(
            "aur:help:command",
            serenity::CreateSelectMenuKind::String { options },
        )
        .placeholder("View a command in detail"),
    )
}

/// Prev / Home / Next navigation row for help pages (exactly three buttons so
/// widths match the rest of the bot). On edge pages (first/last) or a
/// single-page view two buttons point at the same page and would share a
/// `custom_id`, which Discord rejects even when the buttons are disabled. The
/// first button with a given id keeps it; later duplicates get a unique
/// placeholder id while keeping their rendered (disabled) state.
pub fn help_nav_row(
    prev_id: &str,
    prev_disabled: bool,
    home_id: &str,
    home_disabled: bool,
    next_id: &str,
    next_disabled: bool,
    icons: Icons,
) -> serenity::CreateActionRow {
    let slots = [
        (
            prev_id,
            prev_disabled,
            icons
                .button(prev_id, "back", "\u{25C0}", "Prev")
                .style(serenity::ButtonStyle::Secondary),
        ),
        (
            home_id,
            home_disabled,
            icons
                .button(home_id, "home", "\u{1F3E0}", "Help home")
                .style(serenity::ButtonStyle::Primary),
        ),
        (
            next_id,
            next_disabled,
            icons
                .button(next_id, "next", "\u{25B6}", "Next")
                .style(serenity::ButtonStyle::Secondary),
        ),
    ];
    let mut seen = std::collections::HashSet::new();
    let buttons = slots
        .into_iter()
        .enumerate()
        .map(|(idx, (id, disabled, button))| {
            let unique = if seen.insert(id) {
                id.to_string()
            } else {
                format!("aur:help:nav:{idx}")
            };
            button.custom_id(unique).disabled(disabled)
        })
        .collect();
    serenity::CreateActionRow::Buttons(buttons)
}

/// Back / Quick help / All categories row shown on command and search cards.
/// When `back_id` equals `home_id` the back slot is rendered disabled so the
/// row still keeps three equal-width slots.
pub fn help_back_row(
    back_id: &str,
    back_label: &str,
    home_id: &str,
    icons: Icons,
) -> serenity::CreateActionRow {
    let is_home = back_id == home_id;
    let back = if is_home {
        icons
            .button("aur:help:disabled", "back", "\u{25C0}", "Back")
            .style(serenity::ButtonStyle::Secondary)
            .disabled(true)
    } else {
        icons
            .button(
                back_id,
                "back",
                "\u{21A9}\u{FE0F}",
                &truncate_option(back_label, 80),
            )
            .style(serenity::ButtonStyle::Primary)
    };
    let quick = icons
        .button("aur:help:quick", "quick", "\u{26A1}", "Quick help")
        .style(serenity::ButtonStyle::Secondary);
    let home = icons
        .button(home_id, "home", "\u{1F3E0}", "All categories")
        .style(serenity::ButtonStyle::Secondary);
    serenity::CreateActionRow::Buttons(vec![back, quick, home])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_count_math() {
        assert_eq!(page_count(0, 10), 1);
        assert_eq!(page_count(1, 10), 1);
        assert_eq!(page_count(10, 10), 1);
        assert_eq!(page_count(11, 10), 2);
        assert_eq!(page_count(25, 10), 3);
    }

    #[test]
    fn create_flow_components_use_the_aur_grammar() {
        let token = "TOKEN123";
        let nodes = vec![("local".to_string(), "incus".to_string())];
        let rows = vec![
            node_select(token, &nodes),
            create_virt_row(token, false, Icons::none()),
            create_os_select(token, &[("debian-12".to_string(), "Debian 12".to_string())]),
            create_nav_row(token, false, Icons::none()),
            create_nav_row(token, true, Icons::none()),
        ];
        for row in rows {
            let json = serde_json::to_string(&row).expect("component json");
            assert!(json.contains("\"custom_id\":\"aur:create:"), "{json}");
            assert!(json.contains(token), "{json}");
        }
    }

    #[test]
    fn manage_rows_hide_delete_from_non_admins() {
        let user_rows = manage_action_rows("vps-abc", false, Icons::none());
        let admin_rows = manage_action_rows("vps-abc", true, Icons::none());
        assert_eq!(user_rows.len(), 4);
        assert_eq!(admin_rows.len(), 4);
        // Every button row carries exactly three buttons so Discord renders
        // the same width on every card. Icons live in the button `emoji` field
        // (not the label), so labels are pure text and must never be truncated
        // with an ellipsis.
        for rows in [&user_rows, &admin_rows] {
            assert_three_button_rows(rows);
            let value: serde_json::Value = serde_json::to_value(rows).expect("json");
            for row in value.as_array().expect("rows") {
                for comp in row["components"].as_array().expect("components") {
                    let label = comp["label"].as_str().expect("label");
                    assert!(!label.contains('\u{2026}'), "label was truncated: {label}");
                }
            }
        }
        let user_json = serde_json::to_string(&user_rows).expect("json");
        let admin_json = serde_json::to_string(&admin_rows).expect("json");
        assert!(user_json.contains("aur:manage:start:vps-abc"));
        assert!(user_json.contains("aur:manage:reinstall:vps-abc"));
        assert!(user_json.contains("aur:manage:ssh:vps-abc"));
        assert!(user_json.contains("aur:manage:sshx:vps-abc"));
        assert!(user_json.contains("aur:manage:pinggy:vps-abc"));
        assert!(user_json.contains("aur:manage:status:vps-abc"));
        assert!(user_json.contains("aur:manage:health:vps-abc"));
        assert!(!user_json.contains("aur:manage:delete:"));
        assert!(admin_json.contains("aur:manage:delete:vps-abc"));
        // The delete button label is emitted verbatim (icon lives in `emoji`).
        assert!(admin_json.contains("\"label\":\"Delete VPS\""));
    }

    #[test]
    fn vps_card_buttons_split_across_two_rows() {
        let rows = vps_action_rows("vps-abc", Icons::none());
        assert_eq!(rows.len(), 2);
        assert_three_button_rows(&rows);
        let json = serde_json::to_string(&rows).expect("json");
        for label in ["Start", "Stop", "Restart", "Manage"] {
            assert!(json.contains(label), "missing button {label}");
        }
        assert!(!json.contains("snapshot"), "{json}");
        assert!(!json.contains("Snapshot"), "{json}");
    }

    #[test]
    fn manage_pickers_and_confirms_render() {
        let pick = manage_pick_select(&[(
            "vps-abc".to_string(),
            "box-1".to_string(),
            "running".to_string(),
        )]);
        let json = serde_json::to_string(&pick).expect("json");
        assert!(json.contains("\"custom_id\":\"aur:manage:pick\""));
        assert!(json.contains("vps-abc"));

        let pinggy = manage_pinggy_select("vps-abc", &[(25565, "tcp".to_string())]);
        let json = serde_json::to_string(&pinggy).expect("json");
        assert!(json.contains("aur:manage:pinggypick:vps-abc"));
        assert!(json.contains("25565/tcp"));

        for rows in [
            manage_reinstall_confirm_rows("vps-abc", Icons::none()),
            manage_delete_confirm_rows("vps-abc", Icons::none()),
        ] {
            let json = serde_json::to_string(&rows).expect("json");
            assert!(json.contains("aur:manage:refresh:vps-abc"));
        }
        let reinstall_rows = manage_reinstall_confirm_rows("vps-abc", Icons::none());
        let delete_rows = manage_delete_confirm_rows("vps-abc", Icons::none());
        assert_three_button_rows(&reinstall_rows);
        assert_three_button_rows(&delete_rows);
        let reinstall = serde_json::to_string(&reinstall_rows).expect("json");
        assert!(reinstall.contains("aur:manage:reinstallgo:vps-abc"));
        assert!(reinstall.contains("Deny"));

        let os = manage_os_select(
            "vps-abc",
            &[
                (
                    "ubuntu-24.04".to_string(),
                    "Ubuntu 24.04 LTS".to_string(),
                    true,
                ),
                ("debian-12".to_string(), "Debian 12".to_string(), false),
            ],
        );
        let json = serde_json::to_string(&os).expect("json");
        assert!(json.contains("aur:manage:oselect:vps-abc"));
        assert!(json.contains("Ubuntu 24.04 LTS (current)"));
        assert!(json.contains("debian-12"));
    }

    /// Discord rejects any message whose components repeat a `custom_id`, so
    /// every card must use unique ids — including disabled edge buttons.
    fn assert_unique_custom_ids(rows: &[serenity::CreateActionRow]) {
        let value: serde_json::Value = serde_json::to_value(rows).expect("json");
        let mut seen = std::collections::HashSet::new();
        for row in value.as_array().expect("rows") {
            for comp in row["components"].as_array().expect("components") {
                if let Some(id) = comp["custom_id"].as_str() {
                    assert!(
                        seen.insert(id.to_string()),
                        "duplicate custom_id '{id}' in one card"
                    );
                }
            }
        }
    }

    fn assert_three_button_rows(rows: &[serenity::CreateActionRow]) {
        let value: serde_json::Value = serde_json::to_value(rows).expect("json");
        for (idx, row) in value.as_array().expect("rows").iter().enumerate() {
            let comps = row["components"].as_array().expect("components");
            assert_eq!(
                comps.len(),
                COMFY_BUTTONS,
                "row {idx} must have exactly {COMFY_BUTTONS} buttons: {row}"
            );
            for comp in comps {
                assert_eq!(comp["type"], 2, "row {idx} must contain buttons only");
            }
        }
    }

    #[test]
    fn every_button_row_uses_the_same_three_slot_grid() {
        let mut rows = vec![
            pagination_row("myvps", 0, 3, Icons::none()),
            dashboard_row(Icons::none()),
            retry_dm_row("tok", Icons::none()),
            create_virt_row("tok", true, Icons::none()),
            create_nav_row("tok", false, Icons::none()),
            create_nav_row("tok", true, Icons::none()),
            manage_action_tools_row("vps-abc", Icons::none()),
            manage_back_row("vps-abc", Icons::none()),
            help_nav_row(
                "aur:help:home:0",
                true,
                "aur:help:home:0",
                false,
                "aur:help:home:1",
                true,
                Icons::none(),
            ),
            help_back_row(
                "aur:help:cat:vps:0",
                "Back to VPS",
                "aur:help:home:0",
                Icons::none(),
            ),
            help_back_row("aur:help:home:0", "", "aur:help:home:0", Icons::none()),
        ];
        rows.extend(vps_action_rows("vps-abc", Icons::none()));
        rows.extend(manage_action_rows("vps-abc", false, Icons::none()));
        rows.extend(manage_action_rows("vps-abc", true, Icons::none()));
        rows.extend(manage_reinstall_confirm_rows("vps-abc", Icons::none()));
        rows.extend(manage_delete_confirm_rows("vps-abc", Icons::none()));
        for row in &rows {
            assert_three_button_rows(std::slice::from_ref(row));
        }
        // Uniqueness is per card: check each builder's rows on its own.
        assert_unique_custom_ids(std::slice::from_ref(&rows[0]));
        for card_rows in [
            vec![pagination_row("myvps", 0, 3, Icons::none())],
            vec![
                dashboard_row(Icons::none()),
                retry_dm_row("tok", Icons::none()),
            ],
            vps_action_rows("vps-abc", Icons::none()),
            manage_action_rows("vps-abc", false, Icons::none()),
            manage_action_rows("vps-abc", true, Icons::none()),
            vec![
                manage_action_tools_row("vps-abc", Icons::none()),
                retry_dm_row("tok", Icons::none()),
            ],
            vec![
                manage_os_select("vps-abc", &[]),
                manage_back_row("vps-abc", Icons::none()),
            ],
            manage_reinstall_confirm_rows("vps-abc", Icons::none()),
            manage_delete_confirm_rows("vps-abc", Icons::none()),
        ] {
            assert_unique_custom_ids(&card_rows);
        }
    }
}
