//! Discord components: buttons, select menus and pagination helpers.
//!
//! Custom id grammar: `aur:<scope>:<action>[:<arg>...]` — always starts with
//! `aur:` so foreign components are ignored safely.

use poise::serenity_prelude as serenity;

/// Maximum components Discord allows per message.
pub const MAX_ROWS: usize = 5;
/// Maximum buttons per row.
pub const MAX_BUTTONS: usize = 5;

/// Number of pages for `total` items with `per_page` per page.
pub fn page_count(total: usize, per_page: usize) -> usize {
    if per_page == 0 {
        return 1;
    }
    total.div_ceil(per_page).max(1)
}

/// Build prev/next pagination row. Buttons are disabled at the edges.
pub fn pagination_row(view: &str, page: usize, total_pages: usize) -> serenity::CreateActionRow {
    let prev = serenity::CreateButton::new(format!("aur:pg:{view}:prev"))
        .label("\u{25C0} Prev")
        .style(serenity::ButtonStyle::Secondary)
        .disabled(page == 0);
    let next = serenity::CreateButton::new(format!("aur:pg:{view}:next"))
        .label("Next \u{25B6}")
        .style(serenity::ButtonStyle::Secondary)
        .disabled(page + 1 >= total_pages.max(1));
    serenity::CreateActionRow::Buttons(vec![prev, next])
}

/// Standard action row shown on a VPS card.
pub fn vps_action_row(vps_id: &str) -> serenity::CreateActionRow {
    serenity::CreateActionRow::Buttons(vec![
        serenity::CreateButton::new(format!("aur:vps:start:{vps_id}"))
            .label("Start")
            .style(serenity::ButtonStyle::Success),
        serenity::CreateButton::new(format!("aur:vps:stop:{vps_id}"))
            .label("Stop")
            .style(serenity::ButtonStyle::Secondary),
        serenity::CreateButton::new(format!("aur:vps:restart:{vps_id}"))
            .label("Restart")
            .style(serenity::ButtonStyle::Primary),
        serenity::CreateButton::new(format!("aur:vps:manage:{vps_id}"))
            .label("Manage")
            .style(serenity::ButtonStyle::Secondary),
        serenity::CreateButton::new(format!("aur:vps:snapshot:{vps_id}"))
            .label("Snapshot")
            .style(serenity::ButtonStyle::Secondary),
    ])
}

/// Dashboard refresh row.
pub fn dashboard_row() -> serenity::CreateActionRow {
    serenity::CreateActionRow::Buttons(vec![
        serenity::CreateButton::new("aur:dash:refresh")
            .label("\u{1F504} Refresh")
            .style(serenity::ButtonStyle::Primary),
        serenity::CreateButton::new("aur:dash:stop")
            .label("Stop auto-refresh")
            .style(serenity::ButtonStyle::Secondary),
    ])
}

/// Retry-DM row shown when secret delivery fails.
pub fn retry_dm_row(job_token: &str) -> serenity::CreateActionRow {
    serenity::CreateActionRow::Buttons(vec![serenity::CreateButton::new(format!(
        "aur:dm:retry:{job_token}"
    ))
    .label("Retry DM")
    .style(serenity::ButtonStyle::Primary)])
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

/// Step 2 of the guided create flow: container or KVM virtual machine.
pub fn create_virt_row(token: &str, kvm_available: bool) -> serenity::CreateActionRow {
    let mut kvm = serenity::CreateButton::new(format!("aur:create:virt:{token}:v"))
        .label("Virtual machine (KVM)")
        .style(serenity::ButtonStyle::Primary);
    if !kvm_available {
        kvm = kvm.disabled(true);
    }
    serenity::CreateActionRow::Buttons(vec![
        serenity::CreateButton::new(format!("aur:create:virt:{token}:c"))
            .label("Container (LXC)")
            .style(serenity::ButtonStyle::Success),
        kvm,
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

/// Cancel button for guided flows.
pub fn create_cancel_row(token: &str) -> serenity::CreateActionRow {
    serenity::CreateActionRow::Buttons(vec![serenity::CreateButton::new(format!(
        "aur:create:cancel:{token}"
    ))
    .label("Cancel")
    .style(serenity::ButtonStyle::Secondary)])
}

/// Select menu for help categories.
pub fn help_select(categories: &[String]) -> serenity::CreateActionRow {
    let options: Vec<serenity::CreateSelectMenuOption> = categories
        .iter()
        .take(25)
        .map(|c| serenity::CreateSelectMenuOption::new(c.clone(), c.clone()))
        .collect();
    serenity::CreateActionRow::SelectMenu(
        serenity::CreateSelectMenu::new(
            "aur:help:select",
            serenity::CreateSelectMenuKind::String { options },
        )
        .placeholder("Jump to a category"),
    )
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
            create_virt_row(token, false),
            create_os_select(token, &[("debian-12".to_string(), "Debian 12".to_string())]),
            create_cancel_row(token),
        ];
        for row in rows {
            let json = serde_json::to_string(&row).expect("component json");
            assert!(json.contains("\"custom_id\":\"aur:create:"), "{json}");
            assert!(json.contains(token), "{json}");
        }
    }
}
