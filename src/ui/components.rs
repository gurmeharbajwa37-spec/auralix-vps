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
}
