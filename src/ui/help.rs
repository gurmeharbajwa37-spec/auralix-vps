//! Help system: categorized overview, per-command details and search.
//!
//! Every control emitted here is handled by `commands::interactions::help_jump`:
//! category select (`aur:help:select`), command select (`aur:help:command`),
//! navigation buttons (`aur:help:home:<page>`, `aur:help:cat:<key>:<page>`,
//! `aur:help:cmd:<name>`).

use super::card::{base_embed, Card};
use super::components;
use super::emoji::Icons;
use super::tokens;
use crate::commands::catalog::{self, CommandInfo};
use crate::security::rbac::Role;

const CATEGORIES_PER_PAGE: usize = 5;
const COMMANDS_PER_PAGE: usize = 10;

/// Category dropdown options visible to `role`, with visible command counts.
fn category_options(role: Role) -> Vec<(String, String, usize)> {
    catalog::visible_categories(role)
        .iter()
        .map(|(key, name)| {
            (
                (*key).to_string(),
                (*name).to_string(),
                catalog::visible_by_category(key, role).len(),
            )
        })
        .collect()
}

/// Total number of commands visible to `role`.
fn visible_command_count(role: Role) -> usize {
    catalog::COMMANDS
        .iter()
        .filter(|c| catalog::visible(c, role))
        .count()
}

/// Category overview card for one page.
pub fn help_overview(brand: &str, prefix: &str, page: usize, icons: Icons, role: Role) -> Card {
    let cats = catalog::visible_categories(role);
    let total_pages = components::page_count(cats.len(), CATEGORIES_PER_PAGE);
    let page = page.min(total_pages - 1);
    let start = page * CATEGORIES_PER_PAGE;
    let end = (start + CATEGORIES_PER_PAGE).min(cats.len());
    let mut desc = format!(
        "Browse a category below, or run `{prefix}help <command>` for details on one command.\n\n"
    );
    for (key, name) in &cats[start..end] {
        let cmds = catalog::visible_by_category(key, role);
        let samples = cmds
            .iter()
            .take(4)
            .map(|c| format!("`{prefix}{}`", c.name))
            .collect::<Vec<_>>()
            .join(", ");
        desc.push_str(&format!(
            "**{name}** \u{2022} {} commands\n{samples}\n\n",
            cmds.len()
        ));
    }
    desc.push_str(&format!(
        "Page **{}/{}** \u{2022} {} commands in {} categories\nCurrent prefix: `{prefix}`",
        page + 1,
        total_pages,
        visible_command_count(role),
        cats.len()
    ));
    let prev_id = format!("aur:help:home:{}", page.saturating_sub(1));
    let next_id = format!("aur:help:home:{}", (page + 1).min(total_pages - 1));
    let nav = components::help_nav_row(
        &prev_id,
        page == 0,
        "aur:help:home:0",
        page == 0,
        &next_id,
        page + 1 >= total_pages,
        icons,
    );
    Card::new()
        .embed(|_e| {
            base_embed(
                format!("{} Help \u{2022} {brand}", icons.markdown("help", "")),
                desc,
                tokens::ACCENT,
                "help",
                brand,
            )
        })
        .components(vec![components::help_select(&category_options(role)), nav])
}

/// Category detail card for one page of commands.
pub fn help_category(
    brand: &str,
    prefix: &str,
    category: &str,
    page: usize,
    icons: Icons,
    role: Role,
) -> Card {
    let key = catalog::category_key(category).unwrap_or(category);
    let cmds = catalog::visible_by_category(key, role);
    let name = catalog::category_name(key);
    let total_pages = components::page_count(cmds.len(), COMMANDS_PER_PAGE);
    let page = page.min(total_pages - 1);
    let start = page * COMMANDS_PER_PAGE;
    let end = (start + COMMANDS_PER_PAGE).min(cmds.len());
    let slice = if cmds.is_empty() {
        &cmds[..]
    } else {
        &cmds[start..end]
    };
    let mut desc = if cmds.is_empty() {
        "No commands in this category yet.".to_string()
    } else {
        let mut out = format!("**{} commands** in this category.\n\n", cmds.len());
        for c in slice {
            out.push_str(&format!(
                "`{prefix}{}` \u{2014} {}\n",
                c.name, c.description
            ));
        }
        out.push_str(&format!(
            "\nPage **{}/{}** \u{2022} pick a command below for usage, aliases and examples.",
            page + 1,
            total_pages
        ));
        out
    };
    if desc.is_empty() {
        desc = "No commands in this category yet.".into();
    }
    let mut rows = Vec::new();
    if !slice.is_empty() {
        let options: Vec<(String, String)> = slice
            .iter()
            .map(|c| (c.name.to_string(), c.description.to_string()))
            .collect();
        rows.push(components::help_command_select(&options));
    }
    rows.push(components::help_select(&category_options(role)));
    let prev_id = format!("aur:help:cat:{key}:{}", page.saturating_sub(1));
    let next_id = format!("aur:help:cat:{key}:{}", (page + 1).min(total_pages - 1));
    rows.push(components::help_nav_row(
        &prev_id,
        page == 0,
        "aur:help:home:0",
        false,
        &next_id,
        page + 1 >= total_pages,
        icons,
    ));
    Card::new()
        .embed(|_e| {
            base_embed(
                format!("{} {name} \u{2022} Help", icons.markdown("help", "")),
                desc,
                tokens::INFO,
                "help",
                brand,
            )
        })
        .components(rows)
}

/// Single command detail card: usage, aliases, permission, example.
pub fn help_command(
    brand: &str,
    prefix: &str,
    cmd: &CommandInfo,
    icons: Icons,
    role: Role,
) -> Card {
    let mut aliases = cmd.aliases.join(", ");
    if aliases.is_empty() {
        aliases = "\u{2014}".into();
    }
    let aliases = aliases
        .split(", ")
        .map(|a| format!("`{prefix}{a}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let back_id = format!("aur:help:cat:{}:0", cmd.category);
    let back_label = format!("Back to {}", catalog::category_name(cmd.category));
    Card::new()
        .embed(|_e| {
            base_embed(
                format!("{prefix}{}", cmd.name),
                cmd.description,
                tokens::ACCENT,
                "help",
                brand,
            )
            .field("Usage", format!("`{prefix}{}`", cmd.usage), false)
            .field("Example", format!("`{prefix}{}`", cmd.example), true)
            .field("Aliases", aliases, true)
            .field(
                "Required role",
                cmd.permission.min_role().as_str().to_string(),
                true,
            )
        })
        .components(vec![
            components::help_select(&category_options(role)),
            components::help_back_row(&back_id, &back_label, "aur:help:home:0", icons),
        ])
}

/// Help search results.
pub fn help_search(
    brand: &str,
    prefix: &str,
    query: &str,
    results: &[&CommandInfo],
    icons: Icons,
    role: Role,
) -> Card {
    // Only surface commands this role is allowed to see.
    let results: Vec<&CommandInfo> = results
        .iter()
        .copied()
        .filter(|c| catalog::visible(c, role))
        .collect();
    let suggestion = if results.is_empty() {
        catalog::suggest(query, 3).filter(|c| catalog::visible(c, role))
    } else {
        None
    };
    let desc = if results.is_empty() {
        match suggestion {
            Some(c) => format!("No match for `{query}`. Did you mean `{prefix}{}`?", c.name),
            None => {
                format!("No commands match `{query}`. Try `{prefix}help` to browse all commands.")
            }
        }
    } else {
        let mut out = format!("Found **{}** command(s) for `{query}`:\n\n", results.len());
        for c in &results {
            out.push_str(&format!(
                "`{prefix}{}` \u{2014} {}\n",
                c.name, c.description
            ));
        }
        out.push_str("\nPick a command below for usage, aliases and examples.");
        out
    };
    let mut rows = Vec::new();
    if !results.is_empty() {
        let options: Vec<(String, String)> = results
            .iter()
            .map(|c| (c.name.to_string(), c.description.to_string()))
            .collect();
        rows.push(components::help_command_select(&options));
    }
    if let Some(c) = suggestion {
        let cmd_id = format!("aur:help:cmd:{}", c.name);
        let label = format!("Open {prefix}{}", c.name);
        rows.push(components::help_back_row(
            &cmd_id,
            &label,
            "aur:help:home:0",
            icons,
        ));
    } else {
        rows.push(components::help_back_row(
            "aur:help:home:0",
            "All categories",
            "aur:help:home:0",
            icons,
        ));
    }
    Card::new()
        .embed(|_e| {
            base_embed(
                format!("{} Search: {query}", icons.markdown("help", "")),
                desc,
                tokens::INFO,
                "help",
                brand,
            )
        })
        .components(rows)
}

/// Quick help card: the essential commands.
pub fn quick_help(brand: &str, prefix: &str, icons: Icons, role: Role) -> Card {
    let essential = [
        "create", "myvps", "vpsinfo", "ssh", "ports", "help", "status",
    ];
    let desc = essential
        .iter()
        .filter_map(|n| catalog::find(n))
        .filter(|c| catalog::visible(c, role))
        .map(|c| format!("`{prefix}{:<12}` \u{2014} {}", c.name, c.description))
        .collect::<Vec<_>>()
        .join("\n");
    Card::new()
        .embed(|_e| {
            base_embed(
                format!("{} Quick help", icons.markdown("quick", "")),
                desc,
                tokens::INFO,
                "help",
                brand,
            )
        })
        .components(vec![
            components::help_select(&category_options(role)),
            components::help_back_row("aur:help:home:0", "", "aur:help:home:0", icons),
        ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn components_json(card: &Card) -> String {
        serde_json::to_string(&card.components).expect("components json")
    }

    #[test]
    fn overview_renders_select_and_working_pager() {
        let card = help_overview("Auralix VPS", "&", 0, Icons::none(), Role::Admin);
        assert!(card.embed.is_some());
        assert_eq!(card.components.len(), 2);
        let json = components_json(&card);
        assert!(json.contains("aur:help:select"), "{json}");
        // Select option values are category keys, not labels.
        assert!(json.contains("\"value\":\"vps\""), "{json}");
        // Page 0: prev/home disabled, next targets page 1.
        assert!(json.contains("\"custom_id\":\"aur:help:home:1\""), "{json}");
        let value: serde_json::Value = serde_json::to_value(&card.components).expect("json");
        let rows = value.as_array().expect("rows");
        let buttons = rows[1]["components"].as_array().expect("buttons");
        assert_eq!(buttons.len(), 3);
        assert_eq!(buttons[0]["disabled"], true);
        assert_eq!(buttons[2]["disabled"], false);
    }

    #[test]
    fn overview_paginates_categories() {
        let p0 = help_overview("brand", "&", 0, Icons::none(), Role::Admin);
        let p1 = help_overview("brand", "&", 1, Icons::none(), Role::Admin);
        let p2 = help_overview("brand", "&", 99, Icons::none(), Role::Admin);
        let j0 = components_json(&p0);
        assert!(j0.contains("\"custom_id\":\"aur:help:home:1\""), "{j0}");
        assert!(!j0.contains("\"custom_id\":\"aur:help:home:2\""), "{j0}");
        let j1 = components_json(&p1);
        assert!(j1.contains("\"custom_id\":\"aur:help:home:0\""), "{j1}");
        assert!(j1.contains("\"custom_id\":\"aur:help:home:2\""), "{j1}");
        let j2 = components_json(&p2);
        assert!(j2.contains("\"custom_id\":\"aur:help:home:1\""), "{j2}");
        assert!(!j2.contains("\"custom_id\":\"aur:help:home:3\""), "{j2}");
    }

    #[test]
    fn category_card_has_commands_select_and_navigation() {
        let cat = help_category("brand", "&", "VPS lifecycle", 0, Icons::none(), Role::Admin);
        assert!(cat.embed.is_some());
        assert_eq!(cat.components.len(), 3);
        let json = components_json(&cat);
        assert!(json.contains("aur:help:command"), "{json}");
        assert!(json.contains("aur:help:select"), "{json}");
        assert!(json.contains("\"value\":\"myvps\""), "{json}");
        assert!(
            json.contains("\"custom_id\":\"aur:help:cat:vps:1\""),
            "{json}"
        );
        assert!(json.contains("\"custom_id\":\"aur:help:home:0\""), "{json}");
        // Page 1 exists for the large vps category and points back to page 0.
        let page1 = help_category("brand", "&", "vps", 1, Icons::none(), Role::Admin);
        let j1 = components_json(&page1);
        assert!(j1.contains("\"custom_id\":\"aur:help:cat:vps:0\""), "{j1}");
    }

    #[test]
    fn command_card_has_back_links() {
        let cmd = catalog::find("deploy").expect("deploy");
        let c = help_command("brand", "&", cmd, Icons::none(), Role::Admin);
        assert!(c.embed.is_some());
        let json = components_json(&c);
        assert!(
            json.contains("\"custom_id\":\"aur:help:cat:vps:0\""),
            "{json}"
        );
        assert!(json.contains("\"custom_id\":\"aur:help:home:0\""), "{json}");
        assert!(json.contains("aur:help:select"), "{json}");
    }

    #[test]
    fn search_card_is_interactive() {
        let empty = help_search("brand", "&", "zzz", &[], Icons::none(), Role::Admin);
        assert!(empty.embed.is_some());
        let empty_json = components_json(&empty);
        assert!(
            empty_json.contains("\"custom_id\":\"aur:help:home:0\""),
            "{empty_json}"
        );
        let hits = catalog::by_category("vps");
        let card = help_search("brand", "&", "web", &hits, Icons::none(), Role::Admin);
        assert!(card.embed.is_some());
        let json = components_json(&card);
        assert!(json.contains("aur:help:command"), "{json}");
        assert!(json.contains("\"custom_id\":\"aur:help:home:0\""), "{json}");
        // A close typo offers a button opening the suggested command.
        let typo = help_search("brand", "&", "hlep", &[], Icons::none(), Role::Admin);
        let typo_json = components_json(&typo);
        assert!(
            typo_json.contains("\"custom_id\":\"aur:help:cmd:help\""),
            "{typo_json}"
        );
    }

    #[test]
    fn quick_help_opens_real_overview() {
        let card = quick_help("brand", "&", Icons::none(), Role::Admin);
        let json = components_json(&card);
        assert!(json.contains("\"custom_id\":\"aur:help:home:0\""), "{json}");
        assert!(!json.contains("aur:help:cat:general"), "{json}");
    }

    fn custom_ids(card: &Card) -> Vec<String> {
        let value = serde_json::to_value(&card.components).expect("components json");
        let mut ids = Vec::new();
        for row in value.as_array().expect("rows") {
            for comp in row["components"].as_array().expect("components") {
                if let Some(id) = comp["custom_id"].as_str() {
                    ids.push(id.to_string());
                }
            }
        }
        ids
    }

    /// Discord rejects any message whose components repeat a `custom_id`, so
    /// every card must use unique ids — including disabled edge buttons.
    fn assert_unique_ids(card: &Card, context: &str) {
        let mut seen = std::collections::HashSet::new();
        for id in custom_ids(card) {
            assert!(
                seen.insert(id.clone()),
                "duplicate custom_id '{id}' in {context}: {:?}",
                custom_ids(card)
            );
        }
    }

    #[test]
    fn no_help_card_repeats_a_custom_id() {
        for page in 0..components::page_count(catalog::CATEGORIES.len(), CATEGORIES_PER_PAGE) {
            assert_unique_ids(
                &help_overview("brand", "&", page, Icons::none(), Role::Admin),
                &format!("overview {page}"),
            );
        }
        for (key, _) in catalog::CATEGORIES {
            let pages = components::page_count(catalog::by_category(key).len(), COMMANDS_PER_PAGE);
            for page in 0..pages {
                assert_unique_ids(
                    &help_category("brand", "&", key, page, Icons::none(), Role::Admin),
                    &format!("category {key} page {page}"),
                );
            }
        }
        for cmd in catalog::COMMANDS {
            assert_unique_ids(
                &help_command("brand", "&", cmd, Icons::none(), Role::Admin),
                &format!("command {}", cmd.name),
            );
        }
        let hits = catalog::by_category("vps");
        assert_unique_ids(
            &help_search("brand", "&", "web", &hits, Icons::none(), Role::Admin),
            "search hits",
        );
        assert_unique_ids(
            &help_search("brand", "&", "zzz", &[], Icons::none(), Role::Admin),
            "search empty",
        );
        assert_unique_ids(
            &help_search("brand", "&", "hlep", &[], Icons::none(), Role::Admin),
            "search typo",
        );
        assert_unique_ids(
            &quick_help("brand", "&", Icons::none(), Role::Admin),
            "quick help",
        );
    }

    #[test]
    fn snapshot_commands_are_removed() {
        for name in [
            "snapshot-create",
            "snapshot-list",
            "snapshot-delete",
            "snap",
            "snaps",
        ] {
            assert!(catalog::find(name).is_none(), "{name} still catalogued");
        }
        assert!(catalog::by_category("vps")
            .iter()
            .all(|c| !c.name.contains("snapshot")));
    }
}
