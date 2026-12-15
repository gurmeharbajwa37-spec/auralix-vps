//! Help system: categorized overview, per-command details and search.

use poise::serenity_prelude as serenity;

use super::card::{base_embed, Card};
use super::components;
use super::tokens;
use crate::commands::catalog::{self, CommandInfo};

/// Category overview card for one page.
pub fn help_overview(brand: &str, prefix: &str, page: usize) -> Card {
    let cats: Vec<&(&str, &str)> = catalog::CATEGORIES.iter().collect();
    let mut desc = String::from("Run `&help <command>` for details.\n\n");
    for (key, name) in &cats {
        let count = catalog::by_category(key).len();
        desc.push_str(&format!("**{name}** \u{2022} {count} commands\n"));
    }
    desc.push_str(&format!("\nCurrent prefix: `{prefix}`"));
    let total_pages = components::page_count(cats.len(), 5);
    Card::new()
        .embed(|_e| {
            base_embed(
                format!("Help \u{2022} {brand}"),
                desc,
                tokens::ACCENT,
                "help",
                brand,
            )
        })
        .components(vec![
            components::help_select(
                &cats
                    .iter()
                    .map(|(_, name)| name.to_string())
                    .collect::<Vec<_>>(),
            ),
            components::pagination_row("help", page.min(total_pages - 1), total_pages),
        ])
}

/// Category detail card.
pub fn help_category(brand: &str, prefix: &str, category: &str) -> Card {
    let cmds = catalog::by_category(category);
    let name = catalog::category_name(category);
    let mut desc = String::new();
    for c in &cmds {
        desc.push_str(&format!(
            "`{prefix}{}` \u{2014} {}\n",
            c.name, c.description
        ));
    }
    if desc.is_empty() {
        desc = "No commands in this category.".into();
    }
    Card::new().embed(|_e| base_embed(name, desc, tokens::INFO, "help", brand))
}

/// Single command detail card: usage, aliases, permission, example.
pub fn help_command(brand: &str, prefix: &str, cmd: &CommandInfo) -> Card {
    let mut aliases = cmd.aliases.join(", ");
    if aliases.is_empty() {
        aliases = "\u{2014}".into();
    }
    let aliases = aliases
        .split(", ")
        .map(|a| format!("`{prefix}{a}`"))
        .collect::<Vec<_>>()
        .join(", ");
    Card::new().embed(|_e| {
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
}

/// Help search results.
pub fn help_search(brand: &str, prefix: &str, query: &str, results: &[&CommandInfo]) -> Card {
    let desc = if results.is_empty() {
        match catalog::suggest(query, 3) {
            Some(c) => format!("No match for `{query}`. Did you mean `{prefix}{}`?", c.name),
            None => format!("No commands match `{query}`. Try `{prefix}commands`."),
        }
    } else {
        results
            .iter()
            .map(|c| format!("`{prefix}{}` \u{2014} {}", c.name, c.description))
            .collect::<Vec<_>>()
            .join("\n")
    };
    Card::new().embed(|_e| {
        base_embed(
            format!("Search: {query}"),
            desc,
            tokens::INFO,
            "help",
            brand,
        )
    })
}

/// Quick help card: the essential commands.
pub fn quick_help(brand: &str, prefix: &str) -> Card {
    let essential = [
        "create", "myvps", "vpsinfo", "ssh", "ports", "help", "status",
    ];
    let desc = essential
        .iter()
        .filter_map(|n| catalog::find(n))
        .map(|c| format!("`{prefix}{:<12}` \u{2014} {}", c.name, c.description))
        .collect::<Vec<_>>()
        .join("\n");
    Card::new()
        .embed(|_e| base_embed("Quick help", desc, tokens::INFO, "help", brand))
        .components(vec![serenity::CreateActionRow::Buttons(vec![
            serenity::CreateButton::new("aur:help:cat:general")
                .label("Full help")
                .style(serenity::ButtonStyle::Primary),
        ])])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overview_renders() {
        let card = help_overview("Auralix VPS", "&", 0);
        assert!(card.embed.is_some());
        assert!(!card.components.is_empty());
    }

    #[test]
    fn category_and_command_render() {
        let cat = help_category("brand", "&", "vps");
        assert!(cat.embed.is_some());
        let cmd = catalog::find("deploy").unwrap();
        let c = help_command("brand", "&", cmd);
        assert!(c.embed.is_some());
    }

    #[test]
    fn search_card() {
        let card = help_search("brand", "&", "zzz", &[]);
        assert!(card.embed.is_some());
        let hits = catalog::by_category("vps");
        let card2 = help_search("brand", "&", "web", &hits);
        assert!(card2.embed.is_some());
    }
}
