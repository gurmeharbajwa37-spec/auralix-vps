//! Prefix management commands.

use super::{check_permission, Context, Error};
use crate::db::guilds;
use crate::security::rbac::Permission;
use crate::security::validation;
use crate::ui;

/// Show the current prefix.
#[poise::command(prefix_command, rename = "prefix")]
pub async fn prefix(ctx: Context<'_>) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Public).await? {
        return Ok(());
    }
    let data = ctx.data();
    let current = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let desc = format!(
        "Current prefix: `{current}`\nDefault prefix: `{}`\n\nChange it with `{current}set-prefix <prefix>` (admins).\nRules: 1-5 characters, no whitespace or backticks, must not start with `/`.",
        data.config.default_prefix
    );
    super::send_card(
        ctx,
        ui::info("prefix", &data.config.brand, "Command prefix", &desc),
    )
    .await?;
    Ok(())
}

/// Change the per-guild prefix (admins only).
#[poise::command(prefix_command, rename = "set-prefix")]
pub async fn set_prefix(
    ctx: Context<'_>,
    #[description = "New prefix"] new_prefix: Option<String>,
) -> Result<(), Error> {
    if !check_permission(ctx, Permission::Admin).await? {
        return Ok(());
    }
    let data = ctx.data();
    let current = super::prefix_for(data, ctx.guild_id().map(|g| g.get())).await;
    let Some(new_prefix) = new_prefix else {
        let card = ui::usage(
            "prefix",
            &data.config.brand,
            "set-prefix",
            &current,
            "set-prefix <prefix>",
            "set-prefix $",
            None,
        );
        super::send_card(ctx, card).await?;
        return Ok(());
    };
    let Some(gid) = ctx.guild_id() else {
        super::send_card(
            ctx,
            ui::error(
                "prefix",
                &data.config.brand,
                "per-guild prefixes need a server",
                "Run this command inside a server.",
                "AUR-E-DM",
            ),
        )
        .await?;
        return Ok(());
    };

    match validation::validate_prefix(&new_prefix) {
        Ok(clean) => {
            guilds::set_prefix(data.db.pool(), gid.get(), &clean).await?;
            data.prefixes.write().insert(gid.get(), clean.clone());
            let desc = format!(
                "Prefix updated.\n\n**Old** `{current}`\n**New** `{clean}`\n\nTry it: `{clean}ping`"
            );
            super::send_card(
                ctx,
                ui::success("prefix", &data.config.brand, "Prefix changed", &desc),
            )
            .await?;
        }
        Err(e) => {
            super::send_card(
                ctx,
                ui::error(
                    "prefix",
                    &data.config.brand,
                    &format!("invalid prefix: {e}"),
                    "Pick 1-5 characters without whitespace, backticks, or a leading slash.",
                    "AUR-E-PFX",
                ),
            )
            .await?;
        }
    }
    Ok(())
}
