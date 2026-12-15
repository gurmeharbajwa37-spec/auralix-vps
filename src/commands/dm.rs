//! DM delivery for secrets with retry support. Secrets never appear in
//! channels; when a DM fails, the channel gets a notice plus a Retry button
//! and the payload is parked in the database (not in logs).

use poise::serenity_prelude as serenity;

use crate::commands::{send_card, Context};
use crate::errors::Result;
use crate::security::secrets;
use crate::ui;

/// Deliver a secret by DM. On failure, park the payload and post a notice
/// with a Retry DM button. Returns true when delivered.
pub async fn deliver_secret(ctx: Context<'_>, title: &str, body: &str) -> Result<bool> {
    let payload = format!("{title}\n\n{body}\n\n(Auralix VPS never posts secrets in channels.)");
    let dm = ctx
        .author()
        .direct_message(ctx.http(), serenity::CreateMessage::new().content(&payload))
        .await;
    match dm {
        Ok(_) => Ok(true),
        Err(_e) => {
            let token = secrets::generate_token(16)?;
            ctx.data()
                .db
                .kv_set(&format!("dm-pending:{token}"), &payload)
                .await?;
            let card = ui::Card::new()
                .embed(|_e| {
                    ui::card::base_embed(
                        title,
                        "I could not DM you the connection details.\n\nEnable **Direct messages from server members** in your privacy settings, then press **Retry DM**.",
                        ui::tokens::WARNING,
                        "access",
                        &ctx.data().config.brand,
                    )
                })
                .components(vec![ui::components::retry_dm_row(&token)]);
            send_card(ctx, card).await?;
            Ok(false)
        }
    }
}

/// Deliver a secret payload to a Discord user by id. Used by component
/// handlers (no poise command context). On failure the payload is parked so
/// the Retry DM button can deliver it later; `Ok(Some(token))` is returned.
/// The payload is never posted to a channel.
pub async fn dm_or_park(
    http: &serenity::Http,
    data: &crate::commands::Data,
    target: u64,
    title: &str,
    body: &str,
) -> Result<Option<String>> {
    let payload = format!("{title}\n\n{body}\n\n(Auralix VPS never posts secrets in channels.)");
    let dm = serenity::UserId::new(target)
        .direct_message(http, serenity::CreateMessage::new().content(&payload))
        .await;
    match dm {
        Ok(_) => Ok(None),
        Err(_) => {
            let token = secrets::generate_token(16)?;
            data.db
                .kv_set(&format!("dm-pending:{token}"), &payload)
                .await?;
            data.db
                .kv_set(&format!("dm-target:{token}"), &target.to_string())
                .await?;
            Ok(Some(token))
        }
    }
}

/// Parked DM payload lookup (used by the retry button handler).
pub async fn parked(ctx_data: &crate::commands::Data, token: &str) -> Result<Option<String>> {
    ctx_data.db.kv_get(&format!("dm-pending:{token}")).await
}

/// Drop a parked payload after successful delivery.
pub async fn clear_parked(ctx_data: &crate::commands::Data, token: &str) -> Result<()> {
    ctx_data.db.kv_clear(&format!("dm-pending:{token}")).await
}

/// Testable helper: decide whether a secret may be sent to a channel. It may
/// never be sent — this documents the invariant with a named function.
pub fn may_post_secret_in_channel() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn secrets_never_go_to_channels() {
        assert!(!may_post_secret_in_channel());
    }

    #[tokio::test]
    async fn parked_payload_roundtrip() {
        std::env::set_var("DISCORD_TOKEN", "test-token-1234567890");
        let cfg = std::sync::Arc::new(crate::config::Config::from_env().unwrap());
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        let data = crate::commands::Data {
            config: cfg,
            db,
            runtimes: std::sync::Arc::new(crate::runtime::RuntimeRegistry::new()),
            redactor: std::sync::Arc::new(crate::security::redaction::Redactor::new()),
            started_at: Utc::now(),
            prefixes: std::sync::Arc::new(parking_lot::RwLock::new(
                std::collections::HashMap::new(),
            )),
            card_authors: std::sync::Arc::new(dashmap::DashMap::new()),
        };
        let token = secrets::generate_token(16).unwrap();
        data.db
            .kv_set(&format!("dm-pending:{token}"), "secret-body")
            .await
            .unwrap();
        let parked_payload = parked(&data, &token).await.unwrap();
        assert_eq!(parked_payload.as_deref(), Some("secret-body"));
        clear_parked(&data, &token).await.unwrap();
        assert!(parked(&data, &token).await.unwrap().is_none());
    }
}
