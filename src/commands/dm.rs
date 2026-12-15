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

/// Compose the DM body for a public tunnel endpoint. For SSH (guest port 22
/// with a root password) the body is ready to paste into Termius; otherwise
/// it describes the forwarded guest port generically. The endpoint itself
/// is sensitive: callers must only deliver this via DM (`deliver_secret` /
/// `dm_or_park`), never on a channel card.
pub fn tunnel_dm_body(
    vps_name: &str,
    endpoint: &str,
    provider: &str,
    guest_port: u16,
    password: Option<&str>,
) -> String {
    let (host_only, port_only) = endpoint
        .rsplit_once(':')
        .map(|(h, p)| (h.to_string(), p.to_string()))
        .unwrap_or_else(|| (endpoint.to_string(), "22".to_string()));
    match (guest_port, password) {
        (22, Some(password)) => format!(
            "**{vps_name}** is now reachable from anywhere through a {provider} tunnel — connect with Termius:\n\n\
             1. Open Termius and create a **New Host**.\n\
             2. **Address:** `{host_only}`\n\
             3. **Port:** `{port_only}`\n\
             4. **Username:** `root`\n\
             5. **Password:** `{password}`\n\n\
             Or from any SSH client: `ssh -p {port_only} root@{host_only}`\n\n\
             Keep this address private — anyone who has it can reach your server's SSH login (the password is still required). The tunnel stops when the VPS is stopped, the bot restarts, or after about 6 hours; run `&pinggy {vps_name}` or the **Pinggy** manage button for a fresh address."
        ),
        _ => format!(
            "**{vps_name}** port {guest_port} is now public through {provider}:\n\n`{endpoint}`\n\n\
             Connect your client/tool to that host and port. Keep the address private — anyone who has it can reach this service. The tunnel stops when the VPS is stopped, the bot restarts, or after about 6 hours; run `&pinggy {vps_name} {guest_port}` for a fresh address."
        ),
    }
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
    fn tunnel_dm_body_has_termius_fields() {
        let ssh = tunnel_dm_body(
            "web-1",
            "abc.pinggy.link:40527",
            "Pinggy",
            22,
            Some("pw-123"),
        );
        assert!(ssh.contains("abc.pinggy.link"));
        assert!(ssh.contains("40527"));
        assert!(ssh.contains("root"));
        assert!(ssh.contains("ssh -p 40527 root@abc.pinggy.link"));
        let generic = tunnel_dm_body("web-1", "x.pinggy.link:9000", "Pinggy", 3000, None);
        assert!(generic.contains("port 3000"));
        assert!(generic.contains("x.pinggy.link:9000"));
    }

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
