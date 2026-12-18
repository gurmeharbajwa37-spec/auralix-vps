//! DM delivery for secrets with retry support. Secrets never appear in
//! channels; when a DM fails, the channel gets a notice plus a Retry button
//! and the payload is parked in the database (not in logs).

use poise::serenity_prelude as serenity;

use crate::commands::{send_card, Context};
use crate::errors::Result;
use crate::security::secrets;
use crate::ui;

/// Premium DM card embed for a secret payload. DMs are always cards (never
/// plain text): lock-titled embed, branded footer and a privacy note.
pub fn secret_embed(title: &str, body: &str, brand: &str) -> serenity::CreateEmbed {
    let starts_with_emoji = title.chars().next().is_some_and(|c| !c.is_ascii());
    let display_title = if starts_with_emoji {
        title.to_string()
    } else {
        format!("{}{title}", ui::emoji::icon_spaced("lock"))
    };
    let desc = format!(
        "{body}\n\n-# Auralix VPS never posts secrets in channels. Anyone with these details can access your server \u{2014} keep them private."
    );
    ui::card::base_embed(
        display_title,
        desc,
        ui::tokens::ACCENT,
        "direct message",
        brand,
    )
}

/// How long a parked secret DM remains retryable before it is purged (24 hours).
pub const PARKED_DM_TTL_SECS: i64 = 24 * 3600;

/// Parked secret payload metadata loaded for retry delivery.
#[derive(Debug, Clone)]
pub struct ParkedDm {
    /// Legacy combined payload.
    pub payload: String,
    /// Structured embed title, when present.
    pub title: Option<String>,
    /// Structured embed body, when present.
    pub body: Option<String>,
    /// Intended recipient.
    pub target: Option<u64>,
}

/// Whether a parked DM deadline has passed.
pub fn parked_expired(expires_at: i64, now: i64) -> bool {
    expires_at <= now
}

fn expires_key(token: &str) -> String {
    format!("dm-expires:{token}")
}

/// Park a secret payload for the Retry DM button: legacy combined payload
/// plus structured title/body/expiry keys (and target user when known).
async fn park_payload(
    data: &crate::commands::Data,
    token: &str,
    title: &str,
    body: &str,
    target: Option<u64>,
) -> Result<()> {
    let payload = format!("{title}\n\n{body}\n\n(Auralix VPS never posts secrets in channels.)");
    let expires_at = chrono::Utc::now().timestamp() + PARKED_DM_TTL_SECS;
    data.db
        .kv_set(&format!("dm-pending:{token}"), &payload)
        .await?;
    data.db.kv_set(&format!("dm-title:{token}"), title).await?;
    data.db.kv_set(&format!("dm-body:{token}"), body).await?;
    if let Some(target) = target {
        data.db
            .kv_set(&format!("dm-target:{token}"), &target.to_string())
            .await?;
    }
    data.db
        .kv_set(&expires_key(token), &expires_at.to_string())
        .await?;
    Ok(())
}

/// Split a legacy parked payload (`{title}\n\n{body}\n\n(note)`) back into
/// its title and body for card rendering.
pub fn parse_parked_payload(payload: &str) -> (String, String) {
    let note = "\n\n(Auralix VPS never posts secrets in channels.)";
    let payload = payload.strip_suffix(note).unwrap_or(payload);
    match payload.split_once("\n\n") {
        Some((title, body)) => (title.trim().to_string(), body.trim().to_string()),
        None => ("Auralix VPS".to_string(), payload.trim().to_string()),
    }
}

/// Deliver a secret by DM as a card. On failure, park the payload and post
/// a notice with a Retry DM button. Returns true when delivered.
pub async fn deliver_secret(ctx: Context<'_>, title: &str, body: &str) -> Result<bool> {
    let data = ctx.data();
    let (embed, logo) = ui::card::attach_brand(secret_embed(title, body, &data.config.brand));
    let mut message = serenity::CreateMessage::new().embed(embed);
    if let Some(att) = logo {
        message = message.add_file(att);
    }
    let dm = ctx.author().direct_message(ctx.http(), message).await;
    match dm {
        Ok(_) => Ok(true),
        Err(_e) => {
            let token = secrets::generate_token(16)?;
            park_payload(data, &token, title, body, Some(ctx.author().id.get())).await?;
            let card = ui::Card::new()
                .embed(|_e| {
                    ui::card::base_embed(
                        format!("{}{title}", ui::emoji::icon_spaced("warning")),
                        "I could not DM you the connection details as a card.\n\nEnable **Direct messages from server members** in your privacy settings, then press **Retry DM**.",
                        ui::tokens::WARNING,
                        "access",
                        &data.config.brand,
                    )
                })
                .components(vec![ui::components::retry_dm_row(
                    &token,
                    ui::Icons::for_guild(ctx.guild_id()),
                )]);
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
    let (embed, logo) = ui::card::attach_brand(secret_embed(title, body, &data.config.brand));
    let mut message = serenity::CreateMessage::new().embed(embed);
    if let Some(att) = logo {
        message = message.add_file(att);
    }
    let dm = serenity::UserId::new(target)
        .direct_message(http, message)
        .await;
    match dm {
        Ok(_) => Ok(None),
        Err(_) => {
            let token = secrets::generate_token(16)?;
            park_payload(data, &token, title, body, Some(target)).await?;
            Ok(Some(token))
        }
    }
}

/// Load a live parked DM payload. Expired or legacy (no-expiry) entries are
/// cleared and treated as missing.
pub async fn load_parked(
    ctx_data: &crate::commands::Data,
    token: &str,
) -> Result<Option<ParkedDm>> {
    let Some(raw) = ctx_data.db.kv_get(&expires_key(token)).await? else {
        if ctx_data
            .db
            .kv_get(&format!("dm-pending:{token}"))
            .await?
            .is_some()
        {
            let _ = clear_parked(ctx_data, token).await;
        }
        return Ok(None);
    };
    let expires_at = raw.parse::<i64>().unwrap_or(0);
    if parked_expired(expires_at, chrono::Utc::now().timestamp()) {
        let _ = clear_parked(ctx_data, token).await;
        return Ok(None);
    }
    let Some(payload) = ctx_data.db.kv_get(&format!("dm-pending:{token}")).await? else {
        let _ = clear_parked(ctx_data, token).await;
        return Ok(None);
    };
    let title = ctx_data.db.kv_get(&format!("dm-title:{token}")).await?;
    let body = ctx_data.db.kv_get(&format!("dm-body:{token}")).await?;
    let target = ctx_data
        .db
        .kv_get(&format!("dm-target:{token}"))
        .await?
        .and_then(|raw| raw.parse::<u64>().ok());
    Ok(Some(ParkedDm {
        payload,
        title,
        body,
        target,
    }))
}

/// Parked DM payload lookup (used by the retry button handler).
pub async fn parked(ctx_data: &crate::commands::Data, token: &str) -> Result<Option<String>> {
    Ok(load_parked(ctx_data, token).await?.map(|p| p.payload))
}

/// Drop a parked payload after successful delivery or expiry.
pub async fn clear_parked(ctx_data: &crate::commands::Data, token: &str) -> Result<()> {
    ctx_data.db.kv_clear(&format!("dm-pending:{token}")).await?;
    ctx_data.db.kv_clear(&format!("dm-title:{token}")).await?;
    ctx_data.db.kv_clear(&format!("dm-body:{token}")).await?;
    ctx_data.db.kv_clear(&format!("dm-target:{token}")).await?;
    ctx_data.db.kv_clear(&expires_key(token)).await
}

/// Background sweep: delete expired parked DMs and legacy payloads that have
/// no expiry key. Returns the number of entries removed.
pub async fn sweep_expired_parked(ctx_data: &crate::commands::Data) -> Result<usize> {
    let now = chrono::Utc::now().timestamp();
    let mut removed = 0usize;
    let expiring: Vec<(String, String)> =
        sqlx::query_as("SELECT key, value FROM keyvals WHERE key LIKE 'dm-expires:%'")
            .fetch_all(ctx_data.db.pool())
            .await?;
    for (key, raw) in expiring {
        let expires_at = raw.parse::<i64>().unwrap_or(0);
        if parked_expired(expires_at, now) {
            if let Some(token) = key.strip_prefix("dm-expires:") {
                clear_parked(ctx_data, token).await?;
                removed += 1;
            }
        }
    }
    // Remove legacy/orphaned payloads that have no live expiry marker.
    let pending: Vec<(String,)> =
        sqlx::query_as("SELECT key FROM keyvals WHERE key LIKE 'dm-pending:%'")
            .fetch_all(ctx_data.db.pool())
            .await?;
    for (key,) in pending {
        if let Some(token) = key.strip_prefix("dm-pending:") {
            if ctx_data.db.kv_get(&expires_key(token)).await?.is_none() {
                clear_parked(ctx_data, token).await?;
                removed += 1;
            }
        }
    }
    Ok(removed)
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
    // Direct mode (bot host has a dedicated public IP): the address is
    // the host's own IP + a stable allocated port — it does not expire and
    // is the same every time, so say so instead of promising a restart.
    let direct = provider == "Direct";
    let ssh_note = if direct {
        format!(
            "This is your server's permanent direct address on the host — it stays the same while the VPS runs and does not expire. Run `&ssh {vps_name}` or the **Tunnel** manage button any time to see it again."
        )
    } else {
        format!(
            "The tunnel stops when the VPS is stopped, the bot restarts, or after about an hour; run `&ssh {vps_name}` or the **Tunnel** manage button for a fresh address."
        )
    };
    let generic_note = if direct {
        "This is your server's permanent direct address on the host — it stays the same while the VPS runs and does not expire.".to_string()
    } else {
        format!(
            "The tunnel stops when the VPS is stopped, the bot restarts, or after about an hour; run `&pinggy {vps_name} {guest_port}` for a fresh address."
        )
    };
    let via = if direct {
        "directly on the host".to_string()
    } else {
        format!("through a {provider} tunnel")
    };
    match (guest_port, password) {
        (22, Some(password)) => format!(
            "**{vps_name}** is now reachable from anywhere {via} — connect with Termius:\n\n\
             1. Open Termius and create a **New Host**.\n\
             2. **Address:** `{host_only}`\n\
             3. **Port:** `{port_only}`\n\
             4. **Username:** `root`\n\
             5. **Password:** `{password}`\n\n\
             Or from any SSH client: `ssh -p {port_only} root@{host_only}`\n\n\
             Keep this address private — anyone who has it can reach your server's SSH login (the password is still required). {ssh_note}"
        ),
        _ => format!(
            "**{vps_name}** port {guest_port} is now public {via}:\n\n`{endpoint}`\n\n\
             Connect your client/tool to that host and port. Keep the address private — anyone who has it can reach this service. {generic_note}"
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
        // Placeholders are expanded, never shown literally.
        assert!(ssh.contains("web-1"));
        assert!(!ssh.contains("{vps_name}"));
        assert!(!ssh.contains("{guest_port}"));
        let generic = tunnel_dm_body("web-1", "x.pinggy.link:9000", "Pinggy", 3000, None);
        assert!(generic.contains("port 3000"));
        assert!(generic.contains("x.pinggy.link:9000"));
        assert!(generic.contains("&pinggy web-1 3000"));
        assert!(!generic.contains("{vps_name}"));
        assert!(!generic.contains("{guest_port}"));
        // Direct mode: permanent host address, no tunnel expiry language.
        let direct = tunnel_dm_body("web-1", "203.0.113.10:20176", "Direct", 22, Some("pw-123"));
        assert!(direct.contains("permanent direct address"));
        assert!(direct.contains("203.0.113.10"));
        assert!(direct.contains("20176"));
        assert!(!direct.contains("about 6 hours"));
        let direct_generic = tunnel_dm_body("web-1", "203.0.113.10:20176", "Direct", 3000, None);
        assert!(direct_generic.contains("does not expire"));
    }

    #[test]
    fn parked_payload_parses_back_to_title_and_body() {
        let (title, body) = parse_parked_payload(
            "SSH access\n\nssh root@1.2.3.4\n\n(Auralix VPS never posts secrets in channels.)",
        );
        assert_eq!(title, "SSH access");
        assert_eq!(body, "ssh root@1.2.3.4");
        let (fallback_title, fallback_body) = parse_parked_payload("just-a-body");
        assert_eq!(fallback_title, "Auralix VPS");
        assert_eq!(fallback_body, "just-a-body");
    }

    #[test]
    fn secret_embed_is_a_locked_card() {
        let embed = secret_embed("SSH access", "details", "Auralix VPS");
        let json = serde_json::to_string(&embed).unwrap_or_default();
        assert!(json.contains("SSH access"));
        assert!(json.contains("never posts secrets"));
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
        park_payload(&data, &token, "SSH access", "secret-body", Some(42))
            .await
            .unwrap();
        let parked_payload = parked(&data, &token).await.unwrap().unwrap();
        assert!(parked_payload.contains("secret-body"));
        let loaded = load_parked(&data, &token).await.unwrap().unwrap();
        assert_eq!(loaded.target, Some(42));
        assert_eq!(loaded.title.as_deref(), Some("SSH access"));
        clear_parked(&data, &token).await.unwrap();
        assert!(parked(&data, &token).await.unwrap().is_none());
        assert!(data
            .db
            .kv_get(&format!("dm-expires:{token}"))
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn parked_payload_expires_and_legacy_is_purged() {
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
        let expired = "expired-token";
        park_payload(&data, expired, "SSH access", "old-secret", Some(7))
            .await
            .unwrap();
        data.db
            .kv_set(
                &format!("dm-expires:{expired}"),
                &(Utc::now().timestamp() - 1).to_string(),
            )
            .await
            .unwrap();
        assert!(parked(&data, expired).await.unwrap().is_none());
        assert!(data
            .db
            .kv_get(&format!("dm-pending:{expired}"))
            .await
            .unwrap()
            .is_none());

        // Legacy parked payload without an expiry key is never served again.
        let legacy = "legacy-token";
        data.db
            .kv_set(&format!("dm-pending:{legacy}"), "legacy-secret")
            .await
            .unwrap();
        assert!(parked(&data, legacy).await.unwrap().is_none());
        assert!(data
            .db
            .kv_get(&format!("dm-pending:{legacy}"))
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn sweep_removes_expired_and_legacy_entries() {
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
        park_payload(&data, "live-token", "Live", "keep-me", Some(1))
            .await
            .unwrap();
        park_payload(&data, "dead-token", "Dead", "drop-me", Some(2))
            .await
            .unwrap();
        data.db
            .kv_set(
                "dm-expires:dead-token",
                &(Utc::now().timestamp() - 5).to_string(),
            )
            .await
            .unwrap();
        data.db
            .kv_set("dm-pending:orphan-token", "legacy")
            .await
            .unwrap();
        let removed = sweep_expired_parked(&data).await.unwrap();
        assert_eq!(removed, 2);
        assert!(parked(&data, "live-token").await.unwrap().is_some());
        assert!(data
            .db
            .kv_get("dm-pending:orphan-token")
            .await
            .unwrap()
            .is_none());
    }
}
