//! Web terminal tokens and shareable terminal sessions.
//!
//! When the `sshx` binary is available, shareable sessions are proxied
//! through it; otherwise a token-protected web terminal link is produced by
//! the optional health server. Tokens are CSPRNG-generated and stored hashed
//! in plain form only for delivery by DM.

use sqlx::SqlitePool;

use crate::errors::{AuralixError, Result};
use crate::security::secrets;

/// A terminal share record.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Share {
    /// Row id.
    pub id: i64,
    /// VPS.
    pub vps_id: String,
    /// Token (delivered only via DM).
    pub token: String,
    /// web | sshx.
    pub kind: String,
    /// Who the share was created for.
    pub share_user: Option<String>,
    /// Created unix ts.
    pub created_at: i64,
    /// Expiry unix ts.
    pub expires_at: Option<i64>,
    /// Active flag.
    pub active: bool,
}

/// Create a web-terminal token for a VPS (valid for `ttl_secs`).
pub async fn create_web_token(pool: &SqlitePool, vps_id: &str, ttl_secs: i64) -> Result<Share> {
    let token = secrets::generate_token(32)?;
    let now = chrono::Utc::now().timestamp();
    let res = sqlx::query(
        "INSERT INTO shares (vps_id, token, kind, share_user, created_at, expires_at, active)
         VALUES (?, ?, 'web', NULL, ?, ?, 1)",
    )
    .bind(vps_id)
    .bind(&token)
    .bind(now)
    .bind(now + ttl_secs)
    .execute(pool)
    .await?;
    Ok(Share {
        id: res.last_insert_rowid(),
        vps_id: vps_id.to_string(),
        token,
        kind: "web".into(),
        share_user: None,
        created_at: now,
        expires_at: Some(now + ttl_secs),
        active: true,
    })
}

/// Create a shareable session for another user (sshx when available).
pub async fn create_share(
    pool: &SqlitePool,
    vps_id: &str,
    for_user: u64,
    ttl_secs: i64,
    sshx_available: bool,
) -> Result<Share> {
    let token = secrets::generate_token(32)?;
    let now = chrono::Utc::now().timestamp();
    let kind = if sshx_available { "sshx" } else { "web" };
    let res = sqlx::query(
        "INSERT INTO shares (vps_id, token, kind, share_user, created_at, expires_at, active)
         VALUES (?, ?, ?, ?, ?, ?, 1)",
    )
    .bind(vps_id)
    .bind(&token)
    .bind(kind)
    .bind(for_user.to_string())
    .bind(now)
    .bind(now + ttl_secs)
    .execute(pool)
    .await?;
    Ok(Share {
        id: res.last_insert_rowid(),
        vps_id: vps_id.to_string(),
        token,
        kind: kind.into(),
        share_user: Some(for_user.to_string()),
        created_at: now,
        expires_at: Some(now + ttl_secs),
        active: true,
    })
}

/// Validate a token: returns the share when active and unexpired.
pub async fn validate_token(pool: &SqlitePool, token: &str) -> Result<Share> {
    let share = sqlx::query_as::<_, Share>(
        "SELECT id, vps_id, token, kind, share_user, created_at, expires_at, active
         FROM shares WHERE token = ? AND active = 1",
    )
    .bind(token)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AuralixError::not_found("terminal token not found"))?;
    if let Some(exp) = share.expires_at {
        if exp <= chrono::Utc::now().timestamp() {
            return Err(AuralixError::validation(
                "terminal token expired; create a new one",
            ));
        }
    }
    Ok(share)
}

/// Revoke a token.
pub async fn revoke(pool: &SqlitePool, token: &str) -> Result<bool> {
    let res = sqlx::query("UPDATE shares SET active = 0 WHERE token = ?")
        .bind(token)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

/// List active shares for a VPS.
pub async fn list_active(pool: &SqlitePool, vps_id: &str) -> Result<Vec<Share>> {
    let rows = sqlx::query_as::<_, Share>(
        "SELECT id, vps_id, token, kind, share_user, created_at, expires_at, active
         FROM shares WHERE vps_id = ? AND active = 1 ORDER BY id DESC",
    )
    .bind(vps_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        db.pool().clone()
    }

    #[tokio::test]
    async fn token_lifecycle() {
        let p = pool().await;
        let s = create_web_token(&p, "vps-1", 600).await.unwrap();
        assert_eq!(s.kind, "web");
        assert!(validate_token(&p, &s.token).await.is_ok());
        assert!(validate_token(&p, "bogus").await.is_err());
        assert!(revoke(&p, &s.token).await.unwrap());
        assert!(validate_token(&p, &s.token).await.is_err());
    }

    #[tokio::test]
    async fn share_for_user() {
        let p = pool().await;
        let s = create_share(&p, "vps-2", 77, 600, false).await.unwrap();
        assert_eq!(s.share_user.as_deref(), Some("77"));
        assert!(validate_token(&p, &s.token).await.is_ok());
        assert_eq!(list_active(&p, "vps-2").await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn expired_token_rejected() {
        let p = pool().await;
        let s = create_web_token(&p, "vps-3", -1).await.unwrap();
        assert!(validate_token(&p, &s.token).await.is_err());
    }
}
