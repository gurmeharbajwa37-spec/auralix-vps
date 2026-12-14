//! VPS password management. Passwords are generated with a CSPRNG, stored
//! under a private key namespace, and registered with the redactor so they
//! can never appear in logs.

use sqlx::SqlitePool;

use crate::errors::Result;
use crate::security::redaction::Redactor;
use crate::security::secrets;

/// Store a password for a VPS user. Returns the value for DM delivery only.
pub async fn set_password(
    pool: &SqlitePool,
    redactor: &Redactor,
    vps_id: &str,
    user: &str,
    password: &str,
) -> Result<String> {
    let key = key(vps_id, user);
    sqlx::query(
        "INSERT INTO keyvals (key, value, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&key)
    .bind(password)
    .bind(chrono::Utc::now().timestamp())
    .execute(pool)
    .await?;
    redactor.register(password);
    Ok(password.to_string())
}

/// Rotate: generate a fresh password and store it. Returns the new value.
pub async fn rotate_password(
    pool: &SqlitePool,
    redactor: &Redactor,
    vps_id: &str,
    user: &str,
) -> Result<String> {
    let pw = secrets::generate_password(20)?;
    set_password(pool, redactor, vps_id, user, &pw).await
}

/// Read the stored password, if any.
pub async fn get_password(pool: &SqlitePool, vps_id: &str, user: &str) -> Result<Option<String>> {
    let key = key(vps_id, user);
    let row: Option<(String,)> = sqlx::query_as("SELECT value FROM keyvals WHERE key = ?")
        .bind(&key)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|r| r.0))
}

/// Delete the stored password.
pub async fn clear_password(pool: &SqlitePool, vps_id: &str, user: &str) -> Result<()> {
    let key = key(vps_id, user);
    sqlx::query("DELETE FROM keyvals WHERE key = ?")
        .bind(&key)
        .execute(pool)
        .await?;
    Ok(())
}

/// Ensure a password exists (generate when missing) and return it.
pub async fn ensure_password(
    pool: &SqlitePool,
    redactor: &Redactor,
    vps_id: &str,
    user: &str,
) -> Result<String> {
    if let Some(pw) = get_password(pool, vps_id, user).await? {
        return Ok(pw);
    }
    rotate_password(pool, redactor, vps_id, user).await
}

fn key(vps_id: &str, user: &str) -> String {
    format!("pw:{vps_id}:{user}")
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
    async fn password_lifecycle() {
        let p = pool().await;
        let red = Redactor::new();
        let pw = ensure_password(&p, &red, "vps-1", "root").await.unwrap();
        assert_eq!(pw.len(), 20);
        // Stable on re-read.
        let again = ensure_password(&p, &red, "vps-1", "root").await.unwrap();
        assert_eq!(pw, again);
        // Registered for redaction.
        assert_eq!(red.scrub(&pw), "[REDACTED]");
        // Rotate changes it.
        let rotated = rotate_password(&p, &red, "vps-1", "root").await.unwrap();
        assert_ne!(pw, rotated);
        clear_password(&p, "vps-1", "root").await.unwrap();
        assert!(get_password(&p, "vps-1", "root").await.unwrap().is_none());
        // set_password validates length via generator only; direct set works.
        set_password(&p, &red, "vps-1", "root", "custom-password-1")
            .await
            .unwrap();
        assert_eq!(
            get_password(&p, "vps-1", "root").await.unwrap().unwrap(),
            "custom-password-1"
        );
    }

    #[tokio::test]
    async fn missing_password_is_none() {
        let p = pool().await;
        assert!(get_password(&p, "vps-x", "root").await.unwrap().is_none());
        assert!(ensure_password(&p, &Redactor::new(), "vps-x", "root")
            .await
            .is_ok());
    }
}
