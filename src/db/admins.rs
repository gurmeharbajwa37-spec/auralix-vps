//! Admin and user repositories.

use chrono::Utc;
use sqlx::SqlitePool;

use crate::errors::Result;

/// Whether a user has an admins row.
pub async fn is_admin(pool: &SqlitePool, user_id: u64) -> Result<bool> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM admins WHERE user_id = ?")
        .bind(user_id.to_string())
        .fetch_optional(pool)
        .await?;
    Ok(row.is_some())
}

/// Add an admin (idempotent).
pub async fn add_admin(pool: &SqlitePool, user_id: u64) -> Result<()> {
    sqlx::query("INSERT OR IGNORE INTO admins (user_id, level, created_at) VALUES (?, 1, ?)")
        .bind(user_id.to_string())
        .bind(Utc::now().timestamp())
        .execute(pool)
        .await?;
    Ok(())
}

/// Remove an admin. Returns whether a row was removed.
pub async fn remove_admin(pool: &SqlitePool, user_id: u64) -> Result<bool> {
    let res = sqlx::query("DELETE FROM admins WHERE user_id = ?")
        .bind(user_id.to_string())
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

/// List admin user ids.
pub async fn list_admins(pool: &SqlitePool) -> Result<Vec<u64>> {
    let rows: Vec<(String,)> = sqlx::query_as("SELECT user_id FROM admins ORDER BY created_at")
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .filter_map(|(u,)| u.parse::<u64>().ok())
        .collect())
}

/// Ensure a users row exists.
pub async fn ensure_user(pool: &SqlitePool, user_id: u64) -> Result<()> {
    sqlx::query("INSERT OR IGNORE INTO users (user_id, created_at) VALUES (?, ?)")
        .bind(user_id.to_string())
        .bind(Utc::now().timestamp())
        .execute(pool)
        .await?;
    Ok(())
}

/// Per-user deploy limit override (None = global default).
pub async fn user_limit(pool: &SqlitePool, user_id: u64) -> Result<Option<i64>> {
    let row: Option<(Option<i64>, i64)> =
        sqlx::query_as("SELECT deploy_limit, unlimited FROM users WHERE user_id = ?")
            .bind(user_id.to_string())
            .fetch_optional(pool)
            .await?;
    Ok(row.and_then(|(limit, unlimited)| {
        if unlimited != 0 {
            Some(i64::MAX)
        } else {
            limit
        }
    }))
}

/// Whether the user has an unlimited deploy policy.
pub async fn user_unlimited(pool: &SqlitePool, user_id: u64) -> Result<bool> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT unlimited FROM users WHERE user_id = ?")
        .bind(user_id.to_string())
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|r| r.0 != 0).unwrap_or(false))
}

/// Set a per-user limit override (None clears it, unlimited flag optional).
pub async fn set_user_policy(
    pool: &SqlitePool,
    user_id: u64,
    limit: Option<u32>,
    unlimited: bool,
) -> Result<()> {
    ensure_user(pool, user_id).await?;
    sqlx::query("UPDATE users SET deploy_limit = ?, unlimited = ? WHERE user_id = ?")
        .bind(limit.map(|l| l as i64))
        .bind(unlimited as i64)
        .bind(user_id.to_string())
        .execute(pool)
        .await?;
    Ok(())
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
    async fn admin_crud() {
        let p = pool().await;
        assert!(!is_admin(&p, 1).await.unwrap());
        add_admin(&p, 1).await.unwrap();
        add_admin(&p, 1).await.unwrap();
        assert!(is_admin(&p, 1).await.unwrap());
        assert_eq!(list_admins(&p).await.unwrap(), vec![1]);
        assert!(remove_admin(&p, 1).await.unwrap());
        assert!(!remove_admin(&p, 1).await.unwrap());
        assert!(!is_admin(&p, 1).await.unwrap());
    }

    #[tokio::test]
    async fn user_policy() {
        let p = pool().await;
        assert_eq!(user_limit(&p, 9).await.unwrap(), None);
        assert!(!user_unlimited(&p, 9).await.unwrap());
        set_user_policy(&p, 9, Some(5), false).await.unwrap();
        assert_eq!(user_limit(&p, 9).await.unwrap(), Some(5));
        set_user_policy(&p, 9, None, true).await.unwrap();
        assert_eq!(user_limit(&p, 9).await.unwrap(), Some(i64::MAX));
        set_user_policy(&p, 9, Some(3), false).await.unwrap();
        assert_eq!(user_limit(&p, 9).await.unwrap(), Some(3));
    }
}
