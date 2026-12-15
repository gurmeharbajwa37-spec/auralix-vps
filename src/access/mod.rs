//! Access management: whitelists, SSH details, passwords and terminal links.

pub mod password;
pub mod ssh;
pub mod sshx;
pub mod terminal;

use sqlx::SqlitePool;

use crate::errors::Result;

/// Whether a user is whitelisted on a VPS.
pub async fn is_whitelisted(pool: &SqlitePool, vps_id: &str, user_id: u64) -> Result<bool> {
    let row: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM whitelist WHERE vps_id = ? AND user_id = ?")
            .bind(vps_id)
            .bind(user_id.to_string())
            .fetch_optional(pool)
            .await?;
    Ok(row.is_some())
}

/// Whitelist a user on a VPS.
pub async fn whitelist_add(pool: &SqlitePool, vps_id: &str, user_id: u64) -> Result<()> {
    sqlx::query("INSERT OR IGNORE INTO whitelist (vps_id, user_id, created_at) VALUES (?, ?, ?)")
        .bind(vps_id)
        .bind(user_id.to_string())
        .bind(chrono::Utc::now().timestamp())
        .execute(pool)
        .await?;
    Ok(())
}

/// Remove a whitelist entry.
pub async fn whitelist_remove(pool: &SqlitePool, vps_id: &str, user_id: u64) -> Result<bool> {
    let res = sqlx::query("DELETE FROM whitelist WHERE vps_id = ? AND user_id = ?")
        .bind(vps_id)
        .bind(user_id.to_string())
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

/// List whitelisted users of a VPS.
pub async fn whitelist_list(pool: &SqlitePool, vps_id: &str) -> Result<Vec<u64>> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT user_id FROM whitelist WHERE vps_id = ? ORDER BY created_at")
            .bind(vps_id)
            .fetch_all(pool)
            .await?;
    Ok(rows
        .iter()
        .filter_map(|(u,)| u.parse::<u64>().ok())
        .collect())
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
    async fn whitelist_roundtrip() {
        let p = pool().await;
        assert!(!is_whitelisted(&p, "vps-1", 5).await.unwrap());
        whitelist_add(&p, "vps-1", 5).await.unwrap();
        whitelist_add(&p, "vps-1", 5).await.unwrap();
        assert!(is_whitelisted(&p, "vps-1", 5).await.unwrap());
        assert_eq!(whitelist_list(&p, "vps-1").await.unwrap(), vec![5]);
        assert!(whitelist_remove(&p, "vps-1", 5).await.unwrap());
        assert!(!whitelist_remove(&p, "vps-1", 5).await.unwrap());
        assert!(!is_whitelisted(&p, "vps-1", 5).await.unwrap());
    }
}
