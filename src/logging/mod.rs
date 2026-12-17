//! Logging helpers: audit channel dispatch, per-VPS lifecycle logs, private
//! per-guild log channels and persisted update notes.

pub mod channels;

use sqlx::SqlitePool;

use crate::errors::Result;

/// An update-log entry stored in keyvals as a JSON list.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UpdateEntry {
    /// Version or tag.
    pub version: String,
    /// Notes.
    pub notes: String,
    /// Unix ts.
    pub ts: i64,
}

/// Append an update-log entry (bounded to the last 50).
pub async fn add_update_entry(db: &crate::db::Db, version: &str, notes: &str) -> Result<()> {
    let mut entries = load_entries(db).await?;
    entries.insert(
        0,
        UpdateEntry {
            version: version.to_string(),
            notes: notes.to_string(),
            ts: chrono::Utc::now().timestamp(),
        },
    );
    entries.truncate(50);
    db.kv_set("update-logs", &serde_json::to_string(&entries)?)
        .await?;
    Ok(())
}

/// Load update-log entries.
pub async fn load_entries(db: &crate::db::Db) -> Result<Vec<UpdateEntry>> {
    let raw = db
        .kv_get("update-logs")
        .await?
        .unwrap_or_else(|| "[]".into());
    Ok(serde_json::from_str(&raw).unwrap_or_default())
}

/// Lifecycle log for a VPS: audit entries targeting it plus suspensions.
pub async fn vps_log(pool: &SqlitePool, vps_id: &str, limit: i64) -> Result<Vec<(String, i64)>> {
    let rows = sqlx::query_as::<_, (String, i64)>(
        "SELECT action || COALESCE(' ' || detail, ''), created_at FROM audit_log WHERE target = ? ORDER BY id DESC LIMIT ?",
    )
    .bind(vps_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn update_entries_roundtrip() {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        add_update_entry(&db, "1.0.0", "initial").await.unwrap();
        add_update_entry(&db, "1.1.0", "added features")
            .await
            .unwrap();
        let entries = load_entries(&db).await.unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].version, "1.1.0");
    }

    #[tokio::test]
    async fn vps_log_reads_audit() {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        crate::security::audit::record(&db, 1, None, "deploy", "vps-1", "ok", "").await;
        let log = vps_log(db.pool(), "vps-1", 10).await.unwrap();
        assert_eq!(log.len(), 1);
        assert!(log[0].0.contains("deploy"));
    }
}
