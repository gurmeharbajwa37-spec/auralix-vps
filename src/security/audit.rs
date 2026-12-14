//! Audit logging: every admin and destructive action lands in `audit_log`
//! and in the tracing output with a shared reference id.

use chrono::Utc;
use serde_json::json;

use crate::db::Db;
use crate::errors::Result;
use crate::security::secrets;

/// Record an audit entry. Never fails the caller: failures are logged.
pub async fn record(
    db: &Db,
    actor_id: u64,
    guild_id: Option<u64>,
    action: &str,
    target: &str,
    result: &str,
    detail: &str,
) -> String {
    let ref_id = format!(
        "AUR-{}",
        secrets::hex_encode(&secrets::random_bytes(4).unwrap_or_else(|_| vec![0, 0, 0, 0]))
            .to_ascii_uppercase()
    );
    let entry = json!({
        "ref": ref_id,
        "actor": actor_id,
        "guild": guild_id,
        "action": action,
        "target": target,
        "result": result,
        "detail": detail,
    });
    tracing::info!(target: "audit", "{entry}");
    if let Err(e) = insert(
        db, actor_id, guild_id, action, target, result, detail, &ref_id,
    )
    .await
    {
        tracing::error!(target: "audit", "failed to persist audit entry {ref_id}: {e}");
    }
    ref_id
}

#[allow(clippy::too_many_arguments)]
async fn insert(
    db: &Db,
    actor_id: u64,
    guild_id: Option<u64>,
    action: &str,
    target: &str,
    result: &str,
    detail: &str,
    ref_id: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit_log (actor_id, guild_id, target, action, result, detail, ref_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(actor_id.to_string())
    .bind(guild_id.map(|g| g.to_string()))
    .bind(target)
    .bind(action)
    .bind(result)
    .bind(detail)
    .bind(ref_id)
    .bind(Utc::now().timestamp())
    .execute(db.pool())
    .await?;
    Ok(())
}

/// Fetch recent audit entries for admins.
pub async fn recent(db: &Db, limit: i64) -> Result<Vec<AuditEntry>> {
    let rows = sqlx::query_as::<_, AuditEntry>(
        "SELECT actor_id, action, target, result, detail, ref_id, created_at
         FROM audit_log ORDER BY id DESC LIMIT ?",
    )
    .bind(limit)
    .fetch_all(db.pool())
    .await?;
    Ok(rows)
}

/// A single audit entry.
#[derive(Debug, sqlx::FromRow)]
pub struct AuditEntry {
    /// Who performed the action.
    pub actor_id: String,
    /// What they did.
    pub action: String,
    /// What it applied to.
    pub target: String,
    /// ok / denied / failed.
    pub result: String,
    /// Extra detail.
    pub detail: Option<String>,
    /// Reference id shared with the error card.
    pub ref_id: String,
    /// Unix timestamp.
    pub created_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn records_entries() {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        let ref_id = record(&db, 42, Some(7), "test.action", "t1", "ok", "detail").await;
        assert!(ref_id.starts_with("AUR-"));
        let entries = recent(&db, 10).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "test.action");
        assert_eq!(entries[0].actor_id, "42");
    }
}
