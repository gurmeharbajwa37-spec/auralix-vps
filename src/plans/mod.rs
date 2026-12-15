//! Plans and plan upgrade requests.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::errors::{AuralixError, Result};

/// A plan tier.
#[derive(Debug, Clone, sqlx::FromRow, Serialize, Deserialize)]
pub struct Plan {
    /// Row id.
    pub id: i64,
    /// Guild.
    pub guild_id: Option<String>,
    /// Plan code.
    pub code: String,
    /// Display name.
    pub name: String,
    /// vCPUs.
    pub cpu: i64,
    /// Memory MiB.
    pub memory_mb: i64,
    /// Disk GiB.
    pub disk_gb: i64,
    /// Notes.
    pub note: String,
    /// Enabled flag.
    pub enabled: i64,
    /// Created ts.
    pub created_at: i64,
}

/// A plan request.
#[derive(Debug, Clone, sqlx::FromRow, Serialize, Deserialize)]
pub struct PlanRequest {
    /// Row id.
    pub id: i64,
    /// Guild.
    pub guild_id: Option<String>,
    /// Requester.
    pub user_id: String,
    /// Requested plan code.
    pub plan_code: String,
    /// Free-text note.
    pub note: String,
    /// open | approved | denied.
    pub status: String,
    /// Who closed it.
    pub closed_by: Option<String>,
    /// Close reason.
    pub close_reason: Option<String>,
    /// Created ts.
    pub created_at: i64,
    /// Updated ts.
    pub updated_at: i64,
}

/// List enabled plans.
pub async fn list_plans(pool: &SqlitePool, guild_id: Option<u64>) -> Result<Vec<Plan>> {
    let rows = match guild_id {
        Some(g) => {
            sqlx::query_as::<_, Plan>(
                "SELECT * FROM plans WHERE (guild_id = ? OR guild_id IS NULL) AND enabled = 1 ORDER BY cpu",
            )
            .bind(g.to_string())
            .fetch_all(pool)
            .await?
        }
        None => {
            sqlx::query_as::<_, Plan>(
                "SELECT * FROM plans WHERE enabled = 1 ORDER BY cpu",
            )
            .fetch_all(pool)
            .await?
        }
    };
    Ok(rows)
}

/// Add a plan.
pub async fn add_plan(
    pool: &SqlitePool,
    guild_id: Option<u64>,
    code: &str,
    name: &str,
    cpu: u32,
    memory_mb: u32,
    disk_gb: u32,
) -> Result<i64> {
    let code = code.trim().to_ascii_lowercase();
    if code.is_empty() || code.len() > 24 {
        return Err(AuralixError::validation("plan code must be 1-24 chars"));
    }
    if cpu == 0 || memory_mb == 0 || disk_gb == 0 {
        return Err(AuralixError::validation("plan resources must be positive"));
    }
    let res = sqlx::query(
        "INSERT INTO plans (guild_id, code, name, cpu, memory_mb, disk_gb, note, enabled, created_at)
         VALUES (?, ?, ?, ?, ?, ?, '', 1, ?)",
    )
    .bind(guild_id.map(|g| g.to_string()))
    .bind(&code)
    .bind(name)
    .bind(cpu as i64)
    .bind(memory_mb as i64)
    .bind(disk_gb as i64)
    .bind(Utc::now().timestamp())
    .execute(pool)
    .await?;
    Ok(res.last_insert_rowid())
}

/// Remove (disable) a plan by code.
pub async fn remove_plan(pool: &SqlitePool, guild_id: Option<u64>, code: &str) -> Result<bool> {
    let code = code.trim().to_ascii_lowercase();
    let res = match guild_id {
        Some(g) => {
            sqlx::query("DELETE FROM plans WHERE code = ? AND (guild_id = ? OR guild_id IS NULL)")
                .bind(&code)
                .bind(g.to_string())
                .execute(pool)
                .await?
        }
        None => {
            sqlx::query("DELETE FROM plans WHERE code = ?")
                .bind(&code)
                .execute(pool)
                .await?
        }
    };
    Ok(res.rows_affected() > 0)
}

/// Find a plan by code.
pub async fn find_plan(pool: &SqlitePool, code: &str) -> Result<Option<Plan>> {
    let code = code.trim().to_ascii_lowercase();
    let plan = sqlx::query_as::<_, Plan>("SELECT * FROM plans WHERE code = ? AND enabled = 1")
        .bind(&code)
        .fetch_optional(pool)
        .await?;
    Ok(plan)
}

/// Create a plan request.
pub async fn create_request(
    pool: &SqlitePool,
    guild_id: Option<u64>,
    user_id: u64,
    plan_code: &str,
    note: &str,
) -> Result<i64> {
    let plan = find_plan(pool, plan_code)
        .await?
        .ok_or_else(|| AuralixError::not_found(format!("no plan named '{plan_code}'")))?;
    let res = sqlx::query(
        "INSERT INTO plan_requests (guild_id, user_id, plan_code, note, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'open', ?, ?)",
    )
    .bind(guild_id.map(|g| g.to_string()))
    .bind(user_id.to_string())
    .bind(&plan.code)
    .bind(note)
    .bind(Utc::now().timestamp())
    .bind(Utc::now().timestamp())
    .execute(pool)
    .await?;
    Ok(res.last_insert_rowid())
}

/// List plan requests (optionally only open ones).
pub async fn list_requests(
    pool: &SqlitePool,
    open_only: bool,
    limit: i64,
) -> Result<Vec<PlanRequest>> {
    let rows = if open_only {
        sqlx::query_as::<_, PlanRequest>(
            "SELECT * FROM plan_requests WHERE status = 'open' ORDER BY id DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_as::<_, PlanRequest>("SELECT * FROM plan_requests ORDER BY id DESC LIMIT ?")
            .bind(limit)
            .fetch_all(pool)
            .await?
    };
    Ok(rows)
}

/// Close a plan request with approve/deny.
pub async fn close_request(
    pool: &SqlitePool,
    id: i64,
    approve: bool,
    closed_by: u64,
    reason: &str,
) -> Result<PlanRequest> {
    let status = if approve { "approved" } else { "denied" };
    let res = sqlx::query(
        "UPDATE plan_requests SET status = ?, closed_by = ?, close_reason = ?, updated_at = ? WHERE id = ? AND status = 'open'",
    )
    .bind(status)
    .bind(closed_by.to_string())
    .bind(reason)
    .bind(Utc::now().timestamp())
    .bind(id)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(AuralixError::not_found(format!(
            "no open plan request #{id}"
        )));
    }
    list_requests(pool, false, 1000)
        .await?
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| AuralixError::runtime("request disappeared"))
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
    async fn plan_crud() {
        let p = pool().await;
        let id = add_plan(&p, Some(7), "Pro", "Pro tier", 4, 8192, 80)
            .await
            .unwrap();
        assert!(id > 0);
        let plans = list_plans(&p, Some(7)).await.unwrap();
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].code, "pro");
        assert!(find_plan(&p, "PRO").await.unwrap().is_some());
        assert!(add_plan(&p, Some(7), "", "bad", 1, 1, 1).await.is_err());
        assert!(add_plan(&p, Some(7), "zero", "bad", 0, 1, 1).await.is_err());
        assert!(remove_plan(&p, Some(7), "pro").await.unwrap());
        assert!(list_plans(&p, Some(7)).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn request_lifecycle() {
        let p = pool().await;
        add_plan(&p, Some(7), "pro", "Pro tier", 4, 8192, 80)
            .await
            .unwrap();
        let id = create_request(&p, Some(7), 42, "pro", "gaming")
            .await
            .unwrap();
        assert!(create_request(&p, Some(7), 42, "ghost", "").await.is_err());
        let open = list_requests(&p, true, 10).await.unwrap();
        assert_eq!(open.len(), 1);
        let closed = close_request(&p, id, true, 99, "ok").await.unwrap();
        assert_eq!(closed.status, "approved");
        assert_eq!(closed.closed_by.as_deref(), Some("99"));
        // Already closed: cannot close again.
        assert!(close_request(&p, id, false, 99, "again").await.is_err());
        assert!(list_requests(&p, true, 10).await.unwrap().is_empty());
    }
}
