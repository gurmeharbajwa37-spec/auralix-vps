//! Persistent job queue: long operations survive restarts, are idempotent
//! to retry, and report progress that `&deploy-status` can display.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::errors::{AuralixError, Result};

/// Job lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobStatus {
    /// Waiting for a worker.
    Queued,
    /// Being processed.
    Running,
    /// Completed successfully.
    Done,
    /// Failed after retries.
    Failed,
    /// Cancelled by an admin.
    Cancelled,
}

impl JobStatus {
    /// DB string form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// A job row.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct Job {
    /// Row id.
    pub id: i64,
    /// Kind of operation (deploy, delete, migrate, ...).
    pub kind: String,
    /// JSON payload.
    pub payload: String,
    /// Status string.
    pub status: String,
    /// Attempt count.
    pub attempts: i64,
    /// Free-text progress line.
    pub progress: String,
    /// Result JSON when done.
    pub result: Option<String>,
    /// Error text when failed.
    pub error: Option<String>,
    /// Initiating user.
    pub actor_id: Option<String>,
    /// Created ts.
    pub created_at: i64,
    /// Updated ts.
    pub updated_at: i64,
}

/// Enqueue a job. Returns its id.
pub async fn enqueue(
    pool: &SqlitePool,
    kind: &str,
    payload: &serde_json::Value,
    actor_id: u64,
) -> Result<i64> {
    let now = Utc::now().timestamp();
    let res = sqlx::query(
        "INSERT INTO jobs (kind, payload, status, attempts, progress, actor_id, created_at, updated_at)
         VALUES (?, ?, 'queued', 0, 'queued', ?, ?, ?)",
    )
    .bind(kind)
    .bind(payload.to_string())
    .bind(actor_id.to_string())
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(res.last_insert_rowid())
}

/// Claim the next queued job (idempotency marker: attempts+1).
pub async fn claim_next(pool: &SqlitePool) -> Result<Option<Job>> {
    let job =
        sqlx::query_as::<_, Job>("SELECT * FROM jobs WHERE status = 'queued' ORDER BY id LIMIT 1")
            .fetch_optional(pool)
            .await?;
    let Some(job) = job else { return Ok(None) };
    let res = sqlx::query(
        "UPDATE jobs SET status = 'running', attempts = attempts + 1, progress = 'claimed', updated_at = ?
         WHERE id = ? AND status = 'queued'",
    )
    .bind(Utc::now().timestamp())
    .bind(job.id)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        // Another worker won the race.
        return Ok(None);
    }
    let refreshed = sqlx::query_as::<_, Job>("SELECT * FROM jobs WHERE id = ?")
        .bind(job.id)
        .fetch_one(pool)
        .await?;
    Ok(Some(refreshed))
}

/// Update progress text.
pub async fn set_progress(pool: &SqlitePool, id: i64, progress: &str) -> Result<()> {
    sqlx::query("UPDATE jobs SET progress = ?, updated_at = ? WHERE id = ?")
        .bind(progress)
        .bind(Utc::now().timestamp())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Mark a job done with a result payload.
pub async fn finish(pool: &SqlitePool, id: i64, result: &serde_json::Value) -> Result<()> {
    sqlx::query("UPDATE jobs SET status = 'done', result = ?, progress = 'done', updated_at = ? WHERE id = ?")
        .bind(result.to_string())
        .bind(Utc::now().timestamp())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Mark a job failed.
pub async fn fail(pool: &SqlitePool, id: i64, error: &str) -> Result<()> {
    sqlx::query("UPDATE jobs SET status = 'failed', error = ?, updated_at = ? WHERE id = ?")
        .bind(error)
        .bind(Utc::now().timestamp())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Fetch a job by id.
pub async fn get(pool: &SqlitePool, id: i64) -> Result<Option<Job>> {
    let job = sqlx::query_as::<_, Job>("SELECT * FROM jobs WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(job)
}

/// Recent jobs, newest first.
pub async fn recent(pool: &SqlitePool, limit: i64) -> Result<Vec<Job>> {
    let jobs = sqlx::query_as::<_, Job>("SELECT * FROM jobs ORDER BY id DESC LIMIT ?")
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(jobs)
}

/// Backlog size (queued + running).
pub async fn backlog(pool: &SqlitePool) -> Result<u64> {
    let (n,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')")
            .fetch_one(pool)
            .await?;
    Ok(n as u64)
}

/// Parse a job payload into a typed value.
pub fn payload_of<T: for<'de> Deserialize<'de>>(job: &Job) -> Result<T> {
    serde_json::from_str(&job.payload)
        .map_err(|e| AuralixError::User(format!("corrupt job payload: {e}")))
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
    async fn queue_roundtrip() {
        let p = pool().await;
        let id = enqueue(&p, "deploy", &serde_json::json!({"name": "web-1"}), 42)
            .await
            .unwrap();
        let job = get(&p, id).await.unwrap().unwrap();
        assert_eq!(job.status, "queued");
        assert_eq!(job.kind, "deploy");

        let claimed = claim_next(&p).await.unwrap().unwrap();
        assert_eq!(claimed.id, id);
        assert_eq!(claimed.status, "running");
        assert_eq!(claimed.attempts, 1);
        // No second job to claim.
        assert!(claim_next(&p).await.unwrap().is_none());

        set_progress(&p, id, "creating").await.unwrap();
        let j2 = get(&p, id).await.unwrap().unwrap();
        assert_eq!(j2.progress, "creating");

        finish(&p, id, &serde_json::json!({"ok": true}))
            .await
            .unwrap();
        let j3 = get(&p, id).await.unwrap().unwrap();
        assert_eq!(j3.status, "done");
        assert_eq!(backlog(&p).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn failure_recorded() {
        let p = pool().await;
        let id = enqueue(&p, "migrate", &serde_json::json!({"vps": "x"}), 1)
            .await
            .unwrap();
        claim_next(&p).await.unwrap();
        fail(&p, id, "node down").await.unwrap();
        let job = get(&p, id).await.unwrap().unwrap();
        assert_eq!(job.status, "failed");
        assert_eq!(job.error.as_deref(), Some("node down"));
        let all = recent(&p, 10).await.unwrap();
        assert_eq!(all.len(), 1);
    }

    #[tokio::test]
    async fn payload_deserializes() {
        let p = pool().await;
        #[derive(Deserialize)]
        struct Spec {
            name: String,
        }
        let id = enqueue(&p, "deploy", &serde_json::json!({"name": "abc-1"}), 3)
            .await
            .unwrap();
        claim_next(&p).await.unwrap();
        let job = get(&p, id).await.unwrap().unwrap();
        let spec: Spec = payload_of(&job).unwrap();
        assert_eq!(spec.name, "abc-1");
    }
}
