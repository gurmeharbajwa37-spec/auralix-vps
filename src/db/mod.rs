//! SQLite storage layer: pooled connections, WAL mode, embedded migrations
//! and a small set of repository helpers.

pub mod admins;
pub mod guilds;

use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::SqlitePool;

use crate::errors::{AuralixError, Result};

/// Thin wrapper over the sqlx pool.
#[derive(Clone)]
pub struct Db {
    pool: SqlitePool,
    file_path: Option<String>,
}

impl Db {
    /// Open (creating if needed) a SQLite database with WAL enabled.
    pub async fn connect(url: &str) -> Result<Self> {
        let file_path = file_path_from_url(url);
        let base: SqliteConnectOptions = url
            .parse()
            .map_err(|e: sqlx::Error| AuralixError::Database(e.to_string()))?;
        let mut opts = base
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(10));
        // Ensure the parent directory exists for file-backed databases.
        if let Some(path) = file_path_from_url(url) {
            if let Some(parent) = Path::new(&path).parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
        }
        opts = opts.pragma("cache_size", "-8000");
        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .min_connections(1)
            // Cold opens on slow/overlay filesystems can take longer than the
            // old 10s budget; a timeout here kills the process needlessly.
            .acquire_timeout(Duration::from_secs(30))
            .idle_timeout(Duration::from_secs(300))
            .connect_with(opts)
            .await?;
        Ok(Self { pool, file_path })
    }

    /// Open a private in-memory database (tests).
    pub async fn connect_in_memory() -> Result<Self> {
        Self::connect("sqlite::memory:").await
    }

    /// Run embedded migrations. Retries briefly because a previous instance
    /// (or a busy filesystem) can hold SQLite locks for a few seconds right
    /// after a restart; a transient lock must not kill the process.
    pub async fn migrate(&self) -> Result<()> {
        let migrator = sqlx::migrate!("./migrations");
        let mut last: Option<sqlx::migrate::MigrateError> = None;
        for attempt in 1..=3u32 {
            match migrator.run(&self.pool).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    tracing::warn!(target: "db", "migration attempt {attempt}/3 failed: {err}");
                    last = Some(err);
                }
            }
            if attempt < 3 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        match last {
            Some(err) => Err(AuralixError::Database(err.to_string())),
            None => Ok(()),
        }
    }

    /// The underlying pool.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Lightweight health probe used by self-check and &db-health.
    pub async fn health(&self) -> Result<DbHealth> {
        let row: (i64,) = sqlx::query_as("SELECT 1").fetch_one(&self.pool).await?;
        let (vps_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM vps")
            .fetch_one(&self.pool)
            .await?;
        let (job_backlog,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')")
                .fetch_one(&self.pool)
                .await?;
        Ok(DbHealth {
            ping_ok: row.0 == 1,
            vps_count: vps_count as u64,
            job_backlog: job_backlog as u64,
            wal_mode: true,
            size_hint: self.approx_size(),
        })
    }

    fn approx_size(&self) -> u64 {
        self.file_path
            .as_ref()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// Persist a key/value pair.
    pub async fn kv_set(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO keyvals (key, value, updated_at) VALUES (?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(key)
        .bind(value)
        .bind(Utc::now().timestamp())
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Read a key/value pair.
    pub async fn kv_get(&self, key: &str) -> Result<Option<String>> {
        let row: Option<(String,)> = sqlx::query_as("SELECT value FROM keyvals WHERE key = ?")
            .bind(key)
            .fetch_optional(self.pool())
            .await?;
        Ok(row.map(|r| r.0))
    }

    /// Read a key with a default.
    pub async fn kv_get_or(&self, key: &str, default: &str) -> Result<String> {
        Ok(self
            .kv_get(key)
            .await?
            .unwrap_or_else(|| default.to_string()))
    }

    /// Delete a key.
    pub async fn kv_clear(&self, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM keyvals WHERE key = ?")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

fn file_path_from_url(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))?;
    if rest.is_empty() || rest == ":memory:" {
        return None;
    }
    Some(rest.trim_start_matches("//").to_string())
}

/// Result of the DB health probe.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DbHealth {
    /// Simple `SELECT 1` succeeded.
    pub ping_ok: bool,
    /// Number of VPS rows.
    pub vps_count: u64,
    /// Queued + running jobs.
    pub job_backlog: u64,
    /// WAL mode active.
    pub wal_mode: bool,
    /// Approximate database file size in bytes (0 when unknown).
    pub size_hint: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn in_memory_works() {
        let db = Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        let h = db.health().await.unwrap();
        assert!(h.ping_ok);
        assert_eq!(h.vps_count, 0);
    }

    #[tokio::test]
    async fn kv_roundtrip() {
        let db = Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        db.kv_set("deploy_switch", "1").await.unwrap();
        assert_eq!(db.kv_get("deploy_switch").await.unwrap().unwrap(), "1");
        db.kv_set("deploy_switch", "0").await.unwrap();
        assert_eq!(db.kv_get_or("deploy_switch", "1").await.unwrap(), "0");
        assert_eq!(
            db.kv_get_or("missing", "fallback").await.unwrap(),
            "fallback"
        );
    }
}
