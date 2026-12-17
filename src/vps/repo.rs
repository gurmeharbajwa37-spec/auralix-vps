//! VPS repository: CRUD over the `vps` table.

use chrono::Utc;
use sqlx::SqlitePool;

use crate::errors::Result;
use crate::vps::models::Vps;

/// Insert a new VPS row in `creating` state.
pub async fn insert(pool: &SqlitePool, v: &Vps) -> Result<()> {
    sqlx::query(
        "INSERT INTO vps (id, name, owner_id, guild_id, node, runtime, image, os, status, cpu,
         memory_mb, disk_gb, ip, port, meta, created_at, updated_at, expires_at, suspended, source)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&v.id)
    .bind(&v.name)
    .bind(v.owner_id.to_string())
    .bind(v.guild_id.map(|g| g.to_string()))
    .bind(&v.node)
    .bind(&v.runtime)
    .bind(&v.image)
    .bind(&v.os)
    .bind(&v.status)
    .bind(v.cpu as i64)
    .bind(v.memory_mb as i64)
    .bind(v.disk_gb as i64)
    .bind(&v.ip)
    .bind(v.port.map(|p| p as i64))
    .bind(&v.meta)
    .bind(v.created_at)
    .bind(v.updated_at)
    .bind(v.expires_at)
    .bind(v.suspended as i64)
    .bind(&v.source)
    .execute(pool)
    .await?;
    Ok(())
}

/// Whether a name is already used by any VPS row, including soft-deleted
/// rows (the name column has a UNIQUE constraint).
pub async fn name_taken(pool: &SqlitePool, name: &str) -> Result<bool> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM vps WHERE name = ? LIMIT 1")
        .bind(name)
        .fetch_optional(pool)
        .await?;
    Ok(row.is_some())
}

/// Fetch a VPS by name or id.
pub async fn get(pool: &SqlitePool, name_or_id: &str) -> Result<Option<Vps>> {
    let v = sqlx::query_as::<_, Vps>(
        "SELECT * FROM vps WHERE (name = ? OR id = ?) AND status != 'deleted' LIMIT 1",
    )
    .bind(name_or_id)
    .bind(name_or_id)
    .fetch_optional(pool)
    .await?;
    Ok(v)
}

/// Fetch a VPS owned by a user (strict ownership match).
pub async fn get_owned(pool: &SqlitePool, name: &str, owner_id: u64) -> Result<Option<Vps>> {
    let v = sqlx::query_as::<_, Vps>(
        "SELECT * FROM vps WHERE (name = ? OR id = ?) AND owner_id = ? AND status != 'deleted' LIMIT 1",
    )
    .bind(name)
    .bind(name)
    .bind(owner_id.to_string())
    .fetch_optional(pool)
    .await?;
    Ok(v)
}

/// All VPS rows for an owner.
pub async fn list_by_owner(pool: &SqlitePool, owner_id: u64) -> Result<Vec<Vps>> {
    let rows = sqlx::query_as::<_, Vps>(
        "SELECT * FROM vps WHERE owner_id = ? AND status != 'deleted' ORDER BY name",
    )
    .bind(owner_id.to_string())
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// All non-deleted VPS rows.
pub async fn list_all(pool: &SqlitePool) -> Result<Vec<Vps>> {
    let rows = sqlx::query_as::<_, Vps>(
        "SELECT * FROM vps WHERE status != 'deleted' ORDER BY created_at DESC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Count active VPS rows (not deleted) for a user.
pub async fn count_active_by_owner(pool: &SqlitePool, owner_id: u64) -> Result<u32> {
    let (n,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM vps WHERE owner_id = ? AND status != 'deleted'")
            .bind(owner_id.to_string())
            .fetch_one(pool)
            .await?;
    Ok(n as u32)
}

/// Count active VPS rows fleet-wide.
pub async fn count_active_global(pool: &SqlitePool) -> Result<u32> {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM vps WHERE status != 'deleted'")
        .fetch_one(pool)
        .await?;
    Ok(n as u32)
}

/// Count running VPS fleet-wide.
pub async fn count_running(pool: &SqlitePool) -> Result<u64> {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM vps WHERE status = 'running'")
        .fetch_one(pool)
        .await?;
    Ok(n as u64)
}

/// Update lifecycle status.
pub async fn set_status(pool: &SqlitePool, id: &str, status: &str) -> Result<()> {
    sqlx::query("UPDATE vps SET status = ?, updated_at = ? WHERE id = ?")
        .bind(status)
        .bind(Utc::now().timestamp())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Update address/port after provisioning.
pub async fn set_address(pool: &SqlitePool, id: &str, ip: &str, port: Option<u16>) -> Result<()> {
    sqlx::query("UPDATE vps SET ip = ?, port = ?, updated_at = ? WHERE id = ?")
        .bind(ip)
        .bind(port.map(|p| p as i64))
        .bind(Utc::now().timestamp())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Update the OS key and image reference after a reinstall.
pub async fn set_os(pool: &SqlitePool, id: &str, os_key: &str, image: &str) -> Result<()> {
    sqlx::query("UPDATE vps SET os = ?, image = ?, updated_at = ? WHERE id = ?")
        .bind(os_key)
        .bind(image)
        .bind(Utc::now().timestamp())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Update resources after resize.
pub async fn set_resources(
    pool: &SqlitePool,
    id: &str,
    cpu: u32,
    memory_mb: u32,
    disk_gb: u32,
) -> Result<()> {
    sqlx::query("UPDATE vps SET cpu = ?, memory_mb = ?, disk_gb = ?, updated_at = ? WHERE id = ?")
        .bind(cpu as i64)
        .bind(memory_mb as i64)
        .bind(disk_gb as i64)
        .bind(Utc::now().timestamp())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Change owner (claim / transfer).
pub async fn set_owner(pool: &SqlitePool, id: &str, owner_id: u64) -> Result<()> {
    sqlx::query("UPDATE vps SET owner_id = ?, updated_at = ? WHERE id = ?")
        .bind(owner_id.to_string())
        .bind(Utc::now().timestamp())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Set or clear expiry. `None` makes it permanent.
pub async fn set_expiry(pool: &SqlitePool, id: &str, expires_at: Option<i64>) -> Result<()> {
    sqlx::query("UPDATE vps SET expires_at = ?, updated_at = ? WHERE id = ?")
        .bind(expires_at)
        .bind(Utc::now().timestamp())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Mark a row deleted (soft delete).
pub async fn mark_deleted(pool: &SqlitePool, id: &str) -> Result<()> {
    set_status(pool, id, "deleted").await
}

/// Hard-delete a row. Used to roll back draft rows whose runtime
/// instance was never created, so a failed deploy does not squat the
/// VPS name (soft-deleted rows still reserve their name).
pub async fn purge(pool: &SqlitePool, id: &str) -> Result<()> {
    sqlx::query("DELETE FROM vps WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Toggle suspended flag.
pub async fn set_suspended(pool: &SqlitePool, id: &str, suspended: bool) -> Result<()> {
    sqlx::query("UPDATE vps SET suspended = ?, updated_at = ? WHERE id = ?")
        .bind(suspended as i64)
        .bind(Utc::now().timestamp())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// VPS rows expiring before a timestamp.
pub async fn expiring_before(pool: &SqlitePool, ts: i64) -> Result<Vec<Vps>> {
    let rows = sqlx::query_as::<_, Vps>(
        "SELECT * FROM vps WHERE expires_at IS NOT NULL AND expires_at <= ? AND status != 'deleted'",
    )
    .bind(ts)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// VPS rows inside the warning window.
pub async fn expiring_between(pool: &SqlitePool, from: i64, to: i64) -> Result<Vec<Vps>> {
    let rows = sqlx::query_as::<_, Vps>(
        "SELECT * FROM vps WHERE expires_at IS NOT NULL AND expires_at > ? AND expires_at <= ? AND status != 'deleted'",
    )
    .bind(from)
    .bind(to)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Build a fresh VPS row (not yet persisted).
#[allow(clippy::too_many_arguments)]
pub fn draft(
    name: String,
    owner_id: u64,
    node: &str,
    runtime: &str,
    image: &str,
    os: &str,
    cpu: u32,
    memory_mb: u32,
    disk_gb: u32,
    source: &str,
    expires_at: Option<i64>,
) -> Vps {
    let now = Utc::now().timestamp();
    Vps {
        // The id and the name are a single piece: every VPS is addressed by
        // its human-readable name (e.g. `daman-jot-vps-1`), so the id simply
        // mirrors it. Names are UNIQUE, keeping the id unique as well.
        id: name.clone(),
        name,
        owner_id,
        // Guild association is filled in by the caller (create flow) when known.
        guild_id: None,
        node: node.to_string(),
        runtime: runtime.to_string(),
        image: image.to_string(),
        os: os.to_string(),
        status: "creating".into(),
        cpu,
        memory_mb,
        disk_gb,
        ip: None,
        port: None,
        meta: "{}".into(),
        created_at: now,
        updated_at: now,
        expires_at,
        suspended: false,
        source: source.to_string(),
        cpu_pct: 0.0,
        mem_pct: 0.0,
        disk_pct: 0.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn db() -> sqlx::SqlitePool {
        let pool = crate::db::Db::connect_in_memory().await.unwrap();
        pool.migrate().await.unwrap();
        pool.pool().clone()
    }

    fn sample(name: &str, owner: u64) -> Vps {
        draft(
            name.into(),
            owner,
            "local",
            "mock",
            "ubuntu:24.04",
            "ubuntu",
            2,
            2048,
            20,
            "free",
            Some(1_700_100_000),
        )
    }

    #[tokio::test]
    async fn crud_roundtrip() {
        let pool = db().await;
        let v = sample("web-1", 42);
        insert(&pool, &v).await.unwrap();
        assert!(get(&pool, "web-1").await.unwrap().is_some());
        assert!(get(&pool, &v.id).await.unwrap().is_some());
        assert_eq!(list_by_owner(&pool, 42).await.unwrap().len(), 1);
        assert_eq!(count_active_global(&pool).await.unwrap(), 1);

        set_status(&pool, &v.id, "running").await.unwrap();
        assert_eq!(
            get(&pool, "web-1").await.unwrap().unwrap().status,
            "running"
        );

        set_address(&pool, &v.id, "10.1.1.1", Some(2202))
            .await
            .unwrap();
        let v2 = get(&pool, "web-1").await.unwrap().unwrap();
        assert_eq!(v2.ip.as_deref(), Some("10.1.1.1"));
        assert_eq!(v2.port, Some(2202));

        set_resources(&pool, &v.id, 4, 4096, 50).await.unwrap();
        let v3 = get(&pool, "web-1").await.unwrap().unwrap();
        assert_eq!(v3.cpu, 4);

        set_expiry(&pool, &v.id, None).await.unwrap();
        assert!(get(&pool, "web-1")
            .await
            .unwrap()
            .unwrap()
            .expires_at
            .is_none());

        set_owner(&pool, &v.id, 99).await.unwrap();
        assert_eq!(list_by_owner(&pool, 99).await.unwrap().len(), 1);

        mark_deleted(&pool, &v.id).await.unwrap();
        assert!(get(&pool, "web-1").await.unwrap().is_none());
        assert_eq!(count_active_global(&pool).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn expiry_windows() {
        let pool = db().await;
        let now = Utc::now().timestamp();
        let v = sample("exp-1", 1);
        insert(&pool, &v).await.unwrap();
        set_expiry(&pool, &v.id, Some(now + 3600)).await.unwrap();
        let warn = expiring_between(&pool, now, now + 2 * 86400).await.unwrap();
        assert_eq!(warn.len(), 1);
        let expired = expiring_before(&pool, now).await.unwrap();
        assert!(expired.is_empty());
        set_expiry(&pool, &v.id, Some(now - 10)).await.unwrap();
        let expired = expiring_before(&pool, now).await.unwrap();
        assert_eq!(expired.len(), 1);
    }

    #[tokio::test]
    async fn suspended_flag() {
        let pool = db().await;
        let v = sample("sus-1", 1);
        insert(&pool, &v).await.unwrap();
        set_suspended(&pool, &v.id, true).await.unwrap();
        assert!(get(&pool, "sus-1").await.unwrap().unwrap().suspended);
    }
}
