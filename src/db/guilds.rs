//! Guild settings repository.

use chrono::Utc;
use sqlx::SqlitePool;

use crate::errors::Result;

/// Guild settings row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GuildSettings {
    /// Guild id.
    pub guild_id: String,
    /// Command prefix.
    pub prefix: String,
    /// Audit log channel.
    pub log_channel_id: Option<String>,
    /// Private creation log channel.
    pub log_creation_channel: Option<String>,
    /// Legacy monitoring log channel (merged into the abuser channel).
    pub log_monitoring_channel: Option<String>,
    /// Private suspension log channel.
    pub log_suspension_channel: Option<String>,
    /// Private abuser / high-specs log channel.
    pub log_abuser_channel: Option<String>,
    /// Private bot logos & materials channel.
    pub log_materials_channel: Option<String>,
    /// Message of the day.
    pub motd: Option<String>,
    /// Maintenance flag.
    pub maintenance: i64,
    /// Free deploy switch (1 = on).
    pub deploy_switch: i64,
    /// Optional per-guild deploy limit.
    pub per_user_limit: Option<i64>,
    /// Created ts.
    pub created_at: i64,
    /// Updated ts.
    pub updated_at: i64,
}

/// Load settings, inserting defaults when absent.
pub async fn get_or_create(pool: &SqlitePool, guild_id: u64) -> Result<GuildSettings> {
    let gid = guild_id.to_string();
    let existing =
        sqlx::query_as::<_, GuildSettings>("SELECT * FROM guild_settings WHERE guild_id = ?")
            .bind(&gid)
            .fetch_optional(pool)
            .await?;
    if let Some(s) = existing {
        return Ok(s);
    }
    let now = Utc::now().timestamp();
    sqlx::query(
        "INSERT OR IGNORE INTO guild_settings (guild_id, created_at, updated_at) VALUES (?, ?, ?)",
    )
    .bind(&gid)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;
    let s = sqlx::query_as::<_, GuildSettings>("SELECT * FROM guild_settings WHERE guild_id = ?")
        .bind(&gid)
        .fetch_one(pool)
        .await?;
    Ok(s)
}

/// Read the per-guild prefix (None when unset).
pub async fn get_prefix(pool: &SqlitePool, guild_id: u64) -> Result<Option<String>> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT prefix FROM guild_settings WHERE guild_id = ?")
            .bind(guild_id.to_string())
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|r| r.0))
}

/// Store a validated prefix.
pub async fn set_prefix(pool: &SqlitePool, guild_id: u64, prefix: &str) -> Result<()> {
    get_or_create(pool, guild_id).await?;
    sqlx::query("UPDATE guild_settings SET prefix = ?, updated_at = ? WHERE guild_id = ?")
        .bind(prefix)
        .bind(Utc::now().timestamp())
        .bind(guild_id.to_string())
        .execute(pool)
        .await?;
    Ok(())
}

/// Maintenance flag.
pub async fn is_maintenance(pool: &SqlitePool, guild_id: u64) -> Result<bool> {
    let s = get_or_create(pool, guild_id).await?;
    Ok(s.maintenance != 0)
}

/// Set maintenance flag.
pub async fn set_maintenance(pool: &SqlitePool, guild_id: u64, on: bool) -> Result<()> {
    get_or_create(pool, guild_id).await?;
    sqlx::query("UPDATE guild_settings SET maintenance = ?, updated_at = ? WHERE guild_id = ?")
        .bind(on as i64)
        .bind(Utc::now().timestamp())
        .bind(guild_id.to_string())
        .execute(pool)
        .await?;
    Ok(())
}

/// MOTD.
pub async fn set_motd(pool: &SqlitePool, guild_id: u64, motd: &str) -> Result<()> {
    get_or_create(pool, guild_id).await?;
    sqlx::query("UPDATE guild_settings SET motd = ?, updated_at = ? WHERE guild_id = ?")
        .bind(motd)
        .bind(Utc::now().timestamp())
        .bind(guild_id.to_string())
        .execute(pool)
        .await?;
    Ok(())
}

/// Free deploy switch.
pub async fn deploy_switch(pool: &SqlitePool, guild_id: Option<u64>) -> Result<bool> {
    match guild_id {
        Some(gid) => {
            let s = get_or_create(pool, gid).await?;
            Ok(s.deploy_switch != 0)
        }
        None => Ok(true),
    }
}

/// Set free deploy switch.
pub async fn set_deploy_switch(pool: &SqlitePool, guild_id: u64, on: bool) -> Result<()> {
    get_or_create(pool, guild_id).await?;
    sqlx::query("UPDATE guild_settings SET deploy_switch = ?, updated_at = ? WHERE guild_id = ?")
        .bind(on as i64)
        .bind(Utc::now().timestamp())
        .bind(guild_id.to_string())
        .execute(pool)
        .await?;
    Ok(())
}

/// Log channel id.
pub async fn set_log_channel(pool: &SqlitePool, guild_id: u64, channel_id: u64) -> Result<()> {
    get_or_create(pool, guild_id).await?;
    sqlx::query("UPDATE guild_settings SET log_channel_id = ?, updated_at = ? WHERE guild_id = ?")
        .bind(channel_id.to_string())
        .bind(Utc::now().timestamp())
        .bind(guild_id.to_string())
        .execute(pool)
        .await?;
    Ok(())
}

/// Store the private log channel ids for a guild (any `None` leaves the
/// existing value untouched).
#[allow(clippy::too_many_arguments)]
pub async fn set_log_channels(
    pool: &SqlitePool,
    guild_id: u64,
    creation: Option<u64>,
    abuser: Option<u64>,
    suspension: Option<u64>,
    materials: Option<u64>,
) -> Result<()> {
    get_or_create(pool, guild_id).await?;
    let now = Utc::now().timestamp();
    let gid = guild_id.to_string();
    if let Some(id) = creation {
        sqlx::query(
            "UPDATE guild_settings SET log_creation_channel = ?, updated_at = ? WHERE guild_id = ?",
        )
        .bind(id.to_string())
        .bind(now)
        .bind(&gid)
        .execute(pool)
        .await?;
    }
    if let Some(id) = abuser {
        sqlx::query(
            "UPDATE guild_settings SET log_abuser_channel = ?, updated_at = ? WHERE guild_id = ?",
        )
        .bind(id.to_string())
        .bind(now)
        .bind(&gid)
        .execute(pool)
        .await?;
    }
    if let Some(id) = suspension {
        sqlx::query(
            "UPDATE guild_settings SET log_suspension_channel = ?, updated_at = ? WHERE guild_id = ?",
        )
        .bind(id.to_string())
        .bind(now)
        .bind(&gid)
        .execute(pool)
        .await?;
    }
    if let Some(id) = materials {
        sqlx::query(
            "UPDATE guild_settings SET log_materials_channel = ?, updated_at = ? WHERE guild_id = ?",
        )
        .bind(id.to_string())
        .bind(now)
        .bind(&gid)
        .execute(pool)
        .await?;
    }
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
    async fn prefix_roundtrip() {
        let p = pool().await;
        assert_eq!(get_prefix(&p, 1).await.unwrap(), None);
        set_prefix(&p, 1, "$$").await.unwrap();
        assert_eq!(get_prefix(&p, 1).await.unwrap().unwrap(), "$$");
        assert!(!is_maintenance(&p, 1).await.unwrap());
        set_maintenance(&p, 1, true).await.unwrap();
        assert!(is_maintenance(&p, 1).await.unwrap());
        set_deploy_switch(&p, 1, false).await.unwrap();
        assert!(!deploy_switch(&p, Some(1)).await.unwrap());
        assert!(deploy_switch(&p, None).await.unwrap());
    }
}
