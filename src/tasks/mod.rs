//! Background tasks: expiration, free cleanup, anti-mining, nightly backup,
//! AI recovery loop and stale-job reaper.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;

use crate::commands::Data;

/// Spawn every background task. Each loop logs its own failures and keeps
/// running; none of them can take the process down.
pub async fn spawn_all(data: Arc<Data>) {
    let sweep_secs = data.config.expire_sweep_secs.max(60);
    tokio::spawn(expiration_loop(
        data.clone(),
        Duration::from_secs(sweep_secs),
    ));
    tokio::spawn(stale_job_reaper(data.clone(), Duration::from_secs(600)));
    tokio::spawn(nightly_backup(data.clone()));
    tokio::spawn(spec_guard_loop(data.clone(), Duration::from_secs(30)));
    if data.config.ai_enabled {
        tokio::spawn(ai_recovery_loop(
            data.clone(),
            Duration::from_secs(data.config.ai_interval_secs.max(60)),
        ));
    }
    tracing::info!(target: "tasks", "background tasks started");
}

/// Expiration warnings and enforcement.
async fn expiration_loop(data: Arc<Data>, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;
        if let Err(e) = sweep_expirations(&data).await {
            tracing::warn!(target: "tasks", "expiration sweep failed: {e}");
        }
    }
}

/// One expiration sweep: warn inside the window, stop expired VPS.
pub async fn sweep_expirations(data: &Data) -> crate::errors::Result<(usize, usize)> {
    let now = Utc::now().timestamp();
    let warn_from = now;
    let warn_to = now + data.config.expire_warning_days * 86400;
    let warning = crate::vps::repo::expiring_between(data.db.pool(), warn_from, warn_to).await?;
    let expired = crate::vps::repo::expiring_before(data.db.pool(), now).await?;
    let mut stopped = 0usize;
    for vps in &expired {
        if crate::vps::lifecycle(
            &data.db,
            &data.runtimes,
            vps,
            crate::vps::LifecycleAction::Stop { force: true },
        )
        .await
        .is_ok()
        {
            stopped += 1;
            crate::security::audit::record(
                &data.db,
                0,
                None,
                "expire-enforce",
                &vps.name,
                "ok",
                "VPS expired and was stopped",
            )
            .await;
        }
    }
    if !warning.is_empty() || !expired.is_empty() {
        tracing::info!(
            target: "tasks",
            "expiration sweep: {} warning(s), {} stopped",
            warning.len(),
            stopped
        );
    }
    Ok((warning.len(), stopped))
}

/// Requeue or cancel jobs stuck in `running` for too long.
async fn stale_job_reaper(data: Arc<Data>, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;
        let cutoff = Utc::now().timestamp() - 3600;
        let res = sqlx::query(
            "UPDATE jobs SET status = 'failed', error = 'reaped: stalled', updated_at = ?
             WHERE status = 'running' AND updated_at < ?",
        )
        .bind(Utc::now().timestamp())
        .bind(cutoff)
        .execute(data.db.pool())
        .await;
        match res {
            Ok(r) if r.rows_affected() > 0 => {
                tracing::info!(target: "tasks", "reaped {} stale jobs", r.rows_affected());
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(target: "tasks", "job reaper failed: {e}"),
        }
    }
}

/// Nightly database backup (06:00 UTC best-effort by sleeping to 24h ticks).
async fn nightly_backup(data: Arc<Data>) {
    loop {
        tokio::time::sleep(Duration::from_secs(86400)).await;
        if let Err(e) = backup_database(&data).await {
            tracing::warn!(target: "tasks", "nightly backup failed: {e}");
        }
    }
}

/// Copy the SQLite file (with WAL checkpoint) into data/backups.
pub async fn backup_database(data: &Data) -> crate::errors::Result<String> {
    let dir = "data/backups";
    std::fs::create_dir_all(dir)?;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let target = format!("{dir}/auralix-{stamp}.db");
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(data.db.pool())
        .await?;
    let source = data
        .config
        .database_url
        .strip_prefix("sqlite://")
        .or_else(|| data.config.database_url.strip_prefix("sqlite:"))
        .unwrap_or("data/auralix.db")
        .trim_start_matches("//")
        .to_string();
    if source == ":memory:" {
        return Err(crate::errors::AuralixError::User(
            "in-memory databases cannot be backed up".into(),
        ));
    }
    std::fs::copy(&source, &target)?;
    tracing::info!(target: "tasks", "database backed up to {target}");
    Ok(target)
}

/// Spec guard: keep guest-visible specs equal to the allocated specs
/// and enforce disk quotas where the host cannot enforce them natively.
async fn spec_guard_loop(data: Arc<Data>, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;
        if let Err(e) = sweep_spec_guards(&data).await {
            tracing::warn!(target: "tasks", "spec guard sweep failed: {e}");
        }
    }
}

/// One spec-guard sweep over all running VPS:
/// - if the guest's `/proc/cpuinfo` does not show exactly the allocated
///   CPU count, re-apply the cpuinfo mask (covers manual `incus restart`,
///   mask loss, and hosts where lxcfs filtering is unreliable);
/// - if actual disk usage exceeds the allocated disk quota on a backend
///   that reports usage, stop the VPS and audit it. This is the fallback
///   for hosts where native volume size limits cannot be applied
///   (e.g. btrfs qgroups unavailable in nested setups); on normal hosts
///   the native limit engages first and usage can never cross it.
pub async fn sweep_spec_guards(data: &Data) -> crate::errors::Result<usize> {
    let all = crate::vps::repo::list_all(data.db.pool()).await?;
    let mut enforced = 0usize;
    for vps in all.iter().filter(|v| v.status == "running") {
        let runtime = match data.runtimes.for_node(&vps.node) {
            Ok(rt) => rt,
            Err(_) => continue,
        };
        if vps.cpu > 0 {
            if let Ok(out) = runtime
                .exec(&vps.name, &["grep", "-c", "^processor", "/proc/cpuinfo"])
                .await
            {
                if let Ok(shown) = out.stdout.trim().parse::<u32>() {
                    if shown != vps.cpu {
                        let _ = runtime.apply_cpuinfo_mask(&vps.name, vps.cpu).await;
                    }
                }
            }
        }
        match runtime.disk_usage_bytes(&vps.name).await {
            Ok(used) => {
                tracing::debug!(
                    target: "tasks",
                    vps = %vps.name,
                    used_bytes = used,
                    disk_gb = vps.disk_gb,
                    "disk quota check"
                );
                if !crate::runtime::lxd_like::over_disk_quota(used, vps.disk_gb) {
                    continue;
                }
                match crate::vps::lifecycle(
                    &data.db,
                    &data.runtimes,
                    vps,
                    crate::vps::LifecycleAction::Stop { force: true },
                )
                .await
                {
                    Ok(_) => {
                        enforced += 1;
                        tracing::warn!(
                            target: "tasks",
                            vps = %vps.name,
                            used_bytes = used,
                            disk_gb = vps.disk_gb,
                            "disk quota exceeded; VPS stopped"
                        );
                        crate::security::audit::record(
                            &data.db,
                            0,
                            None,
                            "disk-quota-enforce",
                            &vps.name,
                            "ok",
                            &format!(
                                "disk usage {used} bytes exceeds allocated {} GiB; VPS stopped",
                                vps.disk_gb
                            ),
                        )
                        .await;
                    }
                    Err(e) => {
                        tracing::warn!(
                            target: "tasks",
                            vps = %vps.name,
                            "disk quota exceeded but stop failed: {e}"
                        );
                    }
                }
            }
            Err(e) => {
                tracing::debug!(
                    target: "tasks",
                    vps = %vps.name,
                    "disk usage unavailable, skipping quota check: {e}"
                );
            }
        }
    }
    Ok(enforced)
}

/// AI recovery loop: rule-based healing, cooldown-limited.
async fn ai_recovery_loop(data: Arc<Data>, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;
        match crate::ai::heal_fleet(&data).await {
            Ok(actions) if !actions.is_empty() => {
                tracing::info!(target: "tasks", "AI recovery applied {} action(s)", actions.len());
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(target: "tasks", "AI recovery failed: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sweep_on_empty_db() {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        std::env::set_var("DISCORD_TOKEN", "test-token-1234567890");
        let cfg = Arc::new(crate::config::Config::from_env().unwrap());
        let mut reg = crate::runtime::RuntimeRegistry::new();
        reg.register("local", Arc::new(crate::runtime::mock::MockRuntime::new()));
        let data = Data {
            config: cfg,
            db,
            runtimes: Arc::new(reg),
            redactor: Arc::new(crate::security::redaction::Redactor::new()),
            started_at: Utc::now(),
            prefixes: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
            card_authors: Arc::new(dashmap::DashMap::new()),
        };
        let (warn, stopped) = sweep_expirations(&data).await.unwrap();
        assert_eq!((warn, stopped), (0, 0));
    }

    #[tokio::test]
    async fn spec_guard_on_empty_db() {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        std::env::set_var("DISCORD_TOKEN", "test-token-1234567890");
        let cfg = Arc::new(crate::config::Config::from_env().unwrap());
        let mut reg = crate::runtime::RuntimeRegistry::new();
        reg.register("local", Arc::new(crate::runtime::mock::MockRuntime::new()));
        let data = Data {
            config: cfg,
            db,
            runtimes: Arc::new(reg),
            redactor: Arc::new(crate::security::redaction::Redactor::new()),
            started_at: Utc::now(),
            prefixes: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
            card_authors: Arc::new(dashmap::DashMap::new()),
        };
        let enforced = sweep_spec_guards(&data).await.unwrap();
        assert_eq!(enforced, 0);
    }
}
