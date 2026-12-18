//! Background tasks: expiration, free cleanup, anti-mining, nightly backup,
//! AI recovery loop, stale-job reaper and RAM auto-suspend.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use dashmap::DashMap;
use poise::serenity_prelude as serenity;

use crate::commands::Data;

/// RAM usage (percent) at or above which a VPS counts as "under memory
/// pressure" for the auto-suspend rule.
pub const AUTO_SUSPEND_RAM_PCT: f64 = 85.0;
/// RAM usage (percent) at or above which a VPS is flagged as a potential
/// abuser / high-spec user and logged to the abuser channel (early warning,
/// below the auto-suspend threshold).
pub const ABUSER_WARN_RAM_PCT: f64 = 80.0;
/// How long RAM must stay at/above [`AUTO_SUSPEND_RAM_PCT`] before a VPS is
/// auto-suspended (5 minutes).
pub const AUTO_SUSPEND_WINDOW_SECS: i64 = 300;
/// How often the auto-suspend loop samples memory.
const AUTO_SUSPEND_INTERVAL_SECS: u64 = 30;
/// How often the purge-deadline loop checks for lapsed confirmations.
const PURGE_DEADLINE_INTERVAL_SECS: u64 = 60;
/// How often expired parked secret DMs are swept from keyvals.
const PARKED_DM_SWEEP_INTERVAL_SECS: u64 = 1800;

/// Spawn every background task. Each loop logs its own failures and keeps
/// running; none of them can take the process down. `http` lets the
/// auto-suspend loop post to the per-guild private log channels.
pub async fn spawn_all(data: Arc<Data>, http: Arc<serenity::Http>) {
    let sweep_secs = data.config.expire_sweep_secs.max(60);
    tokio::spawn(expiration_loop(
        data.clone(),
        Duration::from_secs(sweep_secs),
    ));
    tokio::spawn(stale_job_reaper(data.clone(), Duration::from_secs(600)));
    tokio::spawn(nightly_backup(data.clone()));
    tokio::spawn(spec_guard_loop(data.clone(), Duration::from_secs(30)));
    tokio::spawn(auto_suspend_loop(
        data.clone(),
        http.clone(),
        Duration::from_secs(AUTO_SUSPEND_INTERVAL_SECS),
    ));
    tokio::spawn(purge_deadline_loop(
        data.clone(),
        http.clone(),
        Duration::from_secs(PURGE_DEADLINE_INTERVAL_SECS),
    ));
    tokio::spawn(parked_dm_sweeper(
        data.clone(),
        Duration::from_secs(PARKED_DM_SWEEP_INTERVAL_SECS),
    ));
    if data.config.ai_enabled {
        tokio::spawn(ai_recovery_loop(
            data.clone(),
            Duration::from_secs(data.config.ai_interval_secs.max(60)),
        ));
    }
    tracing::info!(target: "tasks", "background tasks started");
}

/// Sweep expired parked secret DMs from keyvals (and legacy entries without
/// an expiry marker).
async fn parked_dm_sweeper(data: Arc<Data>, interval: Duration) {
    loop {
        match crate::commands::dm::sweep_expired_parked(&data).await {
            Ok(n) if n > 0 => {
                tracing::info!(target: "tasks", "purged {n} expired parked DM payload(s)")
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(target: "tasks", "parked DM sweep failed: {e}"),
        }
        tokio::time::sleep(interval).await;
    }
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
            // Verify both the cpuinfo processor count and the sysfs CPU view
            // (what glibc get_nprocs()/fastfetch actually read). Re-apply the
            // mask whenever either drifts from the allocated vCPU count.
            let mut cpu_view_ok = false;
            if let Ok(out) = runtime
                .exec(&vps.name, &["grep", "-c", "^processor", "/proc/cpuinfo"])
                .await
            {
                if let Ok(shown) = out.stdout.trim().parse::<u32>() {
                    if shown == vps.cpu {
                        if let Ok(list) = runtime
                            .exec(&vps.name, &["cat", "/sys/devices/system/cpu/online"])
                            .await
                        {
                            cpu_view_ok =
                                crate::runtime::lxd_like::parse_cpu_list_count(&list.stdout)
                                    == Some(vps.cpu);
                        }
                    }
                }
            }
            if !cpu_view_ok {
                let _ = runtime.apply_cpuinfo_mask(&vps.name, vps.cpu).await;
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

/// Update the sustained-high-RAM tracker for one VPS and decide whether to
/// suspend it.
///
/// `tracker` is the timestamp of the first sample in the current continuous
/// high-RAM stretch (or `None` when RAM was last seen below the threshold).
/// Returns the updated tracker value (`None` resets it when RAM drops) and
/// whether the sustained window has now elapsed, meaning the VPS should be
/// suspended. Pure so the policy is unit-testable without a runtime.
fn auto_suspend_step(tracker: Option<i64>, now: i64, mem_pct: f64) -> (Option<i64>, bool) {
    if mem_pct < AUTO_SUSPEND_RAM_PCT {
        // RAM dropped below the threshold: the streak is broken.
        return (None, false);
    }
    match tracker {
        // First high sample: start the 5-minute clock.
        None => (Some(now), false),
        Some(start) => {
            if now.saturating_sub(start) >= AUTO_SUSPEND_WINDOW_SECS {
                // Sustained at/above the threshold for the full window.
                (Some(start), true)
            } else {
                (Some(start), false)
            }
        }
    }
}

/// One auto-suspend sweep over all running VPS: sample memory, track how long
/// it has stayed at/above [`AUTO_SUSPEND_RAM_PCT`], and suspend any VPS that
/// has been pinned there for [`AUTO_SUSPEND_WINDOW_SECS`] or more.
///
/// `trackers` maps VPS id -> timestamp of the first sample in the current
/// continuous high-RAM stretch; `warned` tracks VPS ids that already have an
/// outstanding abuser warning (so the >=80% alert fires once per episode).
/// Both persist across sweeps. `http` (when provided) is used to post
/// suspensions and abuser flags to the owning guild's private log channels.
/// Returns the number of VPS suspended by this sweep.
pub async fn auto_suspend_sweep(
    data: &Data,
    trackers: &DashMap<String, i64>,
    warned: &DashMap<String, i64>,
    http: Option<&serenity::Http>,
) -> crate::errors::Result<usize> {
    let now = Utc::now().timestamp();
    let all = crate::vps::repo::list_all(data.db.pool()).await?;
    let mut suspended = 0usize;
    for vps in all.iter().filter(|v| v.status == "running" && !v.suspended) {
        let runtime = match data.runtimes.for_node(&vps.node) {
            Ok(rt) => rt,
            Err(_) => continue,
        };
        let mem_pct = match runtime.metrics(&vps.name).await {
            Ok(m) => m.mem_pct,
            Err(e) => {
                tracing::debug!(
                    target: "tasks",
                    vps = %vps.name,
                    "auto-suspend: metrics unavailable, skipping: {e}"
                );
                continue;
            }
        };
        // Abuser / high-specs early warning: RAM at/above the warn threshold.
        // Fires once per episode (until RAM drops back below the threshold).
        if mem_pct >= ABUSER_WARN_RAM_PCT {
            if !warned.contains_key(&vps.id) {
                warned.insert(vps.id.clone(), now);
                if let (Some(gid), Some(http)) = (vps.guild_id, http) {
                    crate::logging::channels::log_event(
                        data,
                        http,
                        gid,
                        crate::logging::channels::LogKind::Abuser,
                        &format!("High RAM usage: {}", vps.name),
                        &format!(
                            "**{}** (owner <@{}>) is using **{mem_pct:.0}%** RAM (>= {:.0}%). \
                             Flagged as a potential abuser / high-spec user. It will be \
                             auto-suspended if RAM stays >= {:.0}% for {} minutes.",
                            vps.name,
                            vps.owner_id,
                            ABUSER_WARN_RAM_PCT,
                            AUTO_SUSPEND_RAM_PCT,
                            AUTO_SUSPEND_WINDOW_SECS / 60
                        ),
                    )
                    .await;
                }
            }
        } else {
            warned.remove(&vps.id);
        }
        let tracker = trackers.get(&vps.id).map(|e| *e);
        let (next, should_suspend) = auto_suspend_step(tracker, now, mem_pct);
        match next {
            Some(ts) => {
                trackers.insert(vps.id.clone(), ts);
            }
            None => {
                trackers.remove(&vps.id);
            }
        }
        if !should_suspend {
            continue;
        }
        // Sustained memory pressure: stop the instance and mark it suspended.
        let stopped = crate::vps::lifecycle(
            &data.db,
            &data.runtimes,
            vps,
            crate::vps::LifecycleAction::Stop { force: true },
        )
        .await
        .is_ok();
        if stopped {
            let _ = crate::vps::repo::set_status(data.db.pool(), &vps.id, "suspended").await;
            let _ = crate::vps::repo::set_suspended(data.db.pool(), &vps.id, true).await;
        }
        let _ = crate::vps::log_suspension(
            &data.db,
            vps,
            0,
            "auto-suspend",
            &format!(
                "RAM {mem_pct:.0}% >= {:.0}% for {} min",
                AUTO_SUSPEND_RAM_PCT,
                AUTO_SUSPEND_WINDOW_SECS / 60
            ),
        )
        .await;
        crate::security::audit::record(
            &data.db,
            0,
            None,
            "auto-suspend",
            &vps.name,
            if stopped { "ok" } else { "failed" },
            &format!(
                "RAM {mem_pct:.0}% sustained >= {:.0}% for {} min",
                AUTO_SUSPEND_RAM_PCT,
                AUTO_SUSPEND_WINDOW_SECS / 60
            ),
        )
        .await;
        tracing::warn!(
            target: "tasks",
            vps = %vps.name,
            mem_pct = mem_pct,
            "auto-suspend: sustained RAM pressure; VPS suspended"
        );
        if stopped {
            suspended += 1;
            // Post to the owning guild's private suspension log channel, and
            // record the abuser / high-spec flag in the abuser channel.
            if let (Some(gid), Some(http)) = (vps.guild_id, http) {
                crate::logging::channels::log_event(
                    data,
                    http,
                    gid,
                    crate::logging::channels::LogKind::Suspension,
                    &format!("Auto-suspended: {}", vps.name),
                    &format!(
                        "**{}** was auto-suspended: RAM stayed at {:.0}% (>= {:.0}%) for {} minutes.",
                        vps.name,
                        mem_pct,
                        AUTO_SUSPEND_RAM_PCT,
                        AUTO_SUSPEND_WINDOW_SECS / 60
                    ),
                )
                .await;
                crate::logging::channels::log_event(
                    data,
                    http,
                    gid,
                    crate::logging::channels::LogKind::Abuser,
                    &format!("Auto-suspended (abuser): {}", vps.name),
                    &format!(
                        "**{}** (owner <@{}>) was auto-suspended for sustained RAM pressure \
                         ({:.0}% >= {:.0}% for {} minutes). Recorded as an abuser / high-spec \
                         user.",
                        vps.name,
                        vps.owner_id,
                        mem_pct,
                        AUTO_SUSPEND_RAM_PCT,
                        AUTO_SUSPEND_WINDOW_SECS / 60
                    ),
                )
                .await;
            }
        }
        trackers.remove(&vps.id);
        warned.remove(&vps.id);
    }
    Ok(suspended)
}

/// Auto-suspend loop: sample memory on every running VPS and suspend those
/// pinned at/above the RAM threshold for the sustained window.
async fn auto_suspend_loop(data: Arc<Data>, http: Arc<serenity::Http>, interval: Duration) {
    let trackers: DashMap<String, i64> = DashMap::new();
    let warned: DashMap<String, i64> = DashMap::new();
    loop {
        tokio::time::sleep(interval).await;
        if let Err(e) = auto_suspend_sweep(&data, &trackers, &warned, Some(http.as_ref())).await {
            tracing::warn!(target: "tasks", "auto-suspend sweep failed: {e}");
        }
    }
}

/// One purge-deadline sweep: auto-purge every pending purge request whose
/// confirmation window has elapsed, and DM the owner a "no confirmation"
/// notice. Returns the number of VPS purged by this sweep.
pub async fn sweep_purge_deadlines(
    data: &Data,
    http: &serenity::Http,
) -> crate::errors::Result<usize> {
    let now = Utc::now().timestamp();
    let expired = crate::vps::repo::expired_pending_purges(data.db.pool(), now).await?;
    let mut purged = 0usize;
    for req in expired {
        // Delete the instance if it still exists (it may already be gone).
        if let Ok(Some(vps)) = crate::vps::repo::get(data.db.pool(), &req.vps_id).await {
            let _ = crate::vps::delete(&data.db, &data.runtimes, &vps).await;
        }
        let _ = crate::vps::repo::set_purge_status(data.db.pool(), req.id, "purged").await;
        crate::security::audit::record(
            &data.db,
            0,
            None,
            "purge-deadline",
            &req.vps_name,
            "ok",
            "no confirmation within the window; VPS auto-purged",
        )
        .await;
        // DM the owner the "no confirmation" notice.
        let body = crate::commands::purge::no_confirmation_dm_body(&req.vps_name);
        let (embed, logo) = crate::ui::card::attach_brand(crate::ui::card::base_embed(
            format!("{}Auto-purged", crate::ui::emoji::icon_spaced("delete")),
            body,
            crate::ui::tokens::ERROR,
            "vps",
            &data.config.brand,
        ));
        let mut message = serenity::CreateMessage::new().embed(embed);
        if let Some(att) = logo {
            message = message.add_file(att);
        }
        if let Err(e) = serenity::UserId::new(req.owner())
            .direct_message(http, message)
            .await
        {
            tracing::warn!(
                target: "tasks",
                owner = req.owner(),
                "auto-purge no-confirmation DM failed: {e}"
            );
        }
        tracing::warn!(
            target: "tasks",
            vps = %req.vps_name,
            "purge deadline elapsed with no confirmation; VPS purged"
        );
        purged += 1;
    }
    Ok(purged)
}

/// Purge-deadline loop: auto-purge VPS whose owners never confirmed within the
/// 12-hour window.
async fn purge_deadline_loop(data: Arc<Data>, http: Arc<serenity::Http>, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;
        if let Err(e) = sweep_purge_deadlines(&data, &http).await {
            tracing::warn!(target: "tasks", "purge deadline sweep failed: {e}");
        }
    }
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

    #[tokio::test]
    async fn auto_suspend_on_empty_db() {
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
        let trackers: DashMap<String, i64> = DashMap::new();
        let warned: DashMap<String, i64> = DashMap::new();
        assert_eq!(
            auto_suspend_sweep(&data, &trackers, &warned, None)
                .await
                .unwrap(),
            0
        );
    }

    #[test]
    fn auto_suspend_policy_starts_then_sustains() {
        let now = 1_000_000;
        // Below threshold: tracker stays cleared, never suspends.
        assert_eq!(auto_suspend_step(None, now, 50.0), (None, false));
        assert_eq!(auto_suspend_step(Some(now), now, 20.0), (None, false));
        // First high sample starts the clock but does not suspend yet.
        assert_eq!(auto_suspend_step(None, now, 90.0), (Some(now), false));
        // Still inside the 5-minute window: keep waiting.
        assert_eq!(
            auto_suspend_step(Some(now), now + 120, 90.0),
            (Some(now), false)
        );
        // Exactly at the window boundary: suspend.
        assert_eq!(
            auto_suspend_step(Some(now), now + AUTO_SUSPEND_WINDOW_SECS, 90.0),
            (Some(now), true)
        );
        // Past the window: suspend.
        assert_eq!(
            auto_suspend_step(Some(now), now + 999, 85.0),
            (Some(now), true)
        );
        // Threshold is inclusive at exactly 85%.
        assert_eq!(
            auto_suspend_step(
                Some(now),
                now + AUTO_SUSPEND_WINDOW_SECS,
                AUTO_SUSPEND_RAM_PCT
            ),
            (Some(now), true)
        );
        // A dip below resets the streak even mid-window.
        assert_eq!(auto_suspend_step(Some(now), now + 60, 84.9), (None, false));
    }
}
