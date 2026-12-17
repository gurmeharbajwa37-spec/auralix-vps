//! Monitoring: thresholds, alerts, resource checks and host health.

use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::errors::Result;
use crate::runtime::VmMetrics;

/// Alert thresholds (percent / GiB per day).
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Thresholds {
    /// CPU alert threshold.
    pub cpu_pct: f64,
    /// Memory alert threshold.
    pub mem_pct: f64,
    /// Disk alert threshold.
    pub disk_pct: f64,
    /// Daily bandwidth budget in GiB.
    pub bandwidth_gb: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            cpu_pct: 85.0,
            mem_pct: 85.0,
            disk_pct: 90.0,
            bandwidth_gb: 100.0,
        }
    }
}

/// Fetch thresholds for a guild (defaults when unset).
pub async fn get_thresholds(pool: &SqlitePool, guild_id: u64) -> Result<Thresholds> {
    let row = sqlx::query_as::<_, Thresholds>(
        "SELECT cpu_pct, mem_pct, disk_pct, bandwidth_gb FROM thresholds WHERE guild_id = ? AND vps_id IS NULL",
    )
    .bind(guild_id.to_string())
    .fetch_optional(pool)
    .await?;
    Ok(row.unwrap_or_default())
}

/// Set thresholds for a guild.
pub async fn set_thresholds(
    pool: &SqlitePool,
    guild_id: u64,
    cpu: f64,
    mem: f64,
    disk: f64,
    bandwidth_gb: f64,
) -> Result<Thresholds> {
    if !(1.0..=100.0).contains(&cpu)
        || !(1.0..=100.0).contains(&mem)
        || !(1.0..=100.0).contains(&disk)
        || !(0.1..=10_000.0).contains(&bandwidth_gb)
    {
        return Err(crate::errors::AuralixError::validation(
            "thresholds must be 1-100 (cpu/mem/disk) and 0.1-10000 GiB (bandwidth)",
        ));
    }
    sqlx::query(
        "INSERT INTO thresholds (guild_id, vps_id, cpu_pct, mem_pct, disk_pct, bandwidth_gb)
         VALUES (?, NULL, ?, ?, ?, ?)
         ON CONFLICT(guild_id, vps_id) DO UPDATE SET cpu_pct = excluded.cpu_pct, mem_pct = excluded.mem_pct, disk_pct = excluded.disk_pct, bandwidth_gb = excluded.bandwidth_gb",
    )
    .bind(guild_id.to_string())
    .bind(cpu)
    .bind(mem)
    .bind(disk)
    .bind(bandwidth_gb)
    .execute(pool)
    .await?;
    Ok(Thresholds {
        cpu_pct: cpu,
        mem_pct: mem,
        disk_pct: disk,
        bandwidth_gb,
    })
}

/// Result of a threshold check for one VPS.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CheckOutcome {
    /// Resource name.
    pub resource: String,
    /// Observed percent.
    pub value: f64,
    /// Threshold percent.
    pub limit: f64,
    /// Breached?
    pub breached: bool,
}

/// Check metrics against thresholds; records an alert when breached.
pub fn check_metrics(m: &VmMetrics, t: &Thresholds) -> Vec<CheckOutcome> {
    vec![
        CheckOutcome {
            resource: "cpu".into(),
            value: m.cpu_pct,
            limit: t.cpu_pct,
            breached: m.cpu_pct >= t.cpu_pct,
        },
        CheckOutcome {
            resource: "memory".into(),
            value: m.mem_pct,
            limit: t.mem_pct,
            breached: m.mem_pct >= t.mem_pct,
        },
        CheckOutcome {
            resource: "disk".into(),
            value: m.disk_pct,
            limit: t.disk_pct,
            breached: m.disk_pct >= t.disk_pct,
        },
    ]
}

/// Persist an alert row.
pub async fn record_alert(
    pool: &SqlitePool,
    vps_id: Option<&str>,
    kind: &str,
    message: &str,
    severity: &str,
) -> Result<i64> {
    let res = sqlx::query(
        "INSERT INTO alerts (vps_id, kind, message, severity, acked, created_at) VALUES (?, ?, ?, ?, 0, ?)",
    )
    .bind(vps_id)
    .bind(kind)
    .bind(message)
    .bind(severity)
    .bind(Utc::now().timestamp())
    .execute(pool)
    .await?;
    Ok(res.last_insert_rowid())
}

/// Open (unacked) alerts, newest first.
pub async fn open_alerts(pool: &SqlitePool, limit: i64) -> Result<Vec<AlertRow>> {
    let rows = sqlx::query_as::<_, AlertRow>(
        "SELECT id, vps_id, kind, message, severity, acked, created_at FROM alerts WHERE acked = 0 ORDER BY id DESC LIMIT ?",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Acknowledge alerts.
pub async fn ack_alerts(pool: &SqlitePool) -> Result<u64> {
    let res = sqlx::query("UPDATE alerts SET acked = 1 WHERE acked = 0")
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

/// An alert row.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct AlertRow {
    /// Row id.
    pub id: i64,
    /// VPS it belongs to.
    pub vps_id: Option<String>,
    /// Alert kind.
    pub kind: String,
    /// Message.
    pub message: String,
    /// severity.
    pub severity: String,
    /// Acked flag.
    pub acked: i64,
    /// Created ts.
    pub created_at: i64,
}

/// Bot-host health snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct HostHealth {
    /// Disk free bytes.
    pub disk_free: Option<u64>,
    /// Process uptime seconds.
    pub uptime_s: i64,
    /// DB reachable.
    pub db_ok: bool,
    /// DB job backlog.
    pub backlog: u64,
}

/// Collect host health.
pub async fn host_health(data: &crate::commands::Data) -> HostHealth {
    let db_ok = data.db.health().await.map(|h| h.ping_ok).unwrap_or(false);
    let backlog = data.db.health().await.map(|h| h.job_backlog).unwrap_or(0);
    HostHealth {
        disk_free: crate::selfcheck::disk_free_bytes("."),
        uptime_s: (Utc::now() - data.started_at).num_seconds(),
        db_ok,
        backlog,
    }
}

/// Live host machine resource snapshot (the machine the bot itself runs on).
#[derive(Debug, Clone)]
pub struct HostUsage {
    /// Sampled CPU utilisation percent.
    pub cpu_pct: f64,
    /// Total host memory in MiB.
    pub mem_total_mib: u64,
    /// Used host memory in MiB.
    pub mem_used_mib: u64,
    /// Host memory utilisation percent.
    pub mem_pct: f64,
    /// Root filesystem total bytes.
    pub disk_total: Option<u64>,
    /// Root filesystem free bytes.
    pub disk_free: Option<u64>,
    /// Root filesystem utilisation percent.
    pub disk_pct: Option<f64>,
    /// Host uptime seconds (from `/proc/uptime`).
    pub uptime_s: i64,
    /// 1/5/15-minute load averages.
    pub load_1: f64,
    pub load_5: f64,
    pub load_15: f64,
}

/// Collect a host resource snapshot. CPU is sampled over ~250 ms.
pub async fn host_usage() -> HostUsage {
    let cpu_pct = sample_cpu_pct().await;
    let (mem_total_mib, mem_used_mib, mem_pct) = mem_info();
    let (disk_total, disk_free, disk_pct) = disk_info();
    let (load_1, load_5, load_15) = load_avg();
    HostUsage {
        cpu_pct,
        mem_total_mib,
        mem_used_mib,
        mem_pct,
        disk_total,
        disk_free,
        disk_pct,
        uptime_s: host_uptime_s(),
        load_1,
        load_5,
        load_15,
    }
}

/// Sample `/proc/stat` twice to compute CPU utilisation percent.
async fn sample_cpu_pct() -> f64 {
    let read = || {
        std::fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| s.lines().next().map(str::to_string))
    };
    let parse = |line: String| -> Option<(u64, u64)> {
        let cols: Vec<u64> = line
            .split_whitespace()
            .skip(1)
            .filter_map(|c| c.parse().ok())
            .collect();
        if cols.len() >= 4 {
            // idle + iowait count as non-busy.
            let idle = cols[3] + cols.get(4).copied().unwrap_or(0);
            let total: u64 = cols.iter().sum();
            Some((total, idle))
        } else {
            None
        }
    };
    let first = read().and_then(parse);
    tokio::time::sleep(Duration::from_millis(250)).await;
    let second = read().and_then(parse);
    match (first, second) {
        (Some((t0, i0)), Some((t1, i1))) => {
            let dt = t1.saturating_sub(t0);
            let di = i1.saturating_sub(i0);
            if dt == 0 {
                0.0
            } else {
                (1.0 - di as f64 / dt as f64) * 100.0
            }
        }
        _ => 0.0,
    }
}

/// Host memory totals from `/proc/meminfo` (MiB + percent used).
fn mem_info() -> (u64, u64, f64) {
    let txt = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut total_kib = 0u64;
    let mut avail_kib = 0u64;
    for line in txt.lines() {
        let val = |prefix: &str| -> u64 {
            line.strip_prefix(prefix)
                .and_then(|v| v.split_whitespace().next())
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        };
        if line.starts_with("MemTotal:") {
            total_kib = val("MemTotal:");
        } else if line.starts_with("MemAvailable:") {
            avail_kib = val("MemAvailable:");
        }
    }
    let total_mib = total_kib / 1024;
    let used_mib = total_mib.saturating_sub(avail_kib / 1024);
    let pct = if total_mib > 0 {
        used_mib as f64 / total_mib as f64 * 100.0
    } else {
        0.0
    };
    (total_mib, used_mib, pct)
}

/// Root filesystem totals via `df -Pk /` (bytes + percent used).
fn disk_info() -> (Option<u64>, Option<u64>, Option<f64>) {
    let out = std::process::Command::new("df")
        .args(["-Pk", "/"])
        .output()
        .ok();
    let text = out
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            if let (Ok(total_kib), Ok(avail_kib)) = (cols[1].parse::<u64>(), cols[3].parse::<u64>())
            {
                let total = total_kib * 1024;
                let free = avail_kib * 1024;
                let pct = if total > 0 {
                    (total - free) as f64 / total as f64 * 100.0
                } else {
                    0.0
                };
                return (Some(total), Some(free), Some(pct));
            }
        }
    }
    (None, None, None)
}

/// Host uptime seconds from `/proc/uptime`.
fn host_uptime_s() -> i64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|f| f.parse::<f64>().ok())
        })
        .map(|f| f as i64)
        .unwrap_or(0)
}

/// 1/5/15-minute load averages from `/proc/loadavg`.
fn load_avg() -> (f64, f64, f64) {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| {
            let mut it = s.split_whitespace();
            let a = it.next().and_then(|v| v.parse().ok());
            let b = it.next().and_then(|v| v.parse().ok());
            let c = it.next().and_then(|v| v.parse().ok());
            Some((a?, b?, c?))
        })
        .unwrap_or((0.0, 0.0, 0.0))
}

/// Neofetch-style card body for a VPS.
pub fn neofetch_lines(vps: &crate::vps::models::Vps, m: &VmMetrics, now_ts: i64) -> Vec<String> {
    vec![
        format!("**{}** \u{2022} {}", vps.name, vps.status),
        format!("OS: {} ({})", vps.os, vps.image),
        format!("Host: {} \u{2022} {}", vps.node, vps.runtime),
        format!("Uptime: {}", format_duration(m.uptime_s)),
        format!("CPU: {} vCPU \u{2014} {:.0}%", vps.cpu, m.cpu_pct),
        format!("RAM: {} MiB \u{2014} {:.0}%", vps.memory_mb, m.mem_pct),
        format!("Disk: {} GiB \u{2014} {:.0}%", vps.disk_gb, m.disk_pct),
        format!(
            "Net: \u{2193} {:.0} KiB/s \u{2022} \u{2191} {:.0} KiB/s",
            m.net_in_kbps, m.net_out_kbps
        ),
        format!(
            "Expiry: {}",
            vps.expires_at
                .map(|e| crate::ui::tokens::countdown(e, now_ts))
                .unwrap_or_else(|| "\u{221E}".into())
        ),
    ]
}

/// Format a duration in seconds as human text.
pub fn format_duration(secs: i64) -> String {
    if secs < 0 {
        return "unknown".into();
    }
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metrics(cpu: f64, mem: f64, disk: f64) -> VmMetrics {
        VmMetrics {
            cpu_pct: cpu,
            mem_pct: mem,
            disk_pct: disk,
            net_in_kbps: 0.0,
            net_out_kbps: 0.0,
            uptime_s: 1000,
        }
    }

    #[test]
    fn threshold_checking() {
        let t = Thresholds::default();
        let calm = check_metrics(&metrics(10.0, 20.0, 30.0), &t);
        assert!(calm.iter().all(|c| !c.breached));
        let hot = check_metrics(&metrics(90.0, 95.0, 99.0), &t);
        assert!(hot.iter().all(|c| c.breached));
    }

    #[tokio::test]
    async fn set_thresholds_validates() {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        let p = db.pool();
        assert!(set_thresholds(p, 1, 50.0, 50.0, 50.0, 100.0).await.is_ok());
        assert!(set_thresholds(p, 1, 0.0, 50.0, 50.0, 100.0).await.is_err());
        assert!(set_thresholds(p, 1, 50.0, 150.0, 50.0, 100.0)
            .await
            .is_err());
        let t = get_thresholds(p, 1).await.unwrap();
        assert_eq!(t.cpu_pct, 50.0);
        let default_t = get_thresholds(p, 2).await.unwrap();
        assert_eq!(default_t.cpu_pct, 85.0);
    }

    #[test]
    fn duration_formatting() {
        assert_eq!(format_duration(30), "0m");
        assert_eq!(format_duration(3600), "1h 0m");
        assert_eq!(format_duration(90000), "1d 1h 0m");
        assert_eq!(format_duration(-5), "unknown");
    }
}
