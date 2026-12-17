//! AI subsystem: rule-based diagnosis and healing (no key required) plus an
//! optional OpenAI advisor that is off by default.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::commands::Data;
use crate::errors::{AuralixError, Result};
use crate::runtime::VmMetrics;
use crate::vps::models::Vps;

/// One diagnosis finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    /// VPS it applies to.
    pub vps: String,
    /// Machine-readable rule key.
    pub rule: String,
    /// Human explanation.
    pub message: String,
    /// Suggested fix.
    pub suggestion: String,
    /// Severity: info | warning | critical.
    pub severity: String,
}

/// Rule-based diagnosis over live metrics.
pub fn diagnose(vps: &Vps, m: &VmMetrics) -> Vec<Finding> {
    let mut out = Vec::new();
    if m.cpu_pct >= 95.0 {
        out.push(Finding {
            vps: vps.name.clone(),
            rule: "cpu-saturated".into(),
            message: format!("CPU at {:.0}% for the sampled window", m.cpu_pct),
            suggestion: "Check `&processes` for runaways; consider `&resize-vps`".into(),
            severity: "critical".into(),
        });
    } else if m.cpu_pct >= 85.0 {
        out.push(Finding {
            vps: vps.name.clone(),
            rule: "cpu-high".into(),
            message: format!("CPU at {:.0}%", m.cpu_pct),
            suggestion: "Watch with `&cpu-monitor`; resize if sustained".into(),
            severity: "warning".into(),
        });
    }
    if m.mem_pct >= 90.0 {
        out.push(Finding {
            vps: vps.name.clone(),
            rule: "mem-critical".into(),
            message: format!("Memory at {:.0}% — OOM risk", m.mem_pct),
            suggestion: "Free memory or add RAM via `&resize-vps`".into(),
            severity: "critical".into(),
        });
    }
    if m.disk_pct >= 90.0 {
        out.push(Finding {
            vps: vps.name.clone(),
            rule: "disk-full".into(),
            message: format!("Disk at {:.0}% — writes may fail", m.disk_pct),
            suggestion: "Clean logs or grow the disk via `&resize-vps`".into(),
            severity: "critical".into(),
        });
    }
    if vps.status == "suspended" {
        out.push(Finding {
            vps: vps.name.clone(),
            rule: "suspended".into(),
            message: "VPS is suspended".into(),
            suggestion: "Resume with `&unsuspend-vps` once resolved".into(),
            severity: "warning".into(),
        });
    }
    if vps.status == "stopped" {
        out.push(Finding {
            vps: vps.name.clone(),
            rule: "stopped".into(),
            message: "VPS is powered off".into(),
            suggestion: "Start it with `&start` if this was not intentional".into(),
            severity: "info".into(),
        });
    }
    if m.uptime_s > 0 && m.uptime_s < 120 && vps.status == "running" {
        out.push(Finding {
            vps: vps.name.clone(),
            rule: "flapping".into(),
            message: format!("Uptime only {}s — possible crash loop", m.uptime_s),
            suggestion: "Inspect with `&diagnostics`".into(),
            severity: "warning".into(),
        });
    }
    out
}

/// Which automated healings are safe to apply.
pub fn auto_healable(finding: &Finding) -> bool {
    matches!(finding.rule.as_str(), "stopped" | "flapping")
}

/// Heal the fleet: diagnose every VPS and restart ones that auto-heal allows,
/// respecting the max-per-cycle and cooldown settings.
pub async fn heal_fleet(data: &Data) -> Result<Vec<String>> {
    if !data.config.ai_enabled {
        return Ok(Vec::new());
    }
    let cooldown_key = "ai-last-heal";
    let last = data
        .db
        .kv_get(cooldown_key)
        .await?
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let now = chrono::Utc::now().timestamp();
    if now - last < data.config.ai_cooldown_secs as i64 {
        return Ok(Vec::new());
    }

    let all = crate::vps::repo::list_all(data.db.pool()).await?;
    let mut actions = Vec::new();
    for vps in all.iter().take(data.config.ai_max_vps_per_cycle as usize) {
        let metrics = match crate::vps::metrics(&data.db, &data.runtimes, vps).await {
            Ok(m) => m,
            Err(_) => continue,
        };
        for finding in diagnose(vps, &metrics) {
            if auto_healable(&finding) {
                let action = format!("restart {}", vps.name);
                if crate::vps::lifecycle(
                    &data.db,
                    &data.runtimes,
                    vps,
                    crate::vps::LifecycleAction::Start,
                )
                .await
                .is_ok()
                {
                    actions.push(action.clone());
                    crate::security::audit::record(
                        &data.db,
                        0,
                        None,
                        "ai-heal",
                        &vps.name,
                        "ok",
                        &finding.rule,
                    )
                    .await;
                }
            }
        }
    }
    if !actions.is_empty() {
        data.db.kv_set(cooldown_key, &now.to_string()).await?;
    }
    Ok(actions)
}

/// Optional OpenAI advisor. Only used when a key is configured; failures are
/// non-fatal and never block rule-based healing.
pub async fn advise(data: &Data, prompt: &str) -> Result<Option<String>> {
    let Some(key) = &data.config.openai_api_key else {
        return Ok(None);
    };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| AuralixError::User(format!("http client: {e}")))?;
    let body = serde_json::json!({
        "model": data.config.openai_model,
        "messages": [
            {"role": "system", "content": "You are the Auralix VPS assistant. Give concise operational advice."},
            {"role": "user", "content": prompt}
        ],
        "max_tokens": 200
    });
    let resp = client
        .post("https://api.openai.com/v1/chat/completions")
        .bearer_auth(key)
        .json(&body)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(AuralixError::User(format!(
            "advisor returned {}",
            resp.status()
        )));
    }
    let json: serde_json::Value = resp.json().await?;
    let text = json
        .pointer("/choices/0/message/content")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vps::models::Vps;

    fn vps(name: &str, status: &str) -> Vps {
        let mut v = crate::vps::models::Vps {
            id: "vps-x".into(),
            name: name.into(),
            owner_id: 1,
            guild_id: None,
            node: "local".into(),
            runtime: "mock".into(),
            image: "img".into(),
            os: "ubuntu".into(),
            status: status.into(),
            cpu: 2,
            memory_mb: 2048,
            disk_gb: 20,
            ip: None,
            port: None,
            meta: "{}".into(),
            created_at: 0,
            updated_at: 0,
            expires_at: None,
            suspended: false,
            source: "free".into(),
            cpu_pct: 0.0,
            mem_pct: 0.0,
            disk_pct: 0.0,
        };
        v.status = status.into();
        v
    }

    fn metrics(cpu: f64, mem: f64, disk: f64, uptime: i64) -> VmMetrics {
        VmMetrics {
            cpu_pct: cpu,
            mem_pct: mem,
            disk_pct: disk,
            net_in_kbps: 0.0,
            net_out_kbps: 0.0,
            uptime_s: uptime,
        }
    }

    #[test]
    fn rules_fire_correctly() {
        let v = vps("hot-1", "running");
        let f = diagnose(&v, &metrics(96.0, 95.0, 95.0, 3600));
        let rules: Vec<&str> = f.iter().map(|x| x.rule.as_str()).collect();
        assert!(rules.contains(&"cpu-saturated"));
        assert!(rules.contains(&"mem-critical"));
        assert!(rules.contains(&"disk-full"));
    }

    #[test]
    fn calm_vps_no_findings() {
        let v = vps("calm-1", "running");
        assert!(diagnose(&v, &metrics(10.0, 20.0, 30.0, 86_400)).is_empty());
    }

    #[test]
    fn stopped_vps_auto_heals() {
        let v = vps("down-1", "stopped");
        let f = diagnose(&v, &metrics(0.0, 0.0, 0.0, 0));
        assert!(f.iter().any(|x| x.rule == "stopped" && auto_healable(x)));
        let v2 = vps("sus-1", "running");
        let f2 = diagnose(&v2, &metrics(50.0, 50.0, 50.0, 10));
        assert!(f2.iter().any(|x| x.rule == "flapping"));
    }
}
