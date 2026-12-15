//! Node registry: local and remote nodes, health checks and automatic
//! placement on the healthiest node.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::errors::{AuralixError, Result};
use crate::security::secrets;

/// A managed node.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct Node {
    /// Node name.
    pub name: String,
    /// local | remote.
    pub kind: String,
    /// Runtime flavor on this node.
    pub runtime: String,
    /// Agent URL for remote nodes.
    pub url: Option<String>,
    /// API key (never serialized to cards).
    pub api_key: Option<String>,
    /// Enabled flag.
    pub enabled: i64,
    /// Slot capacity.
    pub capacity: i64,
    /// Comma-separated tags.
    pub tags: String,
    /// Placement weight.
    pub weight: i64,
    /// Last known status.
    pub status: String,
    /// Last successful probe ts.
    pub last_seen: i64,
    /// Created ts.
    pub created_at: i64,
}

/// Health snapshot for one node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHealth {
    /// Node name.
    pub name: String,
    /// online | unreachable | disabled.
    pub status: String,
    /// Used slots.
    pub used: u32,
    /// Capacity.
    pub capacity: u32,
    /// Average CPU across the node's VPS (0 when unknown).
    pub cpu_avg: f64,
    /// Average memory across the node's VPS.
    pub mem_avg: f64,
    /// Response time ms (remote agents only).
    pub latency_ms: Option<u64>,
}

/// Add a node (owner only). API key is stored as-is; callers redact.
pub async fn add(
    pool: &SqlitePool,
    name: &str,
    kind: &str,
    runtime: &str,
    url: Option<&str>,
    api_key: Option<&str>,
    capacity: u32,
) -> Result<Node> {
    if name.len() < 2 || name.len() > 32 {
        return Err(AuralixError::validation("node name must be 2-32 chars"));
    }
    if kind != "local" && kind != "remote" {
        return Err(AuralixError::validation(
            "node kind must be local or remote",
        ));
    }
    if kind == "remote" {
        match url {
            Some(u) => {
                crate::security::validation::validate_https_url(u)?;
            }
            None => {
                return Err(AuralixError::validation(
                    "remote nodes need an https agent url",
                ))
            }
        }
    }
    if let Some(key) = api_key {
        if key.len() < 16 {
            return Err(AuralixError::validation(
                "api key must be at least 16 characters",
            ));
        }
    }
    let now = Utc::now().timestamp();
    sqlx::query(
        "INSERT OR REPLACE INTO nodes (name, kind, runtime, url, api_key, enabled, capacity, tags, weight, status, last_seen, created_at)
         VALUES (?, ?, ?, ?, ?, 1, ?, '', 1, 'unknown', 0, ?)",
    )
    .bind(name)
    .bind(kind)
    .bind(runtime)
    .bind(url)
    .bind(api_key)
    .bind(capacity as i64)
    .bind(now)
    .execute(pool)
    .await?;
    get(pool, name)
        .await?
        .ok_or_else(|| AuralixError::runtime("node row disappeared"))
}

/// Fetch a node.
pub async fn get(pool: &SqlitePool, name: &str) -> Result<Option<Node>> {
    let node = sqlx::query_as::<_, Node>("SELECT * FROM nodes WHERE name = ?")
        .bind(name)
        .fetch_optional(pool)
        .await?;
    Ok(node)
}

/// All enabled nodes.
pub async fn list(pool: &SqlitePool) -> Result<Vec<Node>> {
    let nodes = sqlx::query_as::<_, Node>("SELECT * FROM nodes WHERE enabled = 1 ORDER BY name")
        .fetch_all(pool)
        .await?;
    Ok(nodes)
}

/// Set node capacity (slot management).
pub async fn set_capacity(pool: &SqlitePool, name: &str, capacity: u32) -> Result<()> {
    let res = sqlx::query("UPDATE nodes SET capacity = ? WHERE name = ?")
        .bind(capacity as i64)
        .bind(name)
        .execute(pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AuralixError::not_found(format!("no node '{name}'")));
    }
    Ok(())
}

/// Used slots for a node (active VPS rows).
pub async fn used_slots(pool: &SqlitePool, node: &str) -> Result<u32> {
    let (n,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM vps WHERE node = ? AND status != 'deleted'")
            .bind(node)
            .fetch_one(pool)
            .await?;
    Ok(n as u32)
}

/// Probe a node: local nodes ping the runtime; remote nodes call the agent
/// health endpoint with the API key (constant-time verified server-side).
pub async fn probe(node: &Node, local_ok: bool) -> NodeHealth {
    let used = 0;
    match node.kind.as_str() {
        "local" => {
            let status = if local_ok { "online" } else { "unreachable" };
            NodeHealth {
                name: node.name.clone(),
                status: status.into(),
                used,
                capacity: node.capacity as u32,
                cpu_avg: 0.0,
                mem_avg: 0.0,
                latency_ms: None,
            }
        }
        _ => {
            let url = node.url.clone().unwrap_or_default();
            let started = std::time::Instant::now();
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build();
            let resp = match client {
                Ok(c) => c
                    .get(format!("{url}/v1/health"))
                    .header(
                        "authorization",
                        format!("Bearer {}", node.api_key.as_deref().unwrap_or_default()),
                    )
                    .send()
                    .await
                    .map(|r| r.status().is_success()),
                Err(_) => Ok(false),
            };
            let latency = started.elapsed().as_millis() as u64;
            match resp {
                Ok(true) => NodeHealth {
                    name: node.name.clone(),
                    status: "online".into(),
                    used,
                    capacity: node.capacity as u32,
                    cpu_avg: 0.0,
                    mem_avg: 0.0,
                    latency_ms: Some(latency),
                },
                _ => NodeHealth {
                    name: node.name.clone(),
                    status: "unreachable".into(),
                    used,
                    capacity: node.capacity as u32,
                    cpu_avg: 0.0,
                    mem_avg: 0.0,
                    latency_ms: Some(latency),
                },
            }
        }
    }
}

/// Health for all nodes.
pub async fn health_all(pool: &SqlitePool, local_ok: bool) -> Result<Vec<NodeHealth>> {
    let mut out = Vec::new();
    for node in list(pool).await? {
        let mut h = probe(&node, local_ok).await;
        h.used = used_slots(pool, &node.name).await?;
        // Mark probe time.
        let _ = sqlx::query("UPDATE nodes SET status = ?, last_seen = ? WHERE name = ?")
            .bind(&h.status)
            .bind(Utc::now().timestamp())
            .bind(&node.name)
            .execute(pool)
            .await;
        out.push(h);
    }
    Ok(out)
}

/// Pick the healthiest node with free capacity. Score = free slots, then
/// lowest CPU average; ties broken by configured weight.
pub async fn best_node(pool: &SqlitePool, local_ok: bool) -> Result<Option<String>> {
    let healths = health_all(pool, local_ok).await?;
    let mut scored: Vec<(i64, f64, String)> = healths
        .iter()
        .filter(|h| h.status == "online" && h.used < h.capacity)
        .map(|h| {
            let free = h.capacity.saturating_sub(h.used);
            let score = free as i64 * 100 - (h.cpu_avg as i64) + 1;
            (score, -(h.latency_ms.unwrap_or(0) as f64), h.name.clone())
        })
        .collect();
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
    });
    Ok(scored.first().map(|(_, _, name)| name.clone()))
}

/// Recent events for a node from the audit log.
pub async fn events(pool: &SqlitePool, node: &str, limit: i64) -> Result<Vec<(String, i64)>> {
    let rows = sqlx::query_as::<_, (Option<String>, String, i64)>(
        "SELECT target, action || COALESCE(' ' || detail, ''), created_at
         FROM audit_log WHERE target = ? ORDER BY id DESC LIMIT ?",
    )
    .bind(node)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(_, text, ts)| (text, ts)).collect())
}

/// Generate a node agent API key (shown once, stored for the node).
pub fn generate_api_key() -> Result<String> {
    secrets::generate_token(40)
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
    async fn add_and_list() {
        let p = pool().await;
        let n = add(
            &p,
            "node-2",
            "remote",
            "lxd",
            Some("https://node2.example.invalid"),
            Some("key-1234567890abcdef"),
            10,
        )
        .await
        .unwrap();
        assert_eq!(n.kind, "remote");
        assert_eq!(n.capacity, 10);
        let all = list(&p).await.unwrap();
        assert_eq!(all.len(), 1);
        assert!(get(&p, "node-2").await.unwrap().is_some());
        assert!(get(&p, "ghost").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn validation_rejects() {
        let p = pool().await;
        assert!(add(&p, "", "local", "mock", None, None, 5).await.is_err());
        assert!(add(&p, "n2", "cloud", "mock", None, None, 5).await.is_err());
        assert!(add(
            &p,
            "n2",
            "remote",
            "mock",
            Some("http://insecure.example.invalid"),
            None,
            5
        )
        .await
        .is_err());
        assert!(add(&p, "n2", "remote", "mock", None, None, 5)
            .await
            .is_err());
        assert!(add(
            &p,
            "n2",
            "remote",
            "mock",
            Some("https://ok.example.invalid"),
            Some("short"),
            5
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn capacity_and_slots() {
        let p = pool().await;
        add(&p, "local", "local", "mock", None, None, 5)
            .await
            .unwrap();
        set_capacity(&p, "local", 12).await.unwrap();
        assert_eq!(get(&p, "local").await.unwrap().unwrap().capacity, 12);
        assert!(set_capacity(&p, "ghost", 3).await.is_err());
        assert_eq!(used_slots(&p, "local").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn health_and_placement() {
        let p = pool().await;
        add(&p, "local", "local", "mock", None, None, 5)
            .await
            .unwrap();
        let hs = health_all(&p, true).await.unwrap();
        assert_eq!(hs.len(), 1);
        assert_eq!(hs[0].status, "online");
        assert_eq!(hs[0].used, 0);
        let best = best_node(&p, true).await.unwrap();
        assert_eq!(best.as_deref(), Some("local"));
        // Unreachable local means no placement.
        let best2 = best_node(&p, false).await.unwrap();
        assert!(best2.is_none());
    }

    #[test]
    fn api_key_shape() {
        let k = generate_api_key().unwrap();
        assert_eq!(k.len(), 40);
        assert!(k.chars().all(|c| c.is_ascii_alphanumeric()));
    }
}
