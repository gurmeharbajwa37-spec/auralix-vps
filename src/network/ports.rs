//! Port forwarding management with validation and DB persistence.

use sqlx::SqlitePool;

use crate::errors::{AuralixError, Result};
use crate::runtime::VmRuntime;
use crate::security::validation;

/// A stored port grant.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PortRow {
    /// Row id.
    pub id: i64,
    /// VPS.
    pub vps_id: String,
    /// Port number.
    pub port: i64,
    /// tcp | udp.
    pub protocol: String,
    /// User who requested it.
    pub owner_id: Option<String>,
    /// Created unix ts.
    pub created_at: i64,
}

/// Add a user port forward. Validates range and reserved list, registers the
/// proxy device in the runtime and records the grant.
pub async fn add_port(
    pool: &SqlitePool,
    runtime: &dyn VmRuntime,
    vps_id: &str,
    instance_name: &str,
    port: u16,
    protocol: &str,
    owner_id: u64,
) -> Result<crate::runtime::PortMap> {
    let port = validation::validate_port(port)?;
    let protocol = normalize_protocol(protocol)?;
    let existing = list_ports(pool, vps_id).await?;
    if existing
        .iter()
        .any(|p| p.port == port as i64 && p.protocol == protocol)
    {
        return Err(AuralixError::validation(format!(
            "port {port}/{protocol} is already open on this VPS"
        )));
    }
    let map = runtime
        .port_add(instance_name, port, port, &protocol)
        .await?;
    sqlx::query(
        "INSERT INTO ports (vps_id, port, protocol, owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(vps_id)
    .bind(port as i64)
    .bind(&protocol)
    .bind(owner_id.to_string())
    .bind(chrono::Utc::now().timestamp())
    .execute(pool)
    .await?;
    Ok(map)
}

/// Key remembering the allocated host port for a tunnel forward. The
/// `pinggy-fwd:` prefix is legacy (direct mode reuses the same forwards);
/// changing it would orphan every existing allocation and renumber users.
fn forward_key(vps_id: &str, guest_port: u16) -> String {
    format!("pinggy-fwd:{vps_id}:{guest_port}")
}

/// The host port previously allocated for a VPS guest port, if any.
/// Read-only: unlike [`ensure_tunnel_forward`] this never allocates.
pub async fn saved_forward_port(pool: &SqlitePool, vps_id: &str, guest_port: u16) -> Option<u16> {
    kv_get(pool, &forward_key(vps_id, guest_port))
        .await
        .and_then(|saved| saved.trim().parse::<u16>().ok())
}

async fn kv_get(pool: &SqlitePool, key: &str) -> Option<String> {
    let row: Option<(String,)> = sqlx::query_as("SELECT value FROM keyvals WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()?;
    row.map(|r| r.0)
}

async fn kv_set(pool: &SqlitePool, key: &str, value: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO keyvals (key, value, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(key)
    .bind(value)
    .bind(chrono::Utc::now().timestamp())
    .execute(pool)
    .await?;
    Ok(())
}

/// Ensure a host→guest TCP forward exists for tunnel use (e.g. Termius SSH:
/// a free high host port mapped to guest port 22, which same-number user
/// port forwarding cannot reach). The chosen host port is remembered in
/// keyvals so later tunnel starts reuse the same forward.
pub async fn ensure_tunnel_forward(
    pool: &SqlitePool,
    runtime: &dyn VmRuntime,
    vps_id: &str,
    instance_name: &str,
    guest_port: u16,
) -> Result<crate::runtime::PortMap> {
    let key = forward_key(vps_id, guest_port);
    if let Some(saved) = kv_get(pool, &key).await {
        if let Ok(host_port) = saved.trim().parse::<u16>() {
            // Fast path: something already listens on the remembered host
            // port (the proxy device) — do not wait on a runtime API round
            // trip that can stall while the host database is overloaded.
            if loopback_open(host_port).await {
                return Ok(crate::runtime::PortMap {
                    host_port,
                    guest_port,
                    protocol: "tcp".to_string(),
                    device: format!("auralix-{host_port}-tcp"),
                });
            }
            match runtime.port_list(instance_name).await {
                Ok(list) => {
                    if let Some(map) = list.iter().find(|m| {
                        m.host_port == host_port
                            && m.guest_port == guest_port
                            && m.protocol == "tcp"
                    }) {
                        return Ok(map.clone());
                    }
                    // Confirmed stale record: clear the device best-effort,
                    // then reallocate below.
                    let _ = runtime.port_remove(instance_name, host_port, "tcp").await;
                }
                Err(e) => {
                    // Runtime API (incus/LXD database) is temporarily
                    // unavailable. The remembered forward already exists in
                    // keyvals and its proxy device keeps running, so reuse it
                    // instead of failing access.
                    tracing::warn!(
                        target: "network",
                        "port_list unavailable for {}: {e}; reusing remembered forward port {}",
                        instance_name,
                        host_port
                    );
                    return Ok(crate::runtime::PortMap {
                        host_port,
                        guest_port,
                        protocol: "tcp".to_string(),
                        device: format!("auralix-{host_port}-tcp"),
                    });
                }
            }
        }
    }
    // Adopt an existing host→guest tcp forward even if its key was never
    // stored (e.g. allocated before persistence was added) instead of
    // leaking another host port every time.
    let list = runtime.port_list(instance_name).await?;
    if let Some(map) = list.into_iter().find(|m| {
        m.guest_port == guest_port && m.protocol == "tcp" && m.device.starts_with("auralix-")
    }) {
        kv_set(pool, &key, &map.host_port.to_string()).await?;
        return Ok(map);
    }
    let mut last_error = String::new();
    for candidate in 20000u16..60000 {
        let Ok(_listener) = std::net::TcpListener::bind(("0.0.0.0", candidate)) else {
            continue;
        };
        match runtime
            .port_add(instance_name, candidate, guest_port, "tcp")
            .await
        {
            Ok(map) => {
                kv_set(pool, &key, &candidate.to_string()).await?;
                return Ok(map);
            }
            Err(e) => last_error = e.to_string(),
        }
    }
    Err(AuralixError::runtime(format!(
        "could not allocate a host port for guest port {guest_port}: {last_error}"
    )))
}

/// Whether a local TCP listener accepts connections on `host_port`.
async fn loopback_open(host_port: u16) -> bool {
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(400),
            tokio::net::TcpStream::connect(("127.0.0.1", host_port)),
        )
        .await,
        Ok(Ok(_))
    )
}

/// Remove the tunnel forward previously created for a guest port.
pub async fn remove_tunnel_forward(
    pool: &SqlitePool,
    runtime: &dyn VmRuntime,
    vps_id: &str,
    instance_name: &str,
    guest_port: u16,
) -> Result<()> {
    let key = forward_key(vps_id, guest_port);
    if let Some(saved) = kv_get(pool, &key).await {
        if let Ok(host_port) = saved.trim().parse::<u16>() {
            let _ = runtime.port_remove(instance_name, host_port, "tcp").await;
        }
    }
    sqlx::query("DELETE FROM keyvals WHERE key = ?")
        .bind(&key)
        .execute(pool)
        .await?;
    Ok(())
}

/// Remove a port forward (runtime device + DB row).
pub async fn remove_port(
    pool: &SqlitePool,
    runtime: &dyn VmRuntime,
    vps_id: &str,
    instance_name: &str,
    port: u16,
    protocol: &str,
) -> Result<()> {
    let protocol = normalize_protocol(protocol)?;
    runtime.port_remove(instance_name, port, &protocol).await?;
    sqlx::query("DELETE FROM ports WHERE vps_id = ? AND port = ? AND protocol = ?")
        .bind(vps_id)
        .bind(port as i64)
        .bind(&protocol)
        .execute(pool)
        .await?;
    Ok(())
}

/// List stored port grants for a VPS.
pub async fn list_ports(pool: &SqlitePool, vps_id: &str) -> Result<Vec<PortRow>> {
    let rows = sqlx::query_as::<_, PortRow>(
        "SELECT id, vps_id, port, protocol, owner_id, created_at FROM ports WHERE vps_id = ? ORDER BY port",
    )
    .bind(vps_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Revoke all ports of a user on a VPS. Returns count removed.
pub async fn revoke_user_ports(pool: &SqlitePool, vps_id: &str, owner_id: u64) -> Result<u64> {
    let res = sqlx::query("DELETE FROM ports WHERE vps_id = ? AND owner_id = ?")
        .bind(vps_id)
        .bind(owner_id.to_string())
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

/// Total open ports fleet-wide.
pub async fn count_all(pool: &SqlitePool) -> Result<u64> {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM ports")
        .fetch_one(pool)
        .await?;
    Ok(n as u64)
}

/// Normalize tcp/udp protocol strings.
pub fn normalize_protocol(protocol: &str) -> Result<String> {
    match protocol.to_ascii_lowercase().as_str() {
        "tcp" | "" => Ok("tcp".into()),
        "udp" => Ok("udp".into()),
        other => Err(AuralixError::validation(format!(
            "protocol must be tcp or udp, got '{other}'"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::mock::MockRuntime;
    use std::sync::Arc;

    async fn pool() -> SqlitePool {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        db.pool().clone()
    }

    fn runtime() -> Arc<MockRuntime> {
        Arc::new(MockRuntime::new())
    }

    async fn make_instance(rt: &MockRuntime) {
        rt.create(&crate::runtime::VmSpec {
            name: "web-1".into(),
            image: "i".into(),
            os: "ubuntu".into(),
            cpu: 1,
            memory_mb: 512,
            disk_gb: 10,
            kvm: false,
            node: "local".into(),
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn add_and_list() {
        let p = pool().await;
        let rt = runtime();
        make_instance(&rt).await;
        let map = add_port(&p, rt.as_ref(), "vps-1", "web-1", 8091, "tcp", 5)
            .await
            .unwrap();
        assert_eq!(map.host_port, 8091);
        let ports = list_ports(&p, "vps-1").await.unwrap();
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].port, 8091);
        // Duplicate refused.
        assert!(add_port(&p, rt.as_ref(), "vps-1", "web-1", 8091, "tcp", 5)
            .await
            .is_err());
        // Reserved port refused.
        assert!(add_port(&p, rt.as_ref(), "vps-1", "web-1", 8080, "tcp", 5)
            .await
            .is_err());
        remove_port(&p, rt.as_ref(), "vps-1", "web-1", 8091, "tcp")
            .await
            .unwrap();
        assert!(list_ports(&p, "vps-1").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn tunnel_forward_allocates_and_reuses() {
        let p = pool().await;
        let rt = runtime();
        make_instance(&rt).await;
        let map = ensure_tunnel_forward(&p, rt.as_ref(), "vps-1", "web-1", 22)
            .await
            .unwrap();
        assert_eq!(map.guest_port, 22);
        assert!(map.host_port >= 20000);
        // Reused on the second call.
        let again = ensure_tunnel_forward(&p, rt.as_ref(), "vps-1", "web-1", 22)
            .await
            .unwrap();
        assert_eq!(again.host_port, map.host_port);
        // Removal clears the runtime device and the remembered port.
        remove_tunnel_forward(&p, rt.as_ref(), "vps-1", "web-1", 22)
            .await
            .unwrap();
        assert!(rt.port_list("web-1").await.unwrap().is_empty());
        let fresh = ensure_tunnel_forward(&p, rt.as_ref(), "vps-1", "web-1", 22)
            .await
            .unwrap();
        assert_eq!(fresh.guest_port, 22);
    }

    #[test]
    fn protocol_normalization() {
        assert_eq!(normalize_protocol("TCP").unwrap(), "tcp");
        assert_eq!(normalize_protocol("").unwrap(), "tcp");
        assert!(normalize_protocol("icmp").is_err());
    }

    #[tokio::test]
    async fn revoke_user_ports_works() {
        let p = pool().await;
        let rt = runtime();
        make_instance(&rt).await;
        add_port(&p, rt.as_ref(), "vps-1", "web-1", 8081, "tcp", 5)
            .await
            .unwrap();
        add_port(&p, rt.as_ref(), "vps-1", "web-1", 8082, "tcp", 5)
            .await
            .unwrap();
        add_port(&p, rt.as_ref(), "vps-1", "web-1", 8083, "tcp", 6)
            .await
            .unwrap();
        assert_eq!(revoke_user_ports(&p, "vps-1", 5).await.unwrap(), 2);
        assert_eq!(list_ports(&p, "vps-1").await.unwrap().len(), 1);
    }
}
