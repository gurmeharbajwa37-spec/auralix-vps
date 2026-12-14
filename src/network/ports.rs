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
