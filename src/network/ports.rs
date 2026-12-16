//! Port forwarding management with validation and DB persistence.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use sqlx::SqlitePool;

use crate::config::RuntimeKind;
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

/// An in-process host TCP forwarder for one host port. Used as a fallback
/// when the runtime API is unavailable: it copies bytes directly between a
/// host listener and the guest's address without touching the runtime
/// database.
struct HostForward {
    owner: String,
    target: Arc<RwLock<SocketAddr>>,
    handle: tokio::task::JoinHandle<()>,
}

fn host_forwards() -> &'static Mutex<HashMap<u16, HostForward>> {
    static HOST_FORWARDS: OnceLock<Mutex<HashMap<u16, HostForward>>> = OnceLock::new();
    HOST_FORWARDS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_forwards() -> std::sync::MutexGuard<'static, HashMap<u16, HostForward>> {
    match host_forwards().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn synthetic_map(host_port: u16, guest_port: u16) -> crate::runtime::PortMap {
    crate::runtime::PortMap {
        host_port,
        guest_port,
        protocol: "tcp".to_string(),
        device: format!("auralix-{host_port}-tcp"),
    }
}

async fn resolve_guest(host: &str, guest_port: u16) -> Option<SocketAddr> {
    let host = host.trim().trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::new(ip, guest_port));
    }
    let addrs = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((host, guest_port)),
    )
    .await
    .ok()?
    .ok()?;
    addrs.into_iter().next()
}

/// Ensure `host_port` accepts TCP connections and relays them to `target`.
/// Reuses an existing forwarder owned by the same VPS/guest-port pair.
async fn ensure_host_forward(
    owner: &str,
    host_port: u16,
    target: SocketAddr,
) -> std::io::Result<()> {
    {
        let mut map = lock_forwards();
        if let Some(existing) = map.get(&host_port) {
            if !existing.handle.is_finished() {
                if existing.owner != owner {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AddrInUse,
                        "port already owned by another forwarder",
                    ));
                }
                match existing.target.write() {
                    Ok(mut guard) => *guard = target,
                    Err(poisoned) => *poisoned.into_inner() = target,
                }
                return Ok(());
            }
            map.remove(&host_port);
        }
    }
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", host_port)).await?;
    let shared = Arc::new(RwLock::new(target));
    let task_target = Arc::clone(&shared);
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut inbound, _peer)) => {
                    let target = match task_target.read() {
                        Ok(guard) => *guard,
                        Err(poisoned) => *poisoned.into_inner(),
                    };
                    tokio::spawn(async move {
                        let Ok(Ok(mut outbound)) = tokio::time::timeout(
                            Duration::from_secs(5),
                            tokio::net::TcpStream::connect(target),
                        )
                        .await
                        else {
                            return;
                        };
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    });
                }
                Err(e) => {
                    tracing::warn!(
                        target: "network",
                        "host forward accept error on {host_port}: {e}"
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });
    let mut map = lock_forwards();
    if let Some(old) = map.insert(
        host_port,
        HostForward {
            owner: owner.to_string(),
            target: shared,
            handle,
        },
    ) {
        old.handle.abort();
    }
    Ok(())
}

/// Stop and forget an in-process host forwarder (never touches runtime devices).
pub fn stop_host_forward(host_port: u16) {
    let mut map = lock_forwards();
    if let Some(existing) = map.remove(&host_port) {
        existing.handle.abort();
    }
}

async fn forward_on_free_port(owner: &str, target: SocketAddr) -> Result<u16> {
    for candidate in 20000u16..60000 {
        if let Ok(()) = ensure_host_forward(owner, candidate, target).await {
            return Ok(candidate);
        }
    }
    Err(AuralixError::runtime(
        "could not allocate a local host port for the tunnel forward",
    ))
}

/// Ensure a host→guest TCP forward exists for tunnel use (e.g. Termius SSH:
/// a free high host port mapped to guest port 22, which same-number user
/// port forwarding cannot reach). The chosen host port is remembered in
/// keyvals so later tunnel starts reuse the same forward.
///
/// When `guest_host` is known this prefers an in-process host TCP forwarder
/// (reusing an already-listening remembered port), so tunnel/SSH access keeps
/// working even when the runtime's database is transiently unavailable.
pub async fn ensure_tunnel_forward(
    pool: &SqlitePool,
    runtime: &dyn VmRuntime,
    vps_id: &str,
    instance_name: &str,
    guest_host: Option<&str>,
    guest_port: u16,
) -> Result<crate::runtime::PortMap> {
    let key = forward_key(vps_id, guest_port);
    let owner = format!("{vps_id}:{guest_port}");
    let usable_host = runtime.kind() != RuntimeKind::Mock;
    if let Some(saved) = kv_get(pool, &key).await {
        if let Ok(host_port) = saved.trim().parse::<u16>() {
            // Fast path: something already listens on the remembered host
            // port (the proxy device or our forwarder) — do not wait on a
            // runtime API round trip that can stall while the host database
            // is overloaded.
            if loopback_open(host_port).await {
                return Ok(synthetic_map(host_port, guest_port));
            }
            if usable_host {
                if let Some(target) = match guest_host {
                    Some(host) => resolve_guest(host, guest_port).await,
                    None => None,
                } {
                    if ensure_host_forward(&owner, host_port, target).await.is_ok() {
                        return Ok(synthetic_map(host_port, guest_port));
                    }
                    if let Ok(port) = forward_on_free_port(&owner, target).await {
                        kv_set(pool, &key, &port.to_string()).await?;
                        return Ok(synthetic_map(port, guest_port));
                    }
                }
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
                    return Ok(synthetic_map(host_port, guest_port));
                }
            }
        }
    }
    if usable_host {
        if let Some(target) = match guest_host {
            Some(host) => resolve_guest(host, guest_port).await,
            None => None,
        } {
            match forward_on_free_port(&owner, target).await {
                Ok(port) => {
                    kv_set(pool, &key, &port.to_string()).await?;
                    return Ok(synthetic_map(port, guest_port));
                }
                Err(e) => {
                    tracing::warn!(
                        target: "network",
                        "host forward fallback failed for {instance_name}: {e}; trying runtime proxy"
                    );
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
            stop_host_forward(host_port);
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
        let map = ensure_tunnel_forward(&p, rt.as_ref(), "vps-1", "web-1", None, 22)
            .await
            .unwrap();
        assert_eq!(map.guest_port, 22);
        assert!(map.host_port >= 20000);
        // Reused on the second call.
        let again = ensure_tunnel_forward(&p, rt.as_ref(), "vps-1", "web-1", None, 22)
            .await
            .unwrap();
        assert_eq!(again.host_port, map.host_port);
        // Removal clears the runtime device and the remembered port.
        remove_tunnel_forward(&p, rt.as_ref(), "vps-1", "web-1", 22)
            .await
            .unwrap();
        assert!(rt.port_list("web-1").await.unwrap().is_empty());
        let fresh = ensure_tunnel_forward(&p, rt.as_ref(), "vps-1", "web-1", None, 22)
            .await
            .unwrap();
        assert_eq!(fresh.guest_port, 22);
    }

    #[tokio::test]
    async fn host_forward_relays_bytes_without_runtime() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Tiny echo server standing in for the guest sshd.
        let echo = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = echo.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 32];
                    if let Ok(n) = stream.read(&mut buf).await {
                        if n > 0 {
                            let _ = stream.write_all(&buf[..n]).await;
                        }
                    }
                });
            }
        });
        let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
        let probe = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let host_port = probe.local_addr().unwrap().port();
        drop(probe);

        ensure_host_forward("vps-test:22", host_port, target)
            .await
            .unwrap();
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", host_port))
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        // A different VPS cannot hijack the same port.
        assert!(ensure_host_forward("vps-other:22", host_port, target)
            .await
            .is_err());
        stop_host_forward(host_port);
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", host_port))
            .await
            .is_err());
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
