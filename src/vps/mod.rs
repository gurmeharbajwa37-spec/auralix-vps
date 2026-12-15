//! VPS orchestration: coordinates the runtime, database and quotas.
//!
//! Business logic lives here (not in command handlers) so it is testable.

pub mod createflow;
pub mod expiry;
pub mod health;
pub mod jobs;
pub mod models;
pub mod osimages;
pub mod quota;
pub mod repo;

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;

use crate::config::Config;
use crate::db::Db;
use crate::errors::{AuralixError, Result};
use crate::runtime::{RuntimeInstance, RuntimeRegistry, VmSpec};
use crate::security::validation;

use models::Vps;

/// Progress callback invoked with (stage, percent).
pub type ProgressFn = Arc<dyn Fn(&str, f64) + Send + Sync>;

/// No-op progress callback.
pub fn noop_progress() -> ProgressFn {
    Arc::new(|_, _| {})
}

/// Create a VPS end-to-end on the local node: quota check, DB row, runtime
/// create, address wait.
#[allow(clippy::too_many_arguments)]
pub async fn create_vps(
    cfg: &Config,
    db: &Db,
    runtimes: &RuntimeRegistry,
    owner_id: u64,
    guild_id: Option<u64>,
    name: &str,
    image: &str,
    os_key: &str,
    cpu: u32,
    memory_mb: u32,
    disk_gb: u32,
    kvm: bool,
    source: &str,
    progress: ProgressFn,
) -> Result<Vps> {
    create_vps_on(
        cfg, db, runtimes, "local", owner_id, guild_id, name, image, os_key, cpu, memory_mb,
        disk_gb, kvm, source, progress,
    )
    .await
}

/// Create a VPS end-to-end on a named node. Placement falls back to the local
/// runtime when the node has no dedicated backend registered.
#[allow(clippy::too_many_arguments)]
pub async fn create_vps_on(
    cfg: &Config,
    db: &Db,
    runtimes: &RuntimeRegistry,
    node: &str,
    owner_id: u64,
    guild_id: Option<u64>,
    name: &str,
    image: &str,
    os_key: &str,
    cpu: u32,
    memory_mb: u32,
    disk_gb: u32,
    kvm: bool,
    source: &str,
    progress: ProgressFn,
) -> Result<Vps> {
    let name = validation::validate_vps_name(name)?;
    validation::validate_resources(
        cpu,
        memory_mb,
        disk_gb,
        cfg.max_cpu,
        cfg.max_memory_mb,
        cfg.max_disk_gb,
    )?;

    // Refuse names that collide with existing rows.
    if repo::get(db.pool(), &name).await?.is_some() {
        return Err(AuralixError::validation(format!(
            "a VPS named '{name}' already exists"
        )));
    }

    let runtime = runtimes.for_node(node)?;
    let vps = repo::draft(
        name,
        owner_id,
        node,
        runtime.kind().as_str(),
        image,
        os_key,
        cpu,
        memory_mb,
        disk_gb,
        source,
        Some(expiry::compute_expiry(Utc::now(), cfg.expire_default_days)),
    );
    repo::insert(db.pool(), &vps).await?;

    progress("Queued \u{2014} waiting to start", 10.0);
    progress("Preparing your instance", 25.0);

    let spec = VmSpec {
        name: vps.name.clone(),
        image: image.to_string(),
        os: os_key.to_string(),
        cpu,
        memory_mb,
        disk_gb,
        kvm,
        node: node.to_string(),
    };

    let created = match runtime.create(&spec).await {
        Ok(created) => created,
        Err(e) => {
            progress("Failed \u{2014} rolling back", 100.0);
            // Roll back the draft row: the instance does not exist, and
            // leaving the row behind would squat the name in `creating`
            // state forever.
            let _ = repo::purge(db.pool(), &vps.id).await;
            // Best effort: remove any partially created instance.
            let _ = runtime.delete(&vps.name).await;
            return Err(e);
        }
    };
    progress(
        "Creating your instance \u{2014} downloading the OS image (the slow part)",
        60.0,
    );

    let ip = runtime
        .wait_ip(&vps.name, Duration::from_secs(45))
        .await
        .ok();
    progress(
        "Configuring resources and waiting for the network address",
        80.0,
    );

    repo::set_status(db.pool(), &vps.id, "running").await?;
    if let Some(ip) = &ip {
        repo::set_address(db.pool(), &vps.id, ip, None).await?;
    }
    progress("Created \u{2014} finishing access setup", 100.0);

    let mut vps = vps;
    vps.status = "running".into();
    vps.ip = ip.or(created.ip);
    tracing::info!(target: "vps", "created {} ({}) for user {}", vps.name, vps.id, owner_id);
    let _ = guild_id;
    Ok(vps)
}

/// Fetch a VPS enforcing ownership (admins bypass).
pub async fn get_owned_or_admin(
    db: &Db,
    name_or_id: &str,
    actor: &crate::security::rbac::Actor,
) -> Result<Vps> {
    let vps = repo::get(db.pool(), name_or_id)
        .await?
        .ok_or_else(|| AuralixError::not_found(format!("no VPS named '{name_or_id}'")))?;
    let is_whitelisted = crate::access::is_whitelisted(db.pool(), &vps.id, actor.user_id).await?;
    if !actor.can_manage_vps(vps.owner_id, is_whitelisted) {
        return Err(AuralixError::permission(format!(
            "'{}' belongs to another user",
            vps.name
        )));
    }
    Ok(vps)
}

/// Generic lifecycle action against the runtime with DB sync.
pub async fn lifecycle(
    db: &Db,
    runtimes: &RuntimeRegistry,
    vps: &Vps,
    action: LifecycleAction,
) -> Result<Vps> {
    let runtime = runtimes.for_node(&vps.node)?;
    match action {
        LifecycleAction::Start => {
            runtime.start(&vps.name).await?;
            repo::set_status(db.pool(), &vps.id, "running").await?;
        }
        LifecycleAction::Stop { force } => {
            runtime.stop(&vps.name, force).await?;
            repo::set_status(db.pool(), &vps.id, "stopped").await?;
        }
        LifecycleAction::Restart => {
            runtime.restart(&vps.name).await?;
            repo::set_status(db.pool(), &vps.id, "running").await?;
        }
        LifecycleAction::Suspend => {
            runtime.suspend(&vps.name).await?;
            repo::set_status(db.pool(), &vps.id, "suspended").await?;
            repo::set_suspended(db.pool(), &vps.id, true).await?;
        }
        LifecycleAction::Unsuspend => {
            runtime.unsuspend(&vps.name).await?;
            repo::set_status(db.pool(), &vps.id, "running").await?;
            repo::set_suspended(db.pool(), &vps.id, false).await?;
        }
    }
    repo::get(db.pool(), &vps.id)
        .await?
        .ok_or_else(|| AuralixError::runtime("VPS row disappeared mid-operation"))
}

/// Lifecycle operations.
#[derive(Debug, Clone, Copy)]
pub enum LifecycleAction {
    /// Power on.
    Start,
    /// Power off.
    Stop {
        /// Force stop.
        force: bool,
    },
    /// Restart.
    Restart,
    /// Suspend.
    Suspend,
    /// Resume.
    Unsuspend,
}

/// Resize a VPS.
pub async fn resize(
    cfg: &Config,
    db: &Db,
    runtimes: &RuntimeRegistry,
    vps: &Vps,
    cpu: u32,
    memory_mb: u32,
    disk_gb: u32,
) -> Result<Vps> {
    validation::validate_resources(
        cpu,
        memory_mb,
        disk_gb,
        cfg.max_cpu,
        cfg.max_memory_mb,
        cfg.max_disk_gb,
    )?;
    let runtime = runtimes.for_node(&vps.node)?;
    runtime.resize(&vps.name, cpu, memory_mb, disk_gb).await?;
    repo::set_resources(db.pool(), &vps.id, cpu, memory_mb, disk_gb).await?;
    repo::get(db.pool(), &vps.id)
        .await?
        .ok_or_else(|| AuralixError::runtime("VPS row disappeared mid-operation"))
}

/// Delete a VPS permanently (runtime first, then DB).
pub async fn delete(db: &Db, runtimes: &RuntimeRegistry, vps: &Vps) -> Result<()> {
    let runtime = runtimes.for_node(&vps.node)?;
    match runtime.delete(&vps.name).await {
        Ok(()) => {}
        // The instance may already be gone from the runtime (manual removal,
        // mock runtime reset); the DB row should still be retired.
        Err(AuralixError::NotFound(_)) => {}
        Err(e) => return Err(e),
    }
    repo::mark_deleted(db.pool(), &vps.id).await?;
    Ok(())
}

/// Reinstall a VPS in place: destroy the instance and create a fresh one from
/// its OS image with the same name, owner, node and resources. The root
/// password is rotated for the fresh guest. Returns the updated row.
pub async fn reinstall(
    db: &Db,
    runtimes: &RuntimeRegistry,
    redactor: &crate::security::redaction::Redactor,
    vps: &Vps,
    os_key: &str,
) -> Result<Vps> {
    let image = osimages::resolve(Some(os_key))?;
    let runtime = runtimes.for_node(&vps.node)?;
    let current_kvm = match runtime.info(&vps.name).await {
        Ok(inst) => inst.kvm,
        Err(_) => false,
    };
    if image.kvm && !current_kvm {
        return Err(AuralixError::validation(format!(
            "{} requires a KVM virtual machine; this instance is a container",
            image.label
        )));
    }
    let kvm = current_kvm || image.kvm;

    // Remove the old instance; a missing instance is fine on reinstall.
    if let Err(e) = runtime.delete(&vps.name).await {
        if !matches!(e, AuralixError::NotFound(_)) {
            return Err(e);
        }
    }

    let spec = VmSpec {
        name: vps.name.clone(),
        image: image.image.clone(),
        os: image.key.clone(),
        cpu: vps.cpu,
        memory_mb: vps.memory_mb,
        disk_gb: vps.disk_gb,
        kvm,
        node: vps.node.clone(),
    };
    let created = runtime.create(&spec).await?;
    if created.status != "running" {
        let _ = runtime.start(&vps.name).await;
    }
    let ip = runtime
        .wait_ip(&vps.name, Duration::from_secs(45))
        .await
        .ok()
        .or(created.ip);
    if let Some(ip) = &ip {
        repo::set_address(db.pool(), &vps.id, ip, None).await?;
    }
    repo::set_status(db.pool(), &vps.id, "running").await?;
    repo::set_os(db.pool(), &vps.id, &image.key, &image.image).await?;

    // Fresh credentials for the fresh guest; the stored password is rotated so
    // stale credentials never survive a reinstall.
    let password =
        crate::access::password::rotate_password(db.pool(), redactor, &vps.id, "root").await?;
    let _ = runtime.set_password(&vps.name, "root", &password).await;

    // Re-create port forwarding devices recorded in the database.
    if let Ok(ports) = crate::network::ports::list_ports(db.pool(), &vps.id).await {
        for p in ports {
            if let Ok(port) = u16::try_from(p.port) {
                let _ = runtime.port_add(&vps.name, port, port, &p.protocol).await;
            }
        }
    }
    // Snapshots belonged to the discarded instance.
    let _ = sqlx::query("DELETE FROM snapshots WHERE vps_id = ?")
        .bind(&vps.id)
        .execute(db.pool())
        .await;
    tracing::info!(target: "vps", "reinstalled {} ({})", vps.name, vps.id);
    repo::get(db.pool(), &vps.id)
        .await?
        .ok_or_else(|| AuralixError::runtime("VPS row disappeared mid-reinstall"))
}

/// Clone a VPS to a new name.
pub async fn clone(
    db: &Db,
    runtimes: &RuntimeRegistry,
    vps: &Vps,
    new_name: &str,
    owner_id: u64,
) -> Result<Vps> {
    let new_name = validation::validate_vps_name(new_name)?;
    if repo::get(db.pool(), &new_name).await?.is_some() {
        return Err(AuralixError::validation(format!(
            "a VPS named '{new_name}' already exists"
        )));
    }
    let runtime = runtimes.for_node(&vps.node)?;
    runtime.clone_vm(&vps.name, &new_name).await?;
    let clone_row = repo::draft(
        new_name.clone(),
        owner_id,
        &vps.node,
        &vps.runtime,
        &vps.image,
        &vps.os,
        vps.cpu,
        vps.memory_mb,
        vps.disk_gb,
        &vps.source,
        vps.expires_at,
    );
    repo::insert(db.pool(), &clone_row).await?;
    if let Ok(inst) = runtime.info(&new_name).await {
        if let Some(ip) = inst.ip {
            repo::set_address(db.pool(), &clone_row.id, &ip, None).await?;
        }
    }
    repo::get(db.pool(), &clone_row.id)
        .await?
        .ok_or_else(|| AuralixError::runtime("clone row disappeared"))
}

/// Record a snapshot and create it in the runtime.
pub async fn snapshot_create(
    db: &Db,
    runtimes: &RuntimeRegistry,
    vps: &Vps,
    snap: &str,
) -> Result<String> {
    let snap = validation::validate_vps_name(snap)
        .map_err(|_| AuralixError::validation("snapshot name must be 3-32 chars, a-z 0-9 dash"))?;
    let runtime = runtimes.for_node(&vps.node)?;
    runtime.snapshot_create(&vps.name, &snap).await?;
    sqlx::query("INSERT INTO snapshots (vps_id, name, kind, size_mb, created_at) VALUES (?, ?, 'snapshot', 0, ?)")
        .bind(&vps.id)
        .bind(&snap)
        .bind(Utc::now().timestamp())
        .execute(db.pool())
        .await?;
    Ok(snap)
}

/// List snapshots from the runtime.
pub async fn snapshot_list(
    _db: &Db,
    runtimes: &RuntimeRegistry,
    vps: &Vps,
) -> Result<Vec<crate::runtime::SnapshotInfo>> {
    let runtime = runtimes.for_node(&vps.node)?;
    runtime.snapshot_list(&vps.name).await
}

/// Delete a snapshot in the runtime and DB.
pub async fn snapshot_delete(
    db: &Db,
    runtimes: &RuntimeRegistry,
    vps: &Vps,
    snap: &str,
) -> Result<()> {
    let runtime = runtimes.for_node(&vps.node)?;
    runtime.snapshot_delete(&vps.name, snap).await?;
    sqlx::query("DELETE FROM snapshots WHERE vps_id = ? AND name = ?")
        .bind(&vps.id)
        .bind(snap)
        .execute(db.pool())
        .await?;
    Ok(())
}

/// Backup to a directory; returns the archive path.
pub async fn backup(
    db: &Db,
    runtimes: &RuntimeRegistry,
    vps: &Vps,
    target_dir: &str,
) -> Result<String> {
    let runtime = runtimes.for_node(&vps.node)?;
    let path = runtime.backup(&vps.name, target_dir).await?;
    sqlx::query("INSERT INTO snapshots (vps_id, name, kind, size_mb, created_at) VALUES (?, ?, 'backup', 0, ?)")
        .bind(&vps.id)
        .bind(&path)
        .bind(Utc::now().timestamp())
        .execute(db.pool())
        .await?;
    Ok(path)
}

/// Restore from an archive under a new name.
pub async fn restore(
    db: &Db,
    runtimes: &RuntimeRegistry,
    vps: &Vps,
    archive: &str,
    new_name: &str,
    owner_id: u64,
) -> Result<Vps> {
    let new_name = validation::validate_vps_name(new_name)?;
    let runtime = runtimes.for_node(&vps.node)?;
    let inst = runtime.restore(archive, &new_name).await?;
    let row = repo::draft(
        new_name.clone(),
        owner_id,
        &vps.node,
        &vps.runtime,
        &vps.image,
        &vps.os,
        vps.cpu,
        vps.memory_mb,
        vps.disk_gb,
        &vps.source,
        vps.expires_at,
    );
    repo::insert(db.pool(), &row).await?;
    if let Some(ip) = inst.ip {
        repo::set_address(db.pool(), &row.id, &ip, None).await?;
    }
    repo::get(db.pool(), &row.id)
        .await?
        .ok_or_else(|| AuralixError::runtime("restore row disappeared"))
}

/// Migrate to another node.
pub async fn migrate(
    db: &Db,
    runtimes: &RuntimeRegistry,
    vps: &Vps,
    target_node: &str,
) -> Result<Vps> {
    let runtime = runtimes.for_node(&vps.node)?;
    let inst = runtime.migrate(&vps.name, target_node).await?;
    repo::set_status(db.pool(), &vps.id, "running").await?;
    if let Some(ip) = inst.ip {
        repo::set_address(db.pool(), &vps.id, &ip, None).await?;
    }
    repo::get(db.pool(), &vps.id)
        .await?
        .ok_or_else(|| AuralixError::runtime("VPS row disappeared mid-migration"))
}

/// Renew by N days (extends from expiry when still active).
pub async fn renew(db: &Db, vps: &Vps, days: i64) -> Result<i64> {
    let new_exp = expiry::extend_expiry(vps.expires_at, Utc::now(), days);
    repo::set_expiry(db.pool(), &vps.id, Some(new_exp)).await?;
    Ok(new_exp)
}

/// Set an absolute expiry, or clear it with `None`.
pub async fn set_expire(db: &Db, vps: &Vps, expires_at: Option<i64>) -> Result<()> {
    repo::set_expiry(db.pool(), &vps.id, expires_at).await
}

/// Record a suspension action in the suspension log.
pub async fn log_suspension(
    db: &Db,
    vps: &Vps,
    actor: u64,
    action: &str,
    reason: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO suspensions (vps_id, actor_id, action, reason, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&vps.id)
    .bind(actor.to_string())
    .bind(action)
    .bind(reason)
    .bind(Utc::now().timestamp())
    .execute(db.pool())
    .await?;
    Ok(())
}

/// Suspension history for a VPS.
pub async fn suspension_log(db: &Db, vps_id: &str) -> Result<Vec<(String, String, i64)>> {
    let rows = sqlx::query_as::<_, (String, String, i64)>(
        "SELECT actor_id, action || ': ' || reason, created_at FROM suspensions WHERE vps_id = ? ORDER BY id DESC LIMIT 20",
    )
    .bind(vps_id)
    .fetch_all(db.pool())
    .await?;
    Ok(rows)
}

/// Fetch live metrics for a VPS.
pub async fn metrics(
    db: &Db,
    runtimes: &RuntimeRegistry,
    vps: &Vps,
) -> Result<crate::runtime::VmMetrics> {
    let runtime = runtimes.for_node(&vps.node)?;
    let m = runtime.metrics(&vps.name).await?;
    sqlx::query(
        "INSERT INTO metrics (vps_id, ts, cpu_pct, mem_pct, disk_pct, net_in_kbps, net_out_kbps, uptime_s)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&vps.id)
    .bind(Utc::now().timestamp())
    .bind(m.cpu_pct)
    .bind(m.mem_pct)
    .bind(m.disk_pct)
    .bind(m.net_in_kbps)
    .bind(m.net_out_kbps)
    .bind(m.uptime_s)
    .execute(db.pool())
    .await?;
    Ok(m)
}

/// Overlay live metrics onto a VPS copy.
pub fn with_metrics(vps: &Vps, m: crate::runtime::VmMetrics) -> Vps {
    let mut v = vps.clone();
    v.cpu_pct = m.cpu_pct;
    v.mem_pct = m.mem_pct;
    v.disk_pct = m.disk_pct;
    v
}

/// Convert a runtime instance into an "as seen" status string.
pub fn status_from_instance(inst: &RuntimeInstance) -> String {
    inst.status.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::mock::MockRuntime;

    fn cfg() -> Config {
        std::env::set_var("DISCORD_TOKEN", "test-token-1234567890");
        Config::from_env().unwrap()
    }

    async fn setup() -> (Config, Db, RuntimeRegistry) {
        let cfg = cfg();
        let db = Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        let mut reg = RuntimeRegistry::new();
        reg.register("local", Arc::new(MockRuntime::new()));
        (cfg, db, reg)
    }

    #[tokio::test]
    async fn create_and_delete_flow() {
        let (cfg, db, reg) = setup().await;
        let stages = Arc::new(parking_lot::Mutex::new(Vec::<(String, f64)>::new()));
        let capture = stages.clone();
        let progress: ProgressFn = Arc::new(move |stage, pct| {
            capture.lock().push((stage.to_string(), pct));
        });

        let vps = create_vps(
            &cfg,
            &db,
            &reg,
            42,
            Some(7),
            "web-1",
            "ubuntu:24.04",
            "ubuntu",
            2,
            2048,
            20,
            false,
            "free",
            progress,
        )
        .await
        .unwrap();
        assert_eq!(vps.status, "running");
        assert!(vps.ip.is_some());
        assert!(stages
            .lock()
            .iter()
            .any(|(s, _)| s.starts_with("Created \u{2014}")));

        let fetched = repo::get(db.pool(), "web-1").await.unwrap().unwrap();
        assert_eq!(fetched.id, vps.id);
        assert!(fetched.expires_at.is_some());

        delete(&db, &reg, &fetched).await.unwrap();
        assert!(repo::get(db.pool(), "web-1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn duplicate_name_rejected() {
        let (cfg, db, reg) = setup().await;
        create_vps(
            &cfg,
            &db,
            &reg,
            42,
            None,
            "dup-1",
            "ubuntu:24.04",
            "ubuntu",
            1,
            512,
            10,
            false,
            "free",
            noop_progress(),
        )
        .await
        .unwrap();
        let err = create_vps(
            &cfg,
            &db,
            &reg,
            42,
            None,
            "dup-1",
            "ubuntu:24.04",
            "ubuntu",
            1,
            512,
            10,
            false,
            "free",
            noop_progress(),
        )
        .await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn lifecycle_and_renew() {
        let (cfg, db, reg) = setup().await;
        let vps = create_vps(
            &cfg,
            &db,
            &reg,
            1,
            None,
            "life-1",
            "ubuntu:24.04",
            "ubuntu",
            1,
            512,
            10,
            false,
            "free",
            noop_progress(),
        )
        .await
        .unwrap();

        let vps = lifecycle(&db, &reg, &vps, LifecycleAction::Stop { force: false })
            .await
            .unwrap();
        assert_eq!(vps.status, "stopped");
        let vps = lifecycle(&db, &reg, &vps, LifecycleAction::Start)
            .await
            .unwrap();
        assert_eq!(vps.status, "running");
        let vps = lifecycle(&db, &reg, &vps, LifecycleAction::Suspend)
            .await
            .unwrap();
        assert_eq!(vps.status, "suspended");
        let vps = lifecycle(&db, &reg, &vps, LifecycleAction::Unsuspend)
            .await
            .unwrap();
        assert_eq!(vps.status, "running");

        let before = repo::get(db.pool(), &vps.id)
            .await
            .unwrap()
            .unwrap()
            .expires_at
            .unwrap();
        let after = renew(&db, &vps, 7).await.unwrap();
        assert!(after > before);

        log_suspension(&db, &vps, 1, "suspend", "testing")
            .await
            .unwrap();
        let log = suspension_log(&db, &vps.id).await.unwrap();
        assert_eq!(log.len(), 1);
    }

    #[tokio::test]
    async fn snapshots_flow() {
        let (cfg, db, reg) = setup().await;
        let vps = create_vps(
            &cfg,
            &db,
            &reg,
            1,
            None,
            "snap-1",
            "ubuntu:24.04",
            "ubuntu",
            1,
            512,
            10,
            false,
            "free",
            noop_progress(),
        )
        .await
        .unwrap();
        snapshot_create(&db, &reg, &vps, "snap-a").await.unwrap();
        assert_eq!(snapshot_list(&db, &reg, &vps).await.unwrap().len(), 1);
        snapshot_delete(&db, &reg, &vps, "snap-a").await.unwrap();
        assert!(snapshot_list(&db, &reg, &vps).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn resize_flow() {
        let (cfg, db, reg) = setup().await;
        let vps = create_vps(
            &cfg,
            &db,
            &reg,
            1,
            None,
            "big-1",
            "ubuntu:24.04",
            "ubuntu",
            1,
            512,
            10,
            false,
            "free",
            noop_progress(),
        )
        .await
        .unwrap();
        let resized = resize(&cfg, &db, &reg, &vps, 4, 2048, 40).await.unwrap();
        assert_eq!(resized.cpu, 4);
        assert_eq!(resized.memory_mb, 2048);
        assert!(resize(&cfg, &db, &reg, &vps, 0, 2048, 40).await.is_err());
    }
}
