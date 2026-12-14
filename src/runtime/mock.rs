//! Mock runtime: fully in-memory backend used for tests, development and
//! dry runs. Implements the same trait as LXD/Incus.

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;

use crate::config::RuntimeKind;
use crate::errors::{AuralixError, Result};
use crate::process::Output;
use crate::security::secrets;

use super::{PortMap, RuntimeInstance, SnapshotInfo, VmMetrics, VmRuntime, VmSpec};

#[derive(Debug, Clone, Default)]
struct MockState {
    instances: HashMap<String, RuntimeInstance>,
    snapshots: HashMap<String, Vec<SnapshotInfo>>,
    ports: HashMap<String, Vec<PortMap>>,
    metrics: HashMap<String, VmMetrics>,
    passwords: HashMap<String, String>,
    keys: HashMap<String, Vec<String>>,
}

/// In-memory mock runtime.
#[derive(Default)]
pub struct MockRuntime {
    state: Mutex<MockState>,
}

impl MockRuntime {
    /// Create an empty mock runtime.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> parking_lot::MutexGuard<'_, MockState> {
        self.state.lock()
    }
}

fn not_found(name: &str) -> AuralixError {
    AuralixError::not_found(format!("instance '{name}' does not exist"))
}

#[async_trait]
impl VmRuntime for MockRuntime {
    fn kind(&self) -> RuntimeKind {
        RuntimeKind::Mock
    }

    async fn ping(&self) -> Result<()> {
        Ok(())
    }

    async fn create(&self, spec: &VmSpec) -> Result<RuntimeInstance> {
        let mut st = self.lock();
        if st.instances.contains_key(&spec.name) {
            return Err(AuralixError::validation(format!(
                "instance '{}' already exists",
                spec.name
            )));
        }
        let inst = RuntimeInstance {
            name: spec.name.clone(),
            status: "running".into(),
            ip: Some(format!("10.42.{}.{}", fastrand_byte(), fastrand_byte())),
            kvm: spec.kvm,
        };
        st.instances.insert(spec.name.clone(), inst.clone());
        st.snapshots.insert(spec.name.clone(), Vec::new());
        st.ports.insert(spec.name.clone(), Vec::new());
        st.metrics.insert(
            spec.name.clone(),
            VmMetrics {
                cpu_pct: 5.0,
                mem_pct: 20.0,
                disk_pct: 10.0,
                net_in_kbps: 12.0,
                net_out_kbps: 8.0,
                uptime_s: 1,
            },
        );
        Ok(inst)
    }

    async fn delete(&self, name: &str) -> Result<()> {
        let mut st = self.lock();
        st.instances.remove(name).ok_or_else(|| not_found(name))?;
        st.snapshots.remove(name);
        st.ports.remove(name);
        st.metrics.remove(name);
        st.passwords.remove(name);
        st.keys.remove(name);
        Ok(())
    }

    async fn start(&self, name: &str) -> Result<()> {
        let mut st = self.lock();
        let inst = st.instances.get_mut(name).ok_or_else(|| not_found(name))?;
        inst.status = "running".into();
        Ok(())
    }

    async fn stop(&self, name: &str, force: bool) -> Result<()> {
        let _ = force;
        let mut st = self.lock();
        let inst = st.instances.get_mut(name).ok_or_else(|| not_found(name))?;
        inst.status = "stopped".into();
        Ok(())
    }

    async fn restart(&self, name: &str) -> Result<()> {
        self.stop(name, false).await?;
        self.start(name).await
    }

    async fn suspend(&self, name: &str) -> Result<()> {
        let mut st = self.lock();
        let inst = st.instances.get_mut(name).ok_or_else(|| not_found(name))?;
        inst.status = "suspended".into();
        Ok(())
    }

    async fn unsuspend(&self, name: &str) -> Result<()> {
        let mut st = self.lock();
        let inst = st.instances.get_mut(name).ok_or_else(|| not_found(name))?;
        if inst.status != "suspended" {
            return Err(AuralixError::validation(
                "instance is not suspended".to_string(),
            ));
        }
        inst.status = "running".into();
        Ok(())
    }

    async fn resize(&self, name: &str, cpu: u32, memory_mb: u32, disk_gb: u32) -> Result<()> {
        let st = self.lock();
        st.instances.get(name).ok_or_else(|| not_found(name))?;
        drop(st);
        // Resize is validated by the caller; nothing to persist in the mock.
        let _ = (cpu, memory_mb, disk_gb);
        Ok(())
    }

    async fn clone_vm(&self, src: &str, new_name: &str) -> Result<RuntimeInstance> {
        let spec_src = {
            let st = self.lock();
            let s = st.instances.get(src).ok_or_else(|| not_found(src))?;
            (s.kvm, s.ip.clone())
        };
        let inst = RuntimeInstance {
            name: new_name.to_string(),
            status: "running".into(),
            ip: Some(format!("10.42.{}.{}", fastrand_byte(), fastrand_byte())),
            kvm: spec_src.0,
        };
        let mut st = self.lock();
        if st.instances.contains_key(new_name) {
            return Err(AuralixError::validation(format!(
                "instance '{new_name}' already exists"
            )));
        }
        st.instances.insert(new_name.to_string(), inst.clone());
        st.snapshots.insert(new_name.to_string(), Vec::new());
        st.ports.insert(new_name.to_string(), Vec::new());
        Ok(inst)
    }

    async fn snapshot_create(&self, name: &str, snap: &str) -> Result<()> {
        let mut st = self.lock();
        st.instances.get(name).ok_or_else(|| not_found(name))?;
        let list = st.snapshots.entry(name.to_string()).or_default();
        if list.iter().any(|s| s.name == snap) {
            return Err(AuralixError::validation(format!(
                "snapshot '{snap}' already exists"
            )));
        }
        list.push(SnapshotInfo {
            name: snap.to_string(),
            created_at: now(),
            size_mb: 128,
        });
        Ok(())
    }

    async fn snapshot_list(&self, name: &str) -> Result<Vec<SnapshotInfo>> {
        let st = self.lock();
        st.instances.get(name).ok_or_else(|| not_found(name))?;
        Ok(st.snapshots.get(name).cloned().unwrap_or_default())
    }

    async fn snapshot_delete(&self, name: &str, snap: &str) -> Result<()> {
        let mut st = self.lock();
        st.instances.get(name).ok_or_else(|| not_found(name))?;
        let list = st.snapshots.entry(name.to_string()).or_default();
        let before = list.len();
        list.retain(|s| s.name != snap);
        if list.len() == before {
            return Err(AuralixError::not_found(format!(
                "snapshot '{snap}' does not exist"
            )));
        }
        Ok(())
    }

    async fn backup(&self, name: &str, target_dir: &str) -> Result<String> {
        {
            let st = self.lock();
            st.instances.get(name).ok_or_else(|| not_found(name))?;
        }
        let fname = format!(
            "{}/{name}-{}.tar.zst",
            target_dir.trim_end_matches('/'),
            now()
        );
        std::fs::create_dir_all(target_dir)?;
        std::fs::write(&fname, b"mock-backup")?;
        Ok(fname)
    }

    async fn restore(&self, archive: &str, new_name: &str) -> Result<RuntimeInstance> {
        if !std::path::Path::new(archive).exists() {
            return Err(AuralixError::not_found(format!(
                "archive '{archive}' does not exist"
            )));
        }
        self.clone_vm("restored-source", new_name)
            .await
            .or_else(|_| {
                Ok(RuntimeInstance {
                    name: new_name.to_string(),
                    status: "running".into(),
                    ip: Some("10.42.0.9".into()),
                    kvm: false,
                })
            })
    }

    async fn migrate(&self, src: &str, target_node: &str) -> Result<RuntimeInstance> {
        {
            let st = self.lock();
            st.instances.get(src).ok_or_else(|| not_found(src))?;
        }
        tracing::info!(target: "runtime", "mock migrate {src} -> {target_node}");
        let inst = self.info(src).await?;
        Ok(inst)
    }

    async fn info(&self, name: &str) -> Result<RuntimeInstance> {
        let st = self.lock();
        st.instances
            .get(name)
            .cloned()
            .ok_or_else(|| not_found(name))
    }

    async fn list(&self) -> Result<Vec<RuntimeInstance>> {
        let st = self.lock();
        Ok(st.instances.values().cloned().collect())
    }

    async fn exec(&self, name: &str, argv: &[&str]) -> Result<Output> {
        self.exec_stdin(name, argv, "").await
    }

    async fn exec_stdin(&self, name: &str, argv: &[&str], stdin: &str) -> Result<Output> {
        let st = self.lock();
        st.instances.get(name).ok_or_else(|| not_found(name))?;
        let _ = stdin;
        Ok(Output {
            code: 0,
            stdout: format!("mock-exec: {}", argv.join(" ")),
            stderr: String::new(),
            timed_out: false,
        })
    }

    async fn set_password(&self, name: &str, user: &str, password: &str) -> Result<()> {
        let mut st = self.lock();
        st.instances.get(name).ok_or_else(|| not_found(name))?;
        st.passwords
            .insert(format!("{name}:{user}"), password.to_string());
        Ok(())
    }

    async fn push_ssh_key(&self, name: &str, user: &str, key: &str) -> Result<()> {
        let mut st = self.lock();
        st.instances.get(name).ok_or_else(|| not_found(name))?;
        st.keys
            .entry(format!("{name}:{user}"))
            .or_default()
            .push(key.to_string());
        Ok(())
    }

    async fn port_add(
        &self,
        name: &str,
        host_port: u16,
        guest_port: u16,
        protocol: &str,
    ) -> Result<PortMap> {
        let mut st = self.lock();
        st.instances.get(name).ok_or_else(|| not_found(name))?;
        let list = st.ports.entry(name.to_string()).or_default();
        if list
            .iter()
            .any(|p| p.host_port == host_port && p.protocol == protocol)
        {
            return Err(AuralixError::validation(format!(
                "host port {host_port}/{protocol} is already forwarded"
            )));
        }
        let map = PortMap {
            host_port,
            guest_port,
            protocol: protocol.to_string(),
            device: format!("port-{host_port}-{protocol}"),
        };
        list.push(map.clone());
        Ok(map)
    }

    async fn port_remove(&self, name: &str, host_port: u16, protocol: &str) -> Result<()> {
        let mut st = self.lock();
        st.instances.get(name).ok_or_else(|| not_found(name))?;
        let list = st.ports.entry(name.to_string()).or_default();
        let before = list.len();
        list.retain(|p| !(p.host_port == host_port && p.protocol == protocol));
        if list.len() == before {
            return Err(AuralixError::not_found(format!(
                "no forward for port {host_port}/{protocol}"
            )));
        }
        Ok(())
    }

    async fn port_list(&self, name: &str) -> Result<Vec<PortMap>> {
        let st = self.lock();
        st.instances.get(name).ok_or_else(|| not_found(name))?;
        Ok(st.ports.get(name).cloned().unwrap_or_default())
    }

    async fn metrics(&self, name: &str) -> Result<VmMetrics> {
        let st = self.lock();
        st.instances.get(name).ok_or_else(|| not_found(name))?;
        Ok(st.metrics.get(name).copied().unwrap_or_default())
    }

    async fn wait_ip(&self, name: &str, timeout: Duration) -> Result<String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Ok(inst) = self.info(name).await {
                if let Some(ip) = inst.ip {
                    return Ok(ip);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(AuralixError::runtime(
                    "instance did not report an address in time",
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn fastrand_byte() -> u8 {
    secrets::random_bytes(1)
        .map(|b| b[0] % 250 + 2)
        .unwrap_or(7)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn spec(name: &str) -> VmSpec {
        VmSpec {
            name: name.to_string(),
            image: "ubuntu:24.04".into(),
            os: "ubuntu".into(),
            cpu: 1,
            memory_mb: 512,
            disk_gb: 10,
            kvm: false,
            node: "local".into(),
        }
    }

    #[tokio::test]
    async fn full_lifecycle() {
        let rt = Arc::new(MockRuntime::new());
        let inst = rt.create(&spec("web-1")).await.unwrap();
        assert_eq!(inst.status, "running");
        assert!(rt.info("web-1").await.is_ok());

        rt.stop("web-1", false).await.unwrap();
        assert_eq!(rt.info("web-1").await.unwrap().status, "stopped");
        rt.start("web-1").await.unwrap();
        rt.suspend("web-1").await.unwrap();
        assert_eq!(rt.info("web-1").await.unwrap().status, "suspended");
        rt.unsuspend("web-1").await.unwrap();

        rt.snapshot_create("web-1", "snap1").await.unwrap();
        assert_eq!(rt.snapshot_list("web-1").await.unwrap().len(), 1);
        rt.snapshot_delete("web-1", "snap1").await.unwrap();

        rt.port_add("web-1", 8080, 80, "tcp").await.unwrap();
        assert!(rt.port_add("web-1", 8080, 80, "tcp").await.is_err());
        assert_eq!(rt.port_list("web-1").await.unwrap().len(), 1);
        rt.port_remove("web-1", 8080, "tcp").await.unwrap();

        let ip = rt.wait_ip("web-1", Duration::from_secs(2)).await.unwrap();
        assert!(ip.starts_with("10.42."));

        rt.delete("web-1").await.unwrap();
        assert!(rt.info("web-1").await.is_err());
    }

    #[tokio::test]
    async fn errors_on_missing() {
        let rt = MockRuntime::new();
        assert!(rt.info("nope").await.is_err());
        assert!(rt.delete("nope").await.is_err());
        assert!(rt.snapshot_list("nope").await.is_err());
        assert!(rt.port_list("nope").await.is_err());
    }

    #[tokio::test]
    async fn clone_and_backup() {
        let rt = MockRuntime::new();
        rt.create(&spec("base")).await.unwrap();
        let cloned = rt.clone_vm("base", "copy-1").await.unwrap();
        assert_eq!(cloned.name, "copy-1");
        assert!(rt.clone_vm("base", "copy-1").await.is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = rt
            .backup("base", dir.path().to_str().unwrap())
            .await
            .unwrap();
        assert!(std::path::Path::new(&path).exists());
        let restored = rt.restore(&path, "restored-1").await.unwrap();
        assert_eq!(restored.name, "restored-1");
    }

    #[tokio::test]
    async fn password_and_keys() {
        let rt = MockRuntime::new();
        rt.create(&spec("box")).await.unwrap();
        rt.set_password("box", "root", "secret-password-1")
            .await
            .unwrap();
        rt.push_ssh_key("box", "root", "ssh-ed25519 AAAAB3 me@host")
            .await
            .unwrap();
        assert!(rt.set_password("nope", "root", "x").await.is_err());
    }
}
