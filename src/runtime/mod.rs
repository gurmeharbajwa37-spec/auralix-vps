//! Virtualization runtime abstraction.
//!
//! [`VmRuntime`] is implemented by LxdRuntime, IncusRuntime and MockRuntime.
//! Business logic only depends on the trait, which keeps everything testable.

pub mod incus;
pub mod lxd;
pub mod lxd_like;
pub mod mock;
pub mod procparse;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::config::RuntimeKind;
use crate::errors::{AuralixError, Result};
use crate::process::Output;

/// Request to create a new instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmSpec {
    /// Instance name (validated).
    pub name: String,
    /// OS image reference, e.g. `ubuntu:24.04`.
    pub image: String,
    /// Operating system family key, e.g. `ubuntu`.
    pub os: String,
    /// vCPUs.
    pub cpu: u32,
    /// Memory in MiB.
    pub memory_mb: u32,
    /// Disk in GiB.
    pub disk_gb: u32,
    /// True for KVM virtual machines, false for containers.
    pub kvm: bool,
    /// Node to place the instance on.
    pub node: String,
}

/// A live instance as reported by the runtime.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeInstance {
    /// Instance name.
    pub name: String,
    /// running | stopped | suspended | frozen | creating | failed.
    pub status: String,
    /// Primary IPv4 address when known.
    pub ip: Option<String>,
    /// Whether this is a VM (KVM) rather than a container.
    pub kvm: bool,
}

/// A snapshot entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotInfo {
    /// Snapshot name.
    pub name: String,
    /// Creation timestamp (unix seconds).
    pub created_at: i64,
    /// Size in MiB when reported.
    pub size_mb: u64,
}

/// A port forwarding mapping.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PortMap {
    /// Host-side port.
    pub host_port: u16,
    /// Guest-side port.
    pub guest_port: u16,
    /// tcp | udp.
    pub protocol: String,
    /// Proxy device name inside the runtime.
    pub device: String,
}

/// Point-in-time resource usage.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct VmMetrics {
    /// CPU load 0-100.
    pub cpu_pct: f64,
    /// Memory usage 0-100.
    pub mem_pct: f64,
    /// Disk usage 0-100.
    pub disk_pct: f64,
    /// Network in KiB/s.
    pub net_in_kbps: f64,
    /// Network out KiB/s.
    pub net_out_kbps: f64,
    /// Uptime seconds.
    pub uptime_s: i64,
}

/// The core runtime trait. All methods are non-blocking (async) and must
/// enforce their own timeouts via [`crate::process`].
#[async_trait]
pub trait VmRuntime: Send + Sync {
    /// Runtime flavor.
    fn kind(&self) -> RuntimeKind;

    /// Human-readable backend name for cards.
    fn name(&self) -> String {
        self.kind().as_str().to_string()
    }

    /// Check the daemon is reachable.
    async fn ping(&self) -> Result<()>;

    /// Create an instance and wait for an address (bounded).
    async fn create(&self, spec: &VmSpec) -> Result<RuntimeInstance>;

    /// Permanently delete an instance.
    async fn delete(&self, name: &str) -> Result<()>;

    /// Power on.
    async fn start(&self, name: &str) -> Result<()>;

    /// Power off; `force` equals pulling the plug.
    async fn stop(&self, name: &str, force: bool) -> Result<()>;

    /// Restart.
    async fn restart(&self, name: &str) -> Result<()>;

    /// Suspend (pause) the instance.
    async fn suspend(&self, name: &str) -> Result<()>;

    /// Resume a suspended instance.
    async fn unsuspend(&self, name: &str) -> Result<()>;

    /// Change CPU/memory/disk live where the backend allows it.
    async fn resize(&self, name: &str, cpu: u32, memory_mb: u32, disk_gb: u32) -> Result<()>;

    /// Clone an instance to a new name.
    async fn clone_vm(&self, src: &str, new_name: &str) -> Result<RuntimeInstance>;

    /// Create a snapshot.
    async fn snapshot_create(&self, name: &str, snap: &str) -> Result<()>;

    /// List snapshots.
    async fn snapshot_list(&self, name: &str) -> Result<Vec<SnapshotInfo>>;

    /// Delete a snapshot.
    async fn snapshot_delete(&self, name: &str, snap: &str) -> Result<()>;

    /// Export an instance archive; returns the archive path.
    async fn backup(&self, name: &str, target_dir: &str) -> Result<String>;

    /// Import an instance archive under a new name.
    async fn restore(&self, archive: &str, new_name: &str) -> Result<RuntimeInstance>;

    /// Move an instance to another node on the same backend.
    async fn migrate(&self, src: &str, target_node: &str) -> Result<RuntimeInstance>;

    /// Point-in-time info for one instance.
    async fn info(&self, name: &str) -> Result<RuntimeInstance>;

    /// List all instances visible to this runtime.
    async fn list(&self) -> Result<Vec<RuntimeInstance>>;

    /// Execute a command inside the instance (argv vector, no shell strings).
    async fn exec(&self, name: &str, argv: &[&str]) -> Result<Output>;

    /// Execute a command inside the instance with stdin data.
    async fn exec_stdin(&self, name: &str, argv: &[&str], stdin: &str) -> Result<Output>;

    /// Execute a command with an explicit timeout. Backends that can run
    /// commands without the runtime API may honour it; the default forwards
    /// to [`Self::exec`] for simpler backends.
    async fn exec_timeout(&self, name: &str, argv: &[&str], timeout: Duration) -> Result<Output> {
        let _ = timeout;
        self.exec(name, argv).await
    }

    /// Set a user's password inside the instance.
    async fn set_password(&self, name: &str, user: &str, password: &str) -> Result<()>;

    /// Append an SSH public key for a user.
    async fn push_ssh_key(&self, name: &str, user: &str, key: &str) -> Result<()>;

    /// Add a port forward.
    async fn port_add(
        &self,
        name: &str,
        host_port: u16,
        guest_port: u16,
        protocol: &str,
    ) -> Result<PortMap>;

    /// Remove a port forward by host port + protocol.
    async fn port_remove(&self, name: &str, host_port: u16, protocol: &str) -> Result<()>;

    /// List port forwards.
    async fn port_list(&self, name: &str) -> Result<Vec<PortMap>>;

    /// Collect resource metrics.
    async fn metrics(&self, name: &str) -> Result<VmMetrics>;

    /// Wait until the instance reports an address.
    async fn wait_ip(&self, name: &str, timeout: Duration) -> Result<String>;

    /// Best-effort: make the guest's `/proc/cpuinfo` report exactly
    /// `cpu` processors, so tools like neofetch show only the allocated
    /// CPUs. Default is a no-op for backends that already virtualize
    /// guest-visible hardware correctly.
    async fn apply_cpuinfo_mask(&self, _name: &str, _cpu: u32) -> Result<()> {
        Ok(())
    }

    /// Actual disk bytes used by an instance, when the backend can
    /// report it. Used to enforce disk quotas on hosts where native
    /// volume size limits are unavailable (e.g. nested btrfs).
    /// `Err` means unsupported/unknown and callers must skip enforcement.
    async fn disk_usage_bytes(&self, _name: &str) -> Result<u64> {
        Err(AuralixError::runtime(
            "disk usage reporting unsupported by this backend",
        ))
    }
}

/// Registry mapping node names to runtime implementations.
#[derive(Default)]
pub struct RuntimeRegistry {
    runtimes: HashMap<String, Arc<dyn VmRuntime>>,
    local: Option<RuntimeKind>,
}

impl RuntimeRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a runtime for a node name.
    pub fn register(&mut self, node: &str, runtime: Arc<dyn VmRuntime>) {
        if self.local.is_none() {
            self.local = Some(runtime.kind());
        }
        self.runtimes.insert(node.to_string(), runtime);
    }

    /// Look up the runtime for a node, falling back to the local runtime.
    pub fn for_node(&self, node: &str) -> Result<Arc<dyn VmRuntime>> {
        self.runtimes
            .get(node)
            .cloned()
            .or_else(|| self.runtimes.get("local").cloned())
            .ok_or_else(|| AuralixError::runtime("no runtime configured for this node"))
    }

    /// The local (default) runtime kind.
    pub fn local_kind(&self) -> RuntimeKind {
        self.local.unwrap_or(RuntimeKind::Mock)
    }

    /// Registered node names with their runtime kind, local first.
    pub fn node_kinds(&self) -> Vec<(String, RuntimeKind)> {
        let mut nodes: Vec<(String, RuntimeKind)> = self
            .runtimes
            .iter()
            .map(|(name, runtime)| (name.clone(), runtime.kind()))
            .collect();
        nodes.sort_by(|a, b| {
            let a_local = a.0 != "local";
            let b_local = b.0 != "local";
            a_local.cmp(&b_local).then_with(|| a.0.cmp(&b.0))
        });
        nodes
    }

    /// Number of registered nodes.
    pub fn len(&self) -> usize {
        self.runtimes.len()
    }

    /// Whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.runtimes.is_empty()
    }
}

/// Normalize a runtime status string to our canonical set.
pub fn normalize_status(raw: &str) -> String {
    let s = raw.to_ascii_lowercase();
    if s.contains("running") {
        "running".into()
    } else if s.contains("frozen") || s.contains("suspend") {
        "suspended".into()
    } else if s.contains("stop") {
        "stopped".into()
    } else if s.contains("error") || s.contains("fail") {
        "failed".into()
    } else if s.contains("migrat") {
        "migrating".into()
    } else if s.contains("start") || s.contains("creat") {
        "creating".into()
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_normalization() {
        assert_eq!(normalize_status("RUNNING"), "running");
        assert_eq!(normalize_status("Frozen"), "suspended");
        assert_eq!(normalize_status("Stopped"), "stopped");
        assert_eq!(normalize_status("Error"), "failed");
        assert_eq!(normalize_status("weird"), "weird");
    }

    #[test]
    fn registry_fallback() {
        let mut reg = RuntimeRegistry::new();
        reg.register("local", Arc::new(mock::MockRuntime::new()));
        assert!(reg.for_node("other-node").is_ok());
        assert!(reg.for_node("local").is_ok());
    }
}
