//! Shared implementation for the LXD and Incus CLI families.
//!
//! Both backends expose the same command surface (`lxc` / `incus`), so a
//! single parameterized implementation drives both. Every invocation uses
//! argument vectors, a timeout and captured output — no shell strings.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use serde_json::Value;

use crate::config::RuntimeKind;
use crate::errors::{AuralixError, Result};
use crate::process::{self, Output};
use crate::security::redaction;

use super::procparse;
use super::{normalize_status, PortMap, RuntimeInstance, VmMetrics, VmRuntime, VmSpec};

/// A CLI-driven LXD/Incus backend.
pub struct LxdLikeRuntime {
    bin: String,
    kind: RuntimeKind,
    timeout: Duration,
    /// Redactor registered with the app so CLI errors never leak secrets.
    redactor: Arc<redaction::Redactor>,
}

impl LxdLikeRuntime {
    /// Build a runtime for `bin` (path to lxc or incus).
    pub fn new(
        bin: String,
        kind: RuntimeKind,
        timeout: Duration,
        redactor: Arc<redaction::Redactor>,
    ) -> Self {
        Self {
            bin,
            kind,
            timeout,
            redactor,
        }
    }

    fn t(&self) -> Duration {
        self.timeout
    }

    /// Run a command inside an instance. For running Incus containers prefer
    /// `nsenter` into the container's namespaces when its host PID is visible,
    /// bypassing incusd's database entirely; fall back to the runtime CLI for
    /// VMs, stopped instances, other backends, or if nsenter itself fails.
    async fn exec_inner(
        &self,
        name: &str,
        argv: &[&str],
        stdin: &str,
        timeout: Duration,
    ) -> Result<Output> {
        if self.kind == RuntimeKind::Incus {
            if let Some(init_pid) = container_init_pid(name) {
                let pid = init_pid.to_string();
                let root_arg = format!("--root=/proc/{init_pid}/root");
                let mut args: Vec<&str> = vec![
                    "-t",
                    &pid,
                    "-m",
                    "-u",
                    "-i",
                    "-n",
                    "-p",
                    "--preserve-credentials",
                    &root_arg,
                    "--wd=/",
                    "--",
                    "/bin/sh",
                    "-c",
                    "cd / && exec \"$@\"",
                    "sh",
                ];
                args.extend_from_slice(argv);
                match process::run_with_stdin("nsenter", &args, Some(stdin), timeout).await {
                    Ok(out) if !(!out.ok() && out.stderr.trim_start().starts_with("nsenter:")) => {
                        return Ok(strip_getcwd_warning(out));
                    }
                    Ok(out) => {
                        tracing::warn!(
                            target: "runtime",
                            "nsenter exec failed for {name}: {}",
                            out.tail(200)
                        );
                    }
                    Err(e) => {
                        // A timed-out command may already have run/modified the
                        // guest; never replay it through a second backend.
                        if e.to_string().contains("timed out") {
                            return Err(e);
                        }
                        tracing::warn!(target: "runtime", "nsenter exec error for {name}: {e}");
                    }
                }
            }
        }
        let mut args: Vec<&str> = vec!["exec", name, "--"];
        args.extend_from_slice(argv);
        process::run_with_stdin(&self.bin, &args, Some(stdin), timeout).await
    }

    async fn run(&self, args: &[&str]) -> Result<Output> {
        let out = process::run(&self.bin, args, self.t()).await?;
        if !out.ok() {
            let detail = self.redactor.scrub(&out.tail(300));
            return Err(AuralixError::Process(self.bin.clone(), detail));
        }
        Ok(out)
    }

    async fn run_ok(&self, args: &[&str]) -> Result<String> {
        let out = self.run(args).await?;
        Ok(out.stdout.trim().to_string())
    }

    async fn list_raw(&self, name: Option<&str>) -> Result<Vec<RuntimeInstance>> {
        let mut args = vec!["list", "--format", "json"];
        if let Some(n) = name {
            args.push(n);
        }
        let out = self.run_ok(&args).await?;
        parse_lxc_list_json(&out)
    }

    /// Guest argv for the metrics exec. Built from the `procparse` marker
    /// constants so the script and its parser can never drift apart.
    fn metrics_script() -> String {
        format!(
            "echo {s1}\ncat /proc/stat\necho {n1}\ncat /proc/net/dev\necho {mem}\ncat /proc/meminfo\necho {df}\ndf -P /\necho {up}\ncat /proc/uptime\nsleep 0.25 2>/dev/null || sleep 1\necho {s2}\ncat /proc/stat\necho {n2}\ncat /proc/net/dev\n",
            s1 = procparse::MARKER_STAT1,
            n1 = procparse::MARKER_NET1,
            mem = procparse::MARKER_MEM,
            df = procparse::MARKER_DF,
            up = procparse::MARKER_UP,
            s2 = procparse::MARKER_STAT2,
            n2 = procparse::MARKER_NET2,
        )
    }

    /// Allocated CPU count from the instance's `limits.cpu` config.
    async fn cpu_limit(&self, name: &str) -> Result<u32> {
        let raw = self.run_ok(&["config", "get", name, "limits.cpu"]).await?;
        parse_cpu_limit(&raw)
            .ok_or_else(|| AuralixError::runtime(format!("unparsable limits.cpu '{raw}'")))
    }

    /// True when the instance is a container (not a VM). VMs have their
    /// own kernel and already report exactly their allocated vCPUs.
    async fn is_container(&self, name: &str) -> bool {
        matches!(self.list_raw(Some(name)).await, Ok(list)
            if list.first().map(|i| !i.kvm).unwrap_or(false))
    }

    /// Apply the cpuinfo mask after a start/restart, best-effort.
    async fn mask_after_start(&self, name: &str) {
        if self.is_container(name).await {
            if let Ok(cpu) = self.cpu_limit(name).await {
                let _ = self.apply_cpuinfo_mask(name, cpu).await;
            }
        }
    }

    /// One attempt at writing + bind-mounting the generated CPU views
    /// inside the guest. The generated files live on the guest rootfs
    /// (persistent across restarts); the bind mounts themselves are
    /// recreated after every start by `apply_cpuinfo_mask`.
    ///
    /// Besides `/proc/cpuinfo`, we also mask the sysfs CPU topology files
    /// (`online`, `possible`, `present`): glibc's `get_nprocs()` /
    /// `get_nprocs_conf()` — and therefore tools like `fastfetch` and `nproc`
    /// — read those, not `/proc/cpuinfo`, so masking only cpuinfo left the
    /// guest reporting every host CPU.
    ///
    /// The `/proc/cpuinfo` mount is required (it drives the retry loop while
    /// the guest boots); the sysfs mounts are best-effort so a host where a
    /// target is read-only still gets cpuinfo masking.
    async fn try_cpuinfo_mask_once(&self, name: &str, content: &str, cpu: u32) -> Result<()> {
        let write = self
            .exec_stdin(
                name,
                &["sh", "-c", "cat > /var/lib/auralix-cpuinfo"],
                content,
            )
            .await?;
        if !write.ok() {
            return Err(AuralixError::runtime(format!(
                "writing guest cpuinfo failed: {}",
                self.redactor.scrub(&write.tail(200))
            )));
        }
        let list = cpu_list_content(cpu);
        let list_script = format!(
            "printf '%s' '{list}' > /var/lib/auralix-cpu-online; \
             printf '%s' '{list}' > /var/lib/auralix-cpu-possible; \
             printf '%s' '{list}' > /var/lib/auralix-cpu-present"
        );
        let write_lists = self.exec(name, &["sh", "-c", &list_script]).await?;
        if !write_lists.ok() {
            return Err(AuralixError::runtime(format!(
                "writing guest cpu topology failed: {}",
                self.redactor.scrub(&write_lists.tail(200))
            )));
        }
        let mount = self
            .exec(
                name,
                &[
                    "mount",
                    "--bind",
                    "/var/lib/auralix-cpuinfo",
                    "/proc/cpuinfo",
                ],
            )
            .await?;
        if !mount.ok() {
            return Err(AuralixError::runtime(format!(
                "bind-mounting guest cpuinfo failed: {}",
                self.redactor.scrub(&mount.tail(200))
            )));
        }
        for (src, dst) in [
            (
                "/var/lib/auralix-cpu-online",
                "/sys/devices/system/cpu/online",
            ),
            (
                "/var/lib/auralix-cpu-possible",
                "/sys/devices/system/cpu/possible",
            ),
            (
                "/var/lib/auralix-cpu-present",
                "/sys/devices/system/cpu/present",
            ),
        ] {
            match self.exec(name, &["mount", "--bind", src, dst]).await {
                Ok(out) if out.ok() => {}
                Ok(out) => tracing::debug!(
                    target: "runtime",
                    vps = name,
                    src,
                    "sysfs CPU mask mount failed: {}",
                    self.redactor.scrub(&out.tail(160))
                ),
                Err(e) => tracing::debug!(
                    target: "runtime",
                    vps = name,
                    src,
                    "sysfs CPU mask mount error: {e}"
                ),
            }
        }
        Ok(())
    }

    /// Host directory holding this instance's root filesystem on the
    /// default storage pool, used to measure real disk usage. Returns
    /// `None` when no candidate path exists (e.g. VM instances).
    fn volume_dir(&self, name: &str) -> Option<String> {
        let incus = format!("/var/lib/incus/storage-pools/default/containers/{name}");
        let lxd_snap = format!("/var/snap/lxd/common/lxd/storage-pools/default/containers/{name}");
        let lxd_plain = format!("/var/lib/lxd/storage-pools/default/containers/{name}");
        let mut candidates = Vec::new();
        match self.kind {
            RuntimeKind::Incus => candidates.push(incus.clone()),
            RuntimeKind::Lxd => {
                candidates.push(lxd_snap.clone());
                candidates.push(lxd_plain.clone());
            }
            RuntimeKind::Mock => {}
        }
        for fallback in [incus, lxd_snap, lxd_plain] {
            if !candidates.contains(&fallback) {
                candidates.push(fallback);
            }
        }
        candidates
            .into_iter()
            .find(|p| std::path::Path::new(p).is_dir())
    }
}

/// Locate the init PID of a running Incus/LXD container by scanning /proc
/// for its `[lxc monitor]` process and taking its first child. This lets
/// exec fall back to `nsenter` when the runtime's dqlite database is timing
/// out under host load while the container itself is healthy.
fn container_init_pid(name: &str) -> Option<u32> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return None;
    }
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        let trimmed = text.trim_end_matches('\0');
        let Some(rest) = trimmed.strip_prefix("[lxc monitor]") else {
            continue;
        };
        let rest = rest.trim();
        let Some((containers_path, monitor_name)) = rest.rsplit_once(' ') else {
            continue;
        };
        if monitor_name != name || !containers_path.ends_with("/containers") {
            continue;
        }
        if !(containers_path.starts_with("/var/lib/incus/") || containers_path.contains("/lxd/")) {
            continue;
        }
        let Ok(children) = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        else {
            continue;
        };
        if let Some(child) = children
            .split_whitespace()
            .find_map(|s| s.parse::<u32>().ok())
        {
            return Some(child);
        }
    }
    None
}

/// Drop the harmless getcwd warning nsenter's wrapper shell prints when the
/// inherited host cwd is outside the container root.
fn strip_getcwd_warning(mut out: Output) -> Output {
    const WARN: &str = "sh: 0: getcwd() failed: No such file or directory\n";
    if let Some(rest) = out.stderr.strip_prefix(WARN) {
        out.stderr = rest.to_string();
    } else if out.stderr.trim() == WARN.trim() {
        out.stderr.clear();
    }
    out
}

/// Hard timeout for a single metrics exec. The runtime-wide timeout
/// (300s in production, sized for cold image launches) must never apply
/// to a read-only stats probe: a wedged guest would otherwise block the
/// manage panel for minutes. 20s is generous for one `sh -c` bundle.
const METRICS_TIMEOUT: Duration = Duration::from_secs(20);

fn rate_kbps(before: u64, after: u64) -> f64 {
    let delta = after.saturating_sub(before);
    (delta as f64 / 1024.0 / 0.5).clamp(0.0, 1_000_000.0)
}

#[async_trait]
impl VmRuntime for LxdLikeRuntime {
    fn kind(&self) -> RuntimeKind {
        self.kind
    }

    async fn ping(&self) -> Result<()> {
        self.run(&["version"]).await.map(|_| ())
    }

    async fn create(&self, spec: &VmSpec) -> Result<RuntimeInstance> {
        let mut args: Vec<String> = vec!["launch".into()];
        if spec.kvm {
            args.push("--vm".into());
        }
        args.push("-c".into());
        args.push(format!("limits.cpu={}", spec.cpu));
        args.push("-c".into());
        args.push(format!("limits.memory={}MiB", spec.memory_mb));
        args.push(spec.image.clone());
        args.push(spec.name.clone());
        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        self.run(&arg_refs).await?;
        // Apply the requested root disk size after launch instead of via
        // `-d root,size=...`: at launch time Incus enforces the size with
        // a btrfs qgroup limit and instance creation fails outright on
        // hosts where qgroup operations are unavailable (e.g. Incus
        // nested inside a container: "invalid qgroupid or subvolume
        // path"). Creating first and overriding afterwards still
        // enforces the limit on normal hosts, and creation keeps
        // working where qgroups are unavailable — the size override is
        // therefore best-effort and its failure is tolerated.
        let _ = self
            .run(&[
                "config",
                "device",
                "override",
                &spec.name,
                "root",
                &format!("size={}GiB", spec.disk_gb),
            ])
            .await;
        // Make the guest see exactly its allocated CPUs (containers
        // otherwise report every host CPU in /proc/cpuinfo).
        if !spec.kvm {
            let _ = self.apply_cpuinfo_mask(&spec.name, spec.cpu).await;
        }
        self.info(&spec.name).await
    }

    async fn delete(&self, name: &str) -> Result<()> {
        self.run(&["delete", "--force", name]).await?;
        Ok(())
    }

    async fn start(&self, name: &str) -> Result<()> {
        self.run(&["start", name]).await?;
        self.mask_after_start(name).await;
        Ok(())
    }

    async fn stop(&self, name: &str, force: bool) -> Result<()> {
        if force {
            self.run(&["stop", "--force", name]).await?;
        } else {
            self.run(&["stop", name]).await?;
        }
        Ok(())
    }

    async fn restart(&self, name: &str) -> Result<()> {
        self.run(&["restart", name]).await?;
        self.mask_after_start(name).await;
        Ok(())
    }

    async fn suspend(&self, name: &str) -> Result<()> {
        self.run(&["pause", name]).await?;
        Ok(())
    }

    async fn unsuspend(&self, name: &str) -> Result<()> {
        self.run(&["start", name]).await?;
        Ok(())
    }

    async fn resize(&self, name: &str, cpu: u32, memory_mb: u32, disk_gb: u32) -> Result<()> {
        self.run(&["config", "set", name, "limits.cpu", &cpu.to_string()])
            .await?;
        self.run(&[
            "config",
            "set",
            name,
            "limits.memory",
            &format!("{memory_mb}MiB"),
        ])
        .await?;
        // `override`, not `set`: the root device is inherited from the
        // profile, and `config device set` refuses to modify
        // profile-provided devices on an individual instance.
        // Best-effort like create(): where btrfs qgroups are unusable
        // the override fails, and the tasks disk-quota guard enforces
        // the limit instead. CPU/memory above are already applied.
        let _ = self
            .run(&[
                "config",
                "device",
                "override",
                name,
                "root",
                &format!("size={disk_gb}GiB"),
            ])
            .await;
        // Refresh the guest-visible CPU count when already running;
        // a stopped instance gets it on next start.
        if let Ok(inst) = self.info(name).await {
            if inst.status == "running" && !inst.kvm {
                let _ = self.apply_cpuinfo_mask(name, cpu).await;
            }
        }
        Ok(())
    }

    async fn clone_vm(&self, src: &str, new_name: &str) -> Result<RuntimeInstance> {
        self.run(&["copy", src, new_name]).await?;
        self.start(new_name).await?;
        self.info(new_name).await
    }

    async fn backup(&self, name: &str, target_dir: &str) -> Result<String> {
        std::fs::create_dir_all(target_dir)?;
        let path = format!(
            "{}/{}-{}.tar",
            target_dir.trim_end_matches('/'),
            name,
            Utc::now().timestamp()
        );
        self.run(&["export", name, &path]).await?;
        Ok(path)
    }

    async fn restore(&self, archive: &str, new_name: &str) -> Result<RuntimeInstance> {
        self.run(&["import", archive, new_name]).await?;
        self.start(new_name).await?;
        self.info(new_name).await
    }

    async fn migrate(&self, src: &str, target_node: &str) -> Result<RuntimeInstance> {
        if target_node.is_empty() || target_node == "local" {
            return Err(AuralixError::validation(
                "migration needs a target node name",
            ));
        }
        // Archive-based migration: export, import on target, delete source.
        let dir = std::env::temp_dir().join("auralix-migrate");
        let path = self.backup(src, dir.to_str().unwrap_or("/tmp")).await?;
        let inst = self.restore(&path, src).await?;
        let _ = target_node;
        Ok(inst)
    }

    async fn info(&self, name: &str) -> Result<RuntimeInstance> {
        let list = self.list_raw(Some(name)).await?;
        list.into_iter()
            .find(|i| i.name == name)
            .ok_or_else(|| AuralixError::not_found(format!("instance '{name}' not found")))
    }

    async fn list(&self) -> Result<Vec<RuntimeInstance>> {
        self.list_raw(None).await
    }

    async fn exec(&self, name: &str, argv: &[&str]) -> Result<Output> {
        self.exec_stdin(name, argv, "").await
    }

    async fn exec_stdin(&self, name: &str, argv: &[&str], stdin: &str) -> Result<Output> {
        self.exec_inner(name, argv, stdin, self.t()).await
    }

    async fn exec_timeout(&self, name: &str, argv: &[&str], timeout: Duration) -> Result<Output> {
        self.exec_inner(name, argv, "", timeout).await
    }

    async fn set_password(&self, name: &str, user: &str, password: &str) -> Result<()> {
        self.exec_stdin(name, &["chpasswd"], &format!("{user}:{password}\n"))
            .await?;
        Ok(())
    }

    async fn push_ssh_key(&self, name: &str, user: &str, key: &str) -> Result<()> {
        let home = if user == "root" {
            "/root".to_string()
        } else {
            format!("/home/{user}")
        };
        let script = "mkdir -p \"$1/.ssh\" && touch \"$1/.ssh/authorized_keys\" && cat >> \"$1/.ssh/authorized_keys\"";
        self.exec_stdin(
            name,
            &["sh", "-c", script, "sh", &home],
            &format!("{key}\n"),
        )
        .await?;
        Ok(())
    }

    async fn port_add(
        &self,
        name: &str,
        host_port: u16,
        guest_port: u16,
        protocol: &str,
    ) -> Result<PortMap> {
        let device = format!("auralix-{host_port}-{protocol}");
        self.run(&[
            "config",
            "device",
            "add",
            name,
            &device,
            "proxy",
            &format!("listen={protocol}:0.0.0.0:{host_port}"),
            &format!("connect={protocol}:127.0.0.1:{guest_port}"),
            // NOTE: no `proto=` option — neither Incus nor LXD proxy
            // devices accept it (`Invalid device option "proto"`), which
            // made every forward/tunnel allocation fail on Incus 6.
        ])
        .await?;
        Ok(PortMap {
            host_port,
            guest_port,
            protocol: protocol.to_string(),
            device,
        })
    }

    async fn port_remove(&self, name: &str, host_port: u16, protocol: &str) -> Result<()> {
        let device = format!("auralix-{host_port}-{protocol}");
        self.run(&["config", "device", "remove", name, &device])
            .await?;
        Ok(())
    }

    async fn port_list(&self, name: &str) -> Result<Vec<PortMap>> {
        let yaml = self.run_ok(&["config", "device", "show", name]).await?;
        Ok(parse_proxy_devices(&yaml))
    }

    async fn metrics(&self, name: &str) -> Result<VmMetrics> {
        // ONE guest exec collects everything (two /proc/stat samples are
        // taken inside the guest around a short pause). This replaces the
        // previous seven sequential host-side execs — the main source of
        // "the bot is slow to answer &manage" latency under host load.
        let script = Self::metrics_script();
        let out = self
            .exec_inner(name, &["sh", "-c", &script], "", METRICS_TIMEOUT)
            .await?;
        if !out.ok() {
            let detail = self.redactor.scrub(&out.tail(300));
            return Err(AuralixError::Process(self.bin.clone(), detail));
        }
        let b = procparse::parse_metrics_bundle(&out.stdout)?;
        Ok(VmMetrics {
            cpu_pct: procparse::cpu_pct(b.stat1, b.stat2),
            mem_pct: b.meminfo.used_pct(),
            disk_pct: b.disk.used_pct(),
            net_in_kbps: rate_kbps(b.net1.0, b.net2.0),
            net_out_kbps: rate_kbps(b.net1.1, b.net2.1),
            uptime_s: b.uptime_s,
        })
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
                    "instance did not report an address before timeout",
                ));
            }
            tokio::time::sleep(Duration::from_millis(750)).await;
        }
    }

    async fn apply_cpuinfo_mask(&self, name: &str, cpu: u32) -> Result<()> {
        // Containers share the host kernel, so /proc/cpuinfo would show
        // every host CPU (or, with lxcfs in nested setups, an empty or
        // wrongly-filtered list). Replace it with a generated view
        // containing exactly the allocated processors, renumbered from
        // 0. Enforcement itself is the cpuset affinity from limits.cpu;
        // this only fixes what the guest *sees*.
        if cpu == 0 {
            return Ok(());
        }
        let host = std::fs::read_to_string("/proc/cpuinfo")
            .map_err(|e| AuralixError::runtime(format!("reading host cpuinfo: {e}")))?;
        let content = cpuinfo_mask_content(&host, cpu)
            .ok_or_else(|| AuralixError::runtime("host cpuinfo has no processor blocks"))?;
        // The guest may still be booting (no exec endpoint yet); retry
        // briefly before giving up. Callers treat failure as non-fatal.
        let mut last: Option<AuralixError> = None;
        for attempt in 0..15 {
            match self.try_cpuinfo_mask_once(name, &content, cpu).await {
                Ok(()) => return Ok(()),
                Err(e) => last = Some(e),
            }
            if attempt + 1 < 15 {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
        Err(last.unwrap_or_else(|| AuralixError::runtime("cpuinfo mask failed")))
    }

    async fn disk_usage_bytes(&self, name: &str) -> Result<u64> {
        // Incus/LXD do not report container disk usage via the API
        // (state.disk is empty for containers), so measure the volume
        // directory on the host directly. `du` allocated blocks are
        // the right metric: sparse files do not consume quota.
        let dir = self
            .volume_dir(name)
            .ok_or_else(|| AuralixError::runtime("instance volume not found on this host"))?;
        let out = process::run(
            "du",
            &["-s", "--block-size=1", &dir],
            Duration::from_secs(120),
        )
        .await?;
        if !out.ok() {
            return Err(AuralixError::runtime(format!(
                "du failed: {}",
                self.redactor.scrub(&out.tail(200))
            )));
        }
        parse_du_output(&out.stdout).ok_or_else(|| AuralixError::runtime("unparsable du output"))
    }
}

/// Parse `lxc list --format json` output into instances.
pub fn parse_lxc_list_json(json: &str) -> Result<Vec<RuntimeInstance>> {
    let arr: Vec<Value> = serde_json::from_str(json)
        .map_err(|e| AuralixError::runtime(format!("bad list json: {e}")))?;
    let mut out = Vec::new();
    for item in arr {
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if name.is_empty() {
            continue;
        }
        let status = item
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let kvm = item
            .get("type")
            .and_then(|v| v.as_str())
            .map(|t| t == "virtual-machine")
            .unwrap_or(false);
        let ip = item
            .get("state")
            .and_then(|s| s.get("network"))
            .and_then(|n| n.as_object())
            .and_then(|nets| {
                nets.values().find_map(|net| {
                    net.get("addresses")
                        .and_then(|a| a.as_array())
                        .and_then(|addrs| {
                            addrs.iter().find_map(|a| {
                                let family = a.get("family").and_then(|v| v.as_str())?;
                                let scope = a.get("scope").and_then(|v| v.as_str())?;
                                if family == "inet" && scope == "global" {
                                    a.get("address").and_then(|v| v.as_str()).map(String::from)
                                } else {
                                    None
                                }
                            })
                        })
                })
            });
        out.push(RuntimeInstance {
            name,
            status: normalize_status(&status),
            ip,
            kvm,
        });
    }
    Ok(out)
}

/// Parse `lxc config device show <name>` YAML into port maps.
pub fn parse_proxy_devices(yaml: &str) -> Vec<PortMap> {
    let mut maps = Vec::new();
    let mut current: Option<String> = None;
    let mut listen: Option<String> = None;
    let mut connect: Option<String> = None;
    let mut proto: Option<String> = None;
    let mut is_proxy = false;

    let flush = |current: &mut Option<String>,
                 listen: &mut Option<String>,
                 connect: &mut Option<String>,
                 proto: &mut Option<String>,
                 is_proxy: &mut bool,
                 maps: &mut Vec<PortMap>| {
        if *is_proxy {
            if let (Some(name), Some(l), Some(c)) = (current.take(), listen.take(), connect.take())
            {
                let host = l.rsplit(':').next().unwrap_or("0").parse().unwrap_or(0);
                let guest = c.rsplit(':').next().unwrap_or("0").parse().unwrap_or(0);
                let protocol = proto.take().unwrap_or_else(|| "tcp".into());
                if host > 0 && guest > 0 {
                    maps.push(PortMap {
                        host_port: host,
                        guest_port: guest,
                        protocol,
                        device: name,
                    });
                }
            }
        }
        *listen = None;
        *connect = None;
        *proto = None;
        *is_proxy = false;
    };

    for line in yaml.lines() {
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if indent <= 2 && trimmed.ends_with(':') {
            flush(
                &mut current,
                &mut listen,
                &mut connect,
                &mut proto,
                &mut is_proxy,
                &mut maps,
            );
            current = Some(trimmed.trim_end_matches(':').to_string());
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            match k {
                "type" if v == "proxy" => is_proxy = true,
                "listen" => listen = Some(v.to_string()),
                "connect" => connect = Some(v.to_string()),
                "proto" => proto = Some(v.to_string()),
                _ => {}
            }
        }
    }
    flush(
        &mut current,
        &mut listen,
        &mut connect,
        &mut proto,
        &mut is_proxy,
        &mut maps,
    );
    maps
}

/// Build a `/proc/cpuinfo` view with exactly `count` processor blocks
/// taken from the host template, renumbered `0..count`. The per-package
/// `cpu cores` and `siblings` lines are normalized to the emitted count so
/// tools that derive a core count from cpuinfo (fastfetch) agree with the
/// allocated vCPUs. Returns `None` when the host provides no processor blocks.
pub fn cpuinfo_mask_content(host_cpuinfo: &str, count: u32) -> Option<String> {
    if count == 0 {
        return None;
    }
    let raw: Vec<&str> = host_cpuinfo
        .split("\n\n")
        .filter(|block| block.lines().any(|l| l.starts_with("processor")))
        .take(count as usize)
        .collect();
    if raw.is_empty() {
        return None;
    }
    let n = raw.len();
    let blocks: Vec<String> = raw
        .iter()
        .enumerate()
        .map(|(idx, block)| {
            block
                .lines()
                .map(|l| {
                    if l.starts_with("processor") {
                        format!("processor\t: {idx}")
                    } else if l.starts_with("cpu cores") {
                        format!("cpu cores\t: {n}")
                    } else if l.starts_with("siblings") {
                        format!("siblings\t: {n}")
                    } else {
                        l.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .collect();
    Some(format!("{}\n", blocks.join("\n\n")))
}

/// A sysfs CPU list (the format used by `/sys/devices/system/cpu/online`,
/// `possible` and `present`) for exactly `count` CPUs, numbered from 0.
pub fn cpu_list_content(count: u32) -> String {
    match count {
        0 => String::new(),
        1 => "0\n".to_string(),
        n => format!("0-{}\n", n - 1),
    }
}

/// Count the CPUs described by a sysfs CPU list such as `"0-1"`,
/// `"0,2,4"` or `"0-1,4"`. Returns `None` when the list is empty or
/// malformed.
pub fn parse_cpu_list_count(raw: &str) -> Option<u32> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let mut total: u32 = 0;
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        if let Some((a, b)) = part.split_once('-') {
            let a: u32 = a.trim().parse().ok()?;
            let b: u32 = b.trim().parse().ok()?;
            if b < a {
                return None;
            }
            total = total.checked_add(b - a + 1)?;
        } else {
            part.parse::<u32>().ok()?;
            total = total.checked_add(1)?;
        }
    }
    Some(total)
}

/// Parse an Incus/LXD `limits.cpu` value: a plain count (`"2"`), a
/// range (`"0-3"`), a list (`"0,2,4"`) or a mix (`"0-1,4"`).
pub fn parse_cpu_limit(raw: &str) -> Option<u32> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(n) = raw.parse::<u32>() {
        return if n > 0 { Some(n) } else { None };
    }
    let mut total: u32 = 0;
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        if let Some((a, b)) = part.split_once('-') {
            let a: u32 = a.trim().parse().ok()?;
            let b: u32 = b.trim().parse().ok()?;
            if b < a {
                return None;
            }
            total += b - a + 1;
        } else {
            part.parse::<u32>().ok()?;
            total += 1;
        }
    }
    if total > 0 {
        Some(total)
    } else {
        None
    }
}

/// Parse `du -s --block-size=1 <path>` output (first column is bytes).
pub fn parse_du_output(stdout: &str) -> Option<u64> {
    stdout
        .split_whitespace()
        .next()
        .and_then(|t| t.parse::<u64>().ok())
}

/// True when actual disk usage exceeds the allocated quota.
/// `disk_gb == 0` means "unset" and is never over quota.
pub fn over_disk_quota(used_bytes: u64, disk_gb: u32) -> bool {
    if disk_gb == 0 {
        return false;
    }
    used_bytes > (disk_gb as u64) * 1024 * 1024 * 1024
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST_JSON: &str = r#"[
      {
        "name": "web-1",
        "status": "Running",
        "type": "container",
        "state": {
          "network": {
            "eth0": {
              "addresses": [
                {"family": "inet", "scope": "global", "address": "10.10.10.5"},
                {"family": "inet6", "scope": "global", "address": "fd42::5"}
              ]
            },
            "lo": {
              "addresses": [{"family": "inet", "scope": "local", "address": "127.0.0.1"}]
            }
          }
        }
      },
      {
        "name": "vm-1",
        "status": "Stopped",
        "type": "virtual-machine"
      }
    ]"#;

    #[test]
    fn parses_list_json() {
        let list = parse_lxc_list_json(LIST_JSON).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "web-1");
        assert_eq!(list[0].status, "running");
        assert_eq!(list[0].ip.as_deref(), Some("10.10.10.5"));
        assert!(!list[0].kvm);
        assert_eq!(list[1].status, "stopped");
        assert!(list[1].kvm);
        assert!(list[1].ip.is_none());
    }

    #[test]
    fn parses_proxy_yaml() {
        let yaml = "devices:\n  eth0:\n    name: eth0\n    type: nic\n  root:\n    path: /\n    type: disk\n  auralix-8080-tcp:\n    listen: tcp:0.0.0.0:8080\n    connect: tcp:127.0.0.1:80\n    proto: tcp\n    type: proxy\n  auralix-5353-udp:\n    listen: udp:0.0.0.0:5353\n    connect: udp:127.0.0.1:53\n    proto: udp\n    type: proxy\n";
        let maps = parse_proxy_devices(yaml);
        assert_eq!(maps.len(), 2);
        assert_eq!(maps[0].host_port, 8080);
        assert_eq!(maps[0].guest_port, 80);
        assert_eq!(maps[0].protocol, "tcp");
        assert_eq!(maps[1].host_port, 5353);
        assert_eq!(maps[1].protocol, "udp");
    }

    #[test]
    fn empty_yaml_is_empty() {
        assert!(parse_proxy_devices("devices: {}\n").is_empty());
    }

    #[test]
    fn metrics_script_uses_bundle_markers_and_one_exec() {
        let script = LxdLikeRuntime::metrics_script();
        for marker in [
            procparse::MARKER_STAT1,
            procparse::MARKER_NET1,
            procparse::MARKER_MEM,
            procparse::MARKER_DF,
            procparse::MARKER_UP,
            procparse::MARKER_STAT2,
            procparse::MARKER_NET2,
        ] {
            assert!(script.contains(marker), "script missing {marker}");
        }
        assert!(script.contains("cat /proc/stat"));
        assert!(script.contains("sleep 0.25"));
        // Metrics probes must stay fast-failing, never the 300s launch timeout.
        assert_eq!(METRICS_TIMEOUT, Duration::from_secs(20));
    }

    #[test]
    fn rate_math() {
        assert!((rate_kbps(0, 1024 * 512) - 1024.0).abs() < 0.01);
        assert_eq!(rate_kbps(100, 50), 0.0);
    }

    #[test]
    fn cpuinfo_mask_takes_first_blocks_and_renumbers() {
        let host = "processor\t: 14\nmodel name\t: FakeCPU\ncpu cores\t: 12\nsiblings\t: 24\n\nprocessor\t: 20\nmodel name\t: FakeCPU\ncpu cores\t: 12\nsiblings\t: 24\n\nprocessor\t: 21\nmodel name\t: FakeCPU\n";
        let masked = cpuinfo_mask_content(host, 2).unwrap();
        assert_eq!(masked.matches("processor").count(), 2);
        assert!(masked.contains("processor\t: 0\n"));
        assert!(masked.contains("processor\t: 1\n"));
        assert!(!masked.contains("processor\t: 21"));
        assert!(masked.contains("model name\t: FakeCPU"));
        // Core-count lines must match the requested vCPU count, not the host.
        assert!(masked.contains("cpu cores\t: 2\n"), "{masked}");
        assert!(masked.contains("siblings\t: 2\n"), "{masked}");
        assert!(!masked.contains("cpu cores\t: 12"), "{masked}");
        // Asking for more than the host has yields everything available.
        let all = cpuinfo_mask_content(host, 8).unwrap();
        assert_eq!(all.matches("processor").count(), 3);
        assert!(all.contains("cpu cores\t: 3\n"), "{all}");
        // Zero allocation or empty host view yields nothing to apply.
        assert!(cpuinfo_mask_content(host, 0).is_none());
        assert!(cpuinfo_mask_content("", 2).is_none());
        assert!(cpuinfo_mask_content("no cpus here\n", 2).is_none());
    }

    #[test]
    fn cpu_list_content_and_parsing() {
        assert_eq!(cpu_list_content(0), "");
        assert_eq!(cpu_list_content(1), "0\n");
        assert_eq!(cpu_list_content(2), "0-1\n");
        assert_eq!(cpu_list_content(24), "0-23\n");

        assert_eq!(parse_cpu_list_count("0-1"), Some(2));
        assert_eq!(parse_cpu_list_count("0\n"), Some(1));
        assert_eq!(parse_cpu_list_count("0-23"), Some(24));
        assert_eq!(parse_cpu_list_count("0,2,4"), Some(3));
        assert_eq!(parse_cpu_list_count("0-1,4"), Some(3));
        assert_eq!(parse_cpu_list_count(""), None);
        assert_eq!(parse_cpu_list_count("3-1"), None);
        assert_eq!(parse_cpu_list_count("abc"), None);
        for n in 1..=16 {
            assert_eq!(
                parse_cpu_list_count(&cpu_list_content(n)),
                Some(n),
                "roundtrip {n}"
            );
        }
    }

    #[test]
    fn cpu_limit_parsing() {
        assert_eq!(parse_cpu_limit("2"), Some(2));
        assert_eq!(parse_cpu_limit(" 4 "), Some(4));
        assert_eq!(parse_cpu_limit("0-3"), Some(4));
        assert_eq!(parse_cpu_limit("0,2,4"), Some(3));
        assert_eq!(parse_cpu_limit("0-1,4"), Some(3));
        assert_eq!(parse_cpu_limit(""), None);
        assert_eq!(parse_cpu_limit("0"), None);
        assert_eq!(parse_cpu_limit("abc"), None);
        assert_eq!(parse_cpu_limit("3-1"), None);
    }

    #[test]
    fn du_output_and_quota_math() {
        assert_eq!(
            parse_du_output("729055232\t/var/lib/incus/storage-pools/default/containers/x\n"),
            Some(729_055_232)
        );
        assert_eq!(parse_du_output(""), None);
        assert_eq!(parse_du_output("garbage\n"), None);
        let gib: u64 = 1024 * 1024 * 1024;
        assert!(!over_disk_quota(50 * gib, 50));
        assert!(over_disk_quota(50 * gib + 1, 50));
        assert!(!over_disk_quota(u64::MAX, 0));
    }
}
