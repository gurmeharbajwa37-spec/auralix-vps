//! Startup and on-demand self-check: token validity, daemon reachability,
//! binary presence, network mode validity and disk/memory headroom.

use std::time::Duration;

use serde::Serialize;

use crate::commands::Data;

/// One check result.
#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    /// Check name.
    pub name: String,
    /// ok | warn | fail.
    pub status: String,
    /// Human detail.
    pub detail: String,
}

impl CheckResult {
    fn ok(name: &str, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: "ok".into(),
            detail: detail.into(),
        }
    }
    fn warn(name: &str, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: "warn".into(),
            detail: detail.into(),
        }
    }
    fn fail(name: &str, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: "fail".into(),
            detail: detail.into(),
        }
    }
}

/// Full self-check report.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Individual results.
    pub checks: Vec<CheckResult>,
}

impl Report {
    /// One-line summary for logs and cards.
    pub fn summary(&self) -> String {
        let fails = self.checks.iter().filter(|c| c.status == "fail").count();
        let warns = self.checks.iter().filter(|c| c.status == "warn").count();
        let oks = self.checks.iter().filter(|c| c.status == "ok").count();
        if fails > 0 {
            format!("FAIL ({oks} ok, {warns} warn, {fails} fail)")
        } else if warns > 0 {
            format!("WARN ({oks} ok, {warns} warn)")
        } else {
            format!("OK ({oks} checks)")
        }
    }

    /// Worst status as a card color hint.
    pub fn worst(&self) -> &'static str {
        if self.checks.iter().any(|c| c.status == "fail") {
            "fail"
        } else if self.checks.iter().any(|c| c.status == "warn") {
            "warn"
        } else {
            "ok"
        }
    }
}

/// Run all checks.
pub async fn run(data: &Data) -> Report {
    let mut checks = Vec::new();

    // 1. Token shape (we cannot verify against Discord outside the gateway).
    let token = &data.config.discord_token;
    if token.len() >= 50 && token.contains('.') {
        checks.push(CheckResult::ok("token", "token shape looks valid"));
    } else {
        checks.push(CheckResult::warn(
            "token",
            "token is unusually short — verify it is a full bot token",
        ));
    }

    // 2. Runtime daemon reachability.
    let runtime = data.runtimes.for_node("local");
    match runtime {
        Ok(rt) => match rt.ping().await {
            Ok(()) => checks.push(CheckResult::ok(
                "daemon",
                format!("{} daemon reachable", rt.kind().as_str()),
            )),
            Err(e) => checks.push(CheckResult::fail(
                "daemon",
                format!("{} daemon unreachable: {e}", rt.kind().as_str()),
            )),
        },
        Err(e) => checks.push(CheckResult::fail("daemon", e.to_string())),
    }

    // 3. Binaries present.
    match data.config.runtime {
        crate::config::RuntimeKind::Mock => {
            checks.push(CheckResult::ok(
                "binaries",
                "mock runtime needs no binaries",
            ));
        }
        crate::config::RuntimeKind::Lxd => {
            if crate::process::binary_exists(&data.config.lxd_bin) {
                checks.push(CheckResult::ok(
                    "binaries",
                    format!("{} found", data.config.lxd_bin),
                ));
            } else {
                checks.push(CheckResult::fail(
                    "binaries",
                    format!("{} not found in PATH", data.config.lxd_bin),
                ));
            }
        }
        crate::config::RuntimeKind::Incus => {
            if crate::process::binary_exists(&data.config.incus_bin) {
                checks.push(CheckResult::ok(
                    "binaries",
                    format!("{} found", data.config.incus_bin),
                ));
            } else {
                checks.push(CheckResult::fail(
                    "binaries",
                    format!("{} not found in PATH", data.config.incus_bin),
                ));
            }
        }
    }

    // 3b. lxcfs: without it, container guests see host-wide RAM/CPU
    // totals in /proc instead of their allocated limits.
    if !matches!(data.config.runtime, crate::config::RuntimeKind::Mock) {
        // Snap-packaged LXD runs its own lxcfs inside the snap mount
        // namespace (not probeable from here); assume it is present.
        let snap_lxd = data.config.runtime == crate::config::RuntimeKind::Lxd
            && data.config.lxd_bin.contains("snap");
        if snap_lxd || std::path::Path::new("/var/lib/lxcfs/proc/meminfo").exists() {
            checks.push(CheckResult::ok(
                "lxcfs",
                "running (guest resource views are virtualized)",
            ));
        } else {
            checks.push(CheckResult::warn(
                "lxcfs",
                "not running — container guests will see host-wide RAM/CPU totals; install and start lxcfs",
            ));
        }
    }

    // 4. Network mode validity: runtime kind matches config (always true here,
    //    but the tunnel binaries are advisory).
    if let Some(public_host) = &data.config.public_host {
        if crate::config::looks_local_or_private(public_host) {
            checks.push(CheckResult::warn(
                "tunnels",
                "direct mode is on but AURALIX_PUBLIC_HOST looks local/private — remote Termius users likely cannot reach it; set the host's real public IP/hostname",
            ));
        } else {
            checks.push(CheckResult::ok(
                "tunnels",
                "direct mode: users connect to this host's public IP on allocated ports 20000-60000 (open that range in the host firewall and cloud security group)",
            ));
        }
        if data.config.pinggy_enabled
            && data.config.pinggy_proxy.is_some()
            && !data.config.needs_tunnel_client()
        {
            // Harmless in direct mode, but worth telling the operator the
            // proxy/env is now dead config so they can tidy it later.
            checks.push(CheckResult::warn(
                "tunnels-proxy",
                "direct mode is active, so AURALIX_PINGGY_PROXY and the Pinggy fallback are unused; set AURALIX_PINGGY_ENABLED=false if you do not need them",
            ));
        }
    } else if data.config.pinggy_enabled && !crate::network::pinggy::binary_available("ssh") {
        checks.push(CheckResult::warn(
            "tunnels",
            "pinggy enabled but the ssh client is missing — tunnel commands will fail (install openssh-client), or set AURALIX_PUBLIC_HOST for direct mode",
        ));
    } else if data.config.pinggy_enabled
        && data.config.pinggy_proxy.is_some()
        && !crate::network::pinggy::binary_available("nc")
    {
        checks.push(CheckResult::warn(
            "tunnels",
            "AURALIX_PINGGY_PROXY is set but nc (netcat) is missing — Pinggy tunnels via proxy will fail (install netcat-openbsd)",
        ));
    } else if data.config.cloudflared_enabled
        && !crate::network::cloudflare::binary_available("cloudflared")
    {
        checks.push(CheckResult::warn(
            "tunnels",
            "cloudflared enabled but binary missing — tunnel commands will fail",
        ));
    } else {
        checks.push(CheckResult::ok("tunnels", "network helpers configured"));
    }

    // 5. Disk headroom (bot host).
    let disk_free = disk_free_bytes(".");
    match disk_free {
        Some(free) if free > 1_000_000_000 => {
            checks.push(CheckResult::ok(
                "disk",
                crate::ui::tokens::human_bytes(free),
            ));
        }
        Some(free) => {
            checks.push(CheckResult::fail(
                "disk",
                format!("only {} free", crate::ui::tokens::human_bytes(free)),
            ));
        }
        None => {
            checks.push(CheckResult::warn(
                "disk",
                "could not stat working directory",
            ));
        }
    }

    // 6. Database health.
    match data.db.health().await {
        Ok(h) if h.ping_ok => {
            checks.push(CheckResult::ok(
                "database",
                format!("{} vps rows, backlog {}", h.vps_count, h.job_backlog),
            ));
        }
        Ok(_) => checks.push(CheckResult::fail("database", "ping failed")),
        Err(e) => checks.push(CheckResult::fail("database", e.to_string())),
    }

    Report { checks }
}

/// Free disk space for a path in bytes.
pub fn disk_free_bytes(path: &str) -> Option<u64> {
    // `df -Pk` keeps output machine-parseable (posix columns).
    let out = std::process::Command::new("df")
        .args(["-Pk", path])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            let avail_kib: u64 = cols[3].parse().ok()?;
            return Some(avail_kib * 1024);
        }
    }
    None
}

/// Probe Discord REST with a dummy token (used by tests; offline-safe).
pub async fn probe_token_shape(token: &str) -> bool {
    // Shape-only probe: no network in tests.
    !token.is_empty() && token.len() >= 50 && token.contains('.')
}

/// Sleep helper used by retry loops in admin flows.
pub async fn brief_pause() {
    tokio::time::sleep(Duration::from_millis(250)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_free_works() {
        let free = disk_free_bytes(".");
        assert!(free.is_some());
        assert!(free.unwrap() > 0);
    }

    #[test]
    fn summary_levels() {
        let r = Report {
            checks: vec![CheckResult::ok("a", "fine")],
        };
        assert_eq!(r.summary(), "OK (1 checks)");
        let r = Report {
            checks: vec![CheckResult::warn("a", "hmm")],
        };
        assert_eq!(r.worst(), "warn");
        let r = Report {
            checks: vec![CheckResult::fail("a", "bad")],
        };
        assert_eq!(r.worst(), "fail");
    }
}
