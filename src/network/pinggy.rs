//! Public TCP tunnel management (direct host exposure first, Pinggy
//! fallback).
//!
//! Preferred mode — **direct**: when the bot host has a dedicated public
//! IP/hostname (`AURALIX_PUBLIC_HOST`), no third-party tunnel is used at
//! all. The runtime's host→guest port forward already listens on all host
//! interfaces, so the public endpoint is simply
//! `<public_host>:<allocated_host_port>`: free, unlimited across VPSs,
//! stable across restarts, and no expiry. See
//! [`Endpoint::direct`].
//!
//! Fallback mode — **Pinggy/Serveo**: a long-lived `ssh -T` session to a
//! tunnel edge with a remote forward (`-R 0:127.0.0.1:<local_port>`).
//! Pinggy's free TCP endpoint
//! (`tcp@free.pinggy.io`) answers with a `tcp://<host>.pinggy.link:<port>`
//! address; Serveo's free TCP forwarding (`ssh -R 0:... serveo.net`) is used
//! automatically when Pinggy cannot be reached from this host. The public
//! `host:port` endpoint is a secret-ish credential (anyone holding it can
//! reach the guest service), so it is only ever returned to the caller for
//! DM delivery — never logged or audited.
//!
//! Everything runs via `tokio::process::Command` argument vectors; no shell
//! strings are built.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Child;
use tokio::sync::mpsc;

use crate::errors::{AuralixError, Result};
use crate::process;

/// Provider attempt order for one tunnel request: Pinggy first (it is the
/// only free provider found to reliably serve raw TCP from this host),
/// retried once — a fresh attempt usually lands on a fresh Tor circuit,
/// which fixes the intermittent "one slow circuit ate the whole timeout"
/// failure — then Serveo as a last resort.
fn provider_attempts() -> [&'static Provider; 3] {
    [&PINGGY, &PINGGY, &SERVEO]
}

/// How long a tunnel session may live before it is reaped.
pub const TUNNEL_TTL_SECS: u64 = 6 * 3600;

/// A public tunnel endpoint (`host:port`) handed to users for Termius etc.
#[derive(Debug, Clone, PartialEq)]
pub struct Endpoint {
    /// Tunnel provider (`Direct`, `Pinggy` or `Serveo`).
    pub provider: String,
    /// Public hostname clients connect to.
    pub host: String,
    /// Public TCP port clients connect to.
    pub port: u16,
}

impl Endpoint {
    /// Endpoint for direct exposure on a host with a dedicated public
    /// IP/hostname: the runtime forward already listens on the host's
    /// ports, so no tunnel process is needed.
    pub fn direct(host: &str, port: u16) -> Self {
        Self {
            provider: "Direct".to_string(),
            host: host.to_string(),
            port,
        }
    }

    /// Whether this endpoint came from direct host exposure.
    pub fn is_direct(&self) -> bool {
        self.provider == "Direct"
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// Non-secret tunnel metadata (safe for status cards and audit logs).
#[derive(Debug, Clone)]
pub struct TunnelInfo {
    /// Provider name.
    pub provider: String,
    /// Guest port being exposed.
    pub guest_port: u16,
    /// Unix timestamp when the tunnel started.
    pub started_at: i64,
}

/// Status of the tunnel integration.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PinggyStatus {
    /// Tunnel client (`ssh`) found in PATH.
    pub binary_present: bool,
    /// Binary used.
    pub binary: String,
    /// Whether tunnels are enabled in config.
    pub enabled: bool,
    /// Active tunnel count tracked by this process.
    pub active_tunnels: usize,
}

struct TunnelRecord {
    id: u64,
    provider: String,
    guest_port: u16,
    started_at: i64,
    child: std::sync::Arc<tokio::sync::Mutex<Child>>,
}

fn registry() -> &'static Mutex<HashMap<String, TunnelRecord>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, TunnelRecord>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_registry() -> std::sync::MutexGuard<'static, HashMap<String, TunnelRecord>> {
    match registry().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Check whether a binary is available.
pub fn binary_available(bin: &str) -> bool {
    process::binary_exists(bin)
}

/// Whether the tunnel client is available. Tunnels run over the system
/// `ssh` client (Pinggy's documented SSH method), so the separate `pinggy`
/// CLI binary is not required.
pub fn available() -> bool {
    binary_available("ssh")
}

/// Report current status.
pub fn status(bin: &str, enabled: bool, active: usize) -> PinggyStatus {
    PinggyStatus {
        binary_present: binary_available(bin),
        binary: bin.to_string(),
        enabled,
        active_tunnels: active,
    }
}

/// Probe a binary with a short-lived run (used by self-check).
pub async fn probe(bin: &str) -> Result<String> {
    if !binary_available(bin) {
        return Err(AuralixError::not_found(format!(
            "'{bin}' is not installed or not in PATH"
        )));
    }
    let out = process::run(bin, &["--version"], Duration::from_secs(10)).await?;
    Ok(out.tail(120))
}

/// Tunnel provider description.
struct Provider {
    name: &'static str,
    /// ssh destination argument (`user@host` or bare host).
    destination: &'static str,
    /// ssh server port (`-p`), when not the default 22.
    server_port: Option<u16>,
    /// Seconds to wait for the public endpoint line.
    timeout_secs: u64,
}

const PINGGY: Provider = Provider {
    name: "Pinggy",
    destination: "tcp@free.pinggy.io",
    server_port: Some(443),
    // Direct connections answer (or hang) fast; 12s is ample on a healthy
    // network and fails quickly when the edge is unreachable.
    timeout_secs: 12,
};

/// Tunnel timeout when a SOCKS5 proxy (e.g. Tor) carries the connection:
/// circuit building makes the handshake slower than a direct connection,
/// but a healthy circuit answers in a few seconds. Two attempts at this
/// timeout beat one long attempt: a congested circuit rarely recovers,
/// while a retry usually gets a fresh one.
const PROXY_TIMEOUT_SECS: u64 = 25;

const SERVEO: Provider = Provider {
    name: "Serveo",
    destination: "serveo.net",
    server_port: None,
    timeout_secs: 15,
};

/// Build the `ssh` argument vector for a tunnel to `local_port` on this
/// host. No shell strings are used. When `proxy` is `Some("host:port")`
/// (SOCKS5, e.g. local Tor), the Pinggy connection is routed through it via
/// `nc -X 5` — used when this host's direct egress to Pinggy's edge is
/// blocked. `-4` + `ConnectionAttempts=1` keep unreachable edges failing
/// fast instead of hanging through address retries.
pub fn ssh_args(provider_name: &str, local_port: u16, proxy: Option<&str>) -> Vec<String> {
    let (destination, server_port) = match provider_name {
        "Serveo" => (SERVEO.destination, SERVEO.server_port),
        _ => (PINGGY.destination, PINGGY.server_port),
    };
    let mut args: Vec<String> = vec![
        "-T".into(),
        "-4".into(),
        "-o".into(),
        "StrictHostKeyChecking=no".into(),
        "-o".into(),
        "UserKnownHostsFile=/dev/null".into(),
        "-o".into(),
        "LogLevel=ERROR".into(),
        "-o".into(),
        "ServerAliveInterval=20".into(),
        "-o".into(),
        "ServerAliveCountMax=3".into(),
        "-o".into(),
        "TCPKeepAlive=yes".into(),
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-o".into(),
        "ConnectTimeout=15".into(),
        "-o".into(),
        "ConnectionAttempts=1".into(),
        "-o".into(),
        "PreferredAuthentications=keyboard-interactive,password".into(),
        "-o".into(),
        "PubkeyAuthentication=no".into(),
    ];
    if provider_name != "Serveo" {
        if let Some(proxy) = proxy {
            args.push("-o".into());
            args.push(format!("ProxyCommand=nc -X 5 -x {proxy} %h %p"));
        }
    }
    if let Some(port) = server_port {
        args.push("-p".into());
        args.push(port.to_string());
    }
    args.push("-R".into());
    args.push(format!("0:127.0.0.1:{local_port}"));
    args.push(destination.into());
    args
}

fn split_host_port(token: &str) -> Option<(String, u16)> {
    let (host, port) = token.rsplit_once(':')?;
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

/// Extract a public `host:port` endpoint from tunnel-client output.
fn parse_endpoint(text: &str, provider: &str) -> Option<Endpoint> {
    let tokens = text.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | '|' | '\u{1b}')
    });
    for token in tokens {
        let clean = token.trim_matches(|c| matches!(c, '[' | ']' | '(' | ')' | ',' | ';'));
        let candidate = clean.strip_prefix("tcp://").unwrap_or(clean);
        let candidate = candidate.split('/').next().unwrap_or(candidate);
        let Some((host, port)) = split_host_port(candidate) else {
            continue;
        };
        let accepted = match provider {
            "Serveo" => {
                host.ends_with("serveo.net")
                    || host.ends_with("serveousercontent.com")
                    || host == "serveo.net"
            }
            // Direct: `<id>.a.pinggy.link`. Via Tor exit: `<id>-<exit-ip>.run.pinggy-free.link`.
            _ => host.ends_with("pinggy.link") || host.ends_with("pinggy-free.link"),
        };
        if accepted {
            return Some(Endpoint {
                provider: provider.to_string(),
                host,
                port,
            });
        }
    }
    None
}

/// Parse a Pinggy endpoint (`tcp://<host>.pinggy.link:<port>` style lines).
pub fn parse_pinggy_endpoint(text: &str) -> Option<Endpoint> {
    parse_endpoint(text, PINGGY.name)
}

/// Parse a Serveo endpoint (`<host>.serveo.net:<port>` style lines).
pub fn parse_serveo_endpoint(text: &str) -> Option<Endpoint> {
    parse_endpoint(text, SERVEO.name)
}

fn parse_with(provider: &Provider, text: &str) -> Option<Endpoint> {
    parse_endpoint(text, provider.name)
}

/// Tail of tunnel-client output for error messages (control chars removed).
fn output_tail(text: &str, max: usize) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() > max {
        let cut = trimmed.len() - max;
        let mut idx = cut;
        while idx < trimmed.len() && !trimmed.is_char_boundary(idx) {
            idx += 1;
        }
        trimmed[idx..].to_string()
    } else {
        trimmed.to_string()
    }
}

fn spawn_reader<R>(reader: R, tx: mpsc::UnboundedSender<String>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut reader = reader;
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let chunk = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if tx.send(chunk).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Start a public tunnel from `local_port` on this host to the internet.
///
/// `key` identifies the tunnel (usually the VPS id) so an existing tunnel
/// for the same VPS is replaced. Attempts run in [`provider_attempts`]
/// order (Pinggy, Pinggy retry, Serveo). The returned endpoint must only
/// go to the owner (DM).
pub async fn start_tunnel(
    key: &str,
    local_port: u16,
    guest_port: u16,
    proxy: Option<&str>,
) -> Result<Endpoint> {
    stop_tunnel(key).await;
    let mut failures: Vec<String> = Vec::new();
    for provider in provider_attempts() {
        match start_with(provider, key, local_port, guest_port, proxy).await {
            Ok(endpoint) => return Ok(endpoint),
            Err(e) => failures.push(format!("{}: {e}", provider.name)),
        }
    }
    Err(AuralixError::runtime(format!(
        "could not open a public tunnel ({}): {}",
        provider_attempts()
            .iter()
            .map(|p| p.name)
            .collect::<Vec<_>>()
            .join(", "),
        failures.join("; ")
    )))
}

async fn start_with(
    provider: &Provider,
    key: &str,
    local_port: u16,
    guest_port: u16,
    proxy: Option<&str>,
) -> Result<Endpoint> {
    let mut command = tokio::process::Command::new("ssh");
    command
        .args(ssh_args(provider.name, local_port, proxy))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|e| {
        AuralixError::runtime(format!(
            "failed to start {} tunnel client: {e}",
            provider.name
        ))
    })?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (Some(stdout), Some(stderr)) = (stdout, stderr) else {
        let _ = child.kill().await;
        return Err(AuralixError::runtime(format!(
            "{} tunnel client produced no output stream",
            provider.name
        )));
    };
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    spawn_reader(stdout, tx.clone());
    spawn_reader(stderr, tx);

    let child = std::sync::Arc::new(tokio::sync::Mutex::new(child));
    let timeout_secs = if proxy.is_some() && provider.name == PINGGY.name {
        PROXY_TIMEOUT_SECS
    } else {
        provider.timeout_secs
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let mut buffer = String::new();
    let mut found: Option<Endpoint> = None;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, rx.recv()).await {
            Ok(Some(chunk)) => {
                buffer.push_str(&chunk);
                if buffer.len() > 8192 {
                    let mut idx = buffer.len() - 4096;
                    while idx < buffer.len() && !buffer.is_char_boundary(idx) {
                        idx += 1;
                    }
                    buffer.drain(..idx);
                }
                if let Some(endpoint) = parse_with(provider, &buffer) {
                    found = Some(endpoint);
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }

    match found {
        Some(endpoint) => {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let started_at = chrono::Utc::now().timestamp();
            {
                let mut reg = lock_registry();
                reg.insert(
                    key.to_string(),
                    TunnelRecord {
                        id,
                        provider: provider.name.to_string(),
                        guest_port,
                        started_at,
                        child: std::sync::Arc::clone(&child),
                    },
                );
            }
            let key_owned = key.to_string();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(TUNNEL_TTL_SECS), async {
                    while rx.recv().await.is_some() {}
                })
                .await;
                {
                    let mut guard = child.lock().await;
                    let _ = guard.kill().await;
                    let _ = guard.wait().await;
                }
                let mut reg = lock_registry();
                let is_current = reg.get(&key_owned).is_some_and(|r| r.id == id);
                if is_current {
                    reg.remove(&key_owned);
                }
            });
            Ok(endpoint)
        }
        None => {
            {
                let mut guard = child.lock().await;
                let _ = guard.kill().await;
                let _ = guard.wait().await;
            }
            let tail = output_tail(&buffer, 200);
            Err(AuralixError::runtime(if tail.is_empty() {
                format!(
                    "{} did not return a public address within {}s (edge unreachable from this host?)",
                    provider.name, timeout_secs
                )
            } else {
                format!("{}: {tail}", provider.name)
            }))
        }
    }
}

/// Stop the tunnel registered under `key`, if any.
pub async fn stop_tunnel(key: &str) {
    let record = {
        let mut reg = lock_registry();
        reg.remove(key)
    };
    if let Some(record) = record {
        let mut guard = record.child.lock().await;
        let _ = guard.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(5), guard.wait()).await;
    }
}

/// Non-secret metadata for an active tunnel.
pub fn active_tunnel(key: &str) -> Option<TunnelInfo> {
    let reg = lock_registry();
    reg.get(key).map(|r| TunnelInfo {
        provider: r.provider.clone(),
        guest_port: r.guest_port,
        started_at: r.started_at,
    })
}

/// Number of tunnels currently tracked by this process.
pub fn active_count() -> usize {
    lock_registry().len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_endpoint_uses_public_host_and_allocated_port() {
        let ep = Endpoint::direct("203.0.113.10", 20176);
        assert!(ep.is_direct());
        assert_eq!(ep.provider, "Direct");
        assert_eq!(ep.to_string(), "203.0.113.10:20176");
        let by_name = Endpoint::direct("vps.example.com", 22444);
        assert_eq!(by_name.to_string(), "vps.example.com:22444");
    }

    #[test]
    fn pinggy_args_target_free_tcp_endpoint() {
        let args = ssh_args("Pinggy", 22022, None);
        assert!(args.contains(&"-T".to_string()));
        assert!(args.contains(&"0:127.0.0.1:22022".to_string()));
        assert!(args.contains(&"tcp@free.pinggy.io".to_string()));
        assert!(args.iter().any(|a| a == "-p"));
        // No shell string is ever built: the destination is a bare argv entry.
        assert_eq!(args.last().map(String::as_str), Some("tcp@free.pinggy.io"));
    }

    #[test]
    fn serveo_args_have_no_server_port() {
        let args = ssh_args("Serveo", 22022, None);
        assert_eq!(args.last().map(String::as_str), Some("serveo.net"));
        assert!(!args.iter().any(|a| a == "-p"));
    }

    #[test]
    fn pinggy_args_route_through_socks5_proxy_when_configured() {
        let args = ssh_args("Pinggy", 22022, Some("127.0.0.1:9050"));
        assert!(args
            .iter()
            .any(|a| a == "ProxyCommand=nc -X 5 -x 127.0.0.1:9050 %h %p"));
        assert!(args.iter().any(|a| a == "ConnectionAttempts=1"));
        // Serveo never gets the proxy (its edge is reachable directly).
        let args = ssh_args("Serveo", 22022, Some("127.0.0.1:9050"));
        assert!(!args.iter().any(|a| a.starts_with("ProxyCommand=")));
        // No proxy configured: no ProxyCommand at all.
        let args = ssh_args("Pinggy", 22022, None);
        assert!(!args.iter().any(|a| a.starts_with("ProxyCommand=")));
    }

    #[test]
    fn parses_tor_exit_pinggy_free_link_lines() {
        // Via a Tor exit the endpoint host is `<id>-<exit-ip>.run.pinggy-free.link`.
        let text = "tcp://shjrb-185-220-101-108.run.pinggy-free.link:32781\n";
        let ep = parse_pinggy_endpoint(text).expect("pinggy-free endpoint");
        assert_eq!(ep.host, "shjrb-185-220-101-108.run.pinggy-free.link");
        assert_eq!(ep.port, 32781);
    }

    #[test]
    fn parses_pinggy_tcp_url_lines() {
        let text = "Welcome to Pinggy!\ntcp://abc123.a.pinggy.link:40527\nready\n";
        let ep = parse_pinggy_endpoint(text).expect("pinggy endpoint");
        assert_eq!(ep.host, "abc123.a.pinggy.link");
        assert_eq!(ep.port, 40527);
        assert_eq!(ep.provider, "Pinggy");
        assert_eq!(ep.to_string(), "abc123.a.pinggy.link:40527");
    }

    #[test]
    fn parses_bare_pinggy_host_port() {
        let ep = parse_pinggy_endpoint("connect to xyz.pinggy.link:12345 now").expect("endpoint");
        assert_eq!(ep.host, "xyz.pinggy.link");
        assert_eq!(ep.port, 12345);
    }

    #[test]
    fn parses_serveo_lines() {
        let text = "Forwarding TCP traffic from foo.serveo.net:18443";
        let ep = parse_serveo_endpoint(text).expect("serveo endpoint");
        assert_eq!(ep.host, "foo.serveo.net");
        assert_eq!(ep.port, 18443);
        assert!(parse_serveo_endpoint("serveo.net is great").is_none());
    }

    #[test]
    fn ignores_unrelated_output() {
        assert!(parse_pinggy_endpoint("connecting to free.pinggy.io port 443").is_none());
        assert!(parse_pinggy_endpoint("tcp://localhost:22").is_none());
        assert!(parse_pinggy_endpoint("").is_none());
        assert!(parse_pinggy_endpoint("host.pinggy.link:notaport").is_none());
    }

    #[test]
    fn attempts_are_pinggy_pinggy_serveo() {
        // Pinggy is retried once (fresh Tor circuit) before the fallback.
        let names: Vec<&str> = provider_attempts().iter().map(|p| p.name).collect();
        assert_eq!(names, vec!["Pinggy", "Pinggy", "Serveo"]);
    }

    #[test]
    fn status_shape() {
        let s = status("ssh", true, 0);
        assert_eq!(s.binary, "ssh");
        assert!(s.enabled);
    }

    #[test]
    fn output_tail_flattens_controls() {
        let tail = output_tail("\u{1b}[31mhello\nworld", 100);
        assert_eq!(tail, "[31mhello world");
        let long = output_tail(&"x".repeat(500), 50);
        assert_eq!(long.len(), 50);
    }
}
