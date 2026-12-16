//! Typed, validated configuration loaded from the environment.

use std::collections::HashSet;
use std::time::Duration;

use crate::errors::{AuralixError, Result};
use crate::security::validation;

/// Runtime backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeKind {
    /// In-process mock runtime used for testing and dry runs.
    Mock,
    /// LXD (lxc binary).
    Lxd,
    /// Incus (incus binary).
    Incus,
}

impl RuntimeKind {
    /// Parse from a config string.
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "mock" => Ok(Self::Mock),
            "lxd" => Ok(Self::Lxd),
            "incus" => Ok(Self::Incus),
            other => Err(AuralixError::Config(format!(
                "unknown runtime '{other}' (expected mock, lxd or incus)"
            ))),
        }
    }

    /// Name used in DB rows and cards.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mock => "mock",
            Self::Lxd => "lxd",
            Self::Incus => "incus",
        }
    }
}

/// Full application configuration. Every value comes from the environment.
#[derive(Debug, Clone)]
pub struct Config {
    /// Discord bot token. Never logged, never embedded in messages.
    pub discord_token: String,
    /// Default command prefix (per-guild prefixes live in the database).
    pub default_prefix: String,
    /// SQLite connection string.
    pub database_url: String,
    /// Run embedded migrations at startup.
    pub auto_migrate: bool,
    /// tracing env filter string.
    pub log_level: String,
    /// User IDs with owner-level permissions.
    pub owner_ids: HashSet<u64>,
    /// Runtime backend for the local node.
    pub runtime: RuntimeKind,
    /// Binary for LXD.
    pub lxd_bin: String,
    /// Binary for Incus.
    pub incus_bin: String,
    /// Timeout for external runtime commands.
    pub runtime_timeout: Duration,
    /// Free deploy switch (persisted override may disable it).
    pub free_deploy: bool,
    /// Per-user concurrent VPS limit.
    pub free_deploy_limit: u32,
    /// Global slot cap.
    pub global_slot_cap: u32,
    /// Default resources.
    pub default_cpu: u32,
    pub default_memory_mb: u32,
    pub default_disk_gb: u32,
    /// Hard maximums.
    pub max_cpu: u32,
    pub max_memory_mb: u32,
    pub max_disk_gb: u32,
    /// Expiration policy.
    pub expire_default_days: i64,
    pub expire_warning_days: i64,
    pub expire_sweep_secs: u64,
    /// AI / auto-heal policy.
    pub ai_enabled: bool,
    pub ai_interval_secs: u64,
    pub ai_max_vps_per_cycle: u32,
    pub ai_cooldown_secs: u64,
    pub openai_api_key: Option<String>,
    pub openai_model: String,
    /// Optional internal health endpoint.
    pub health_enabled: bool,
    pub health_bind: String,
    /// Public host (IP or hostname) of this bot host.
    ///
    /// When set, SSH/port exposure needs no third-party tunnel service at
    /// all: each guest port is forwarded to a stable high host port
    /// (20000–60000) that Incus already listens on, and users connect
    /// straight to `<public_host>:<allocated_port>` (e.g. in Termius).
    /// This scales to any number of VPS/users, costs nothing, and the
    /// address never expires. Set `AURALIX_PINGGY_ENABLED=false` then if
    /// you do not want the Pinggy fallback enabled.
    pub public_host: Option<String>,
    /// Tunnel helpers.
    pub pinggy_enabled: bool,
    /// Optional SOCKS5 `host:port` (e.g. a local Tor proxy `127.0.0.1:9050`)
    /// used to reach the Pinggy edge when direct egress to it is blocked.
    pub pinggy_proxy: Option<String>,
    pub cloudflared_enabled: bool,
    /// Delete command messages containing secrets.
    pub delete_secret_messages: bool,
    /// Brand text used in card footers.
    pub brand: String,
    /// Optional animated icon (public URL) rendered as the author icon beside
    /// every card title. Sourced from `AURALIX_BRAND_ICON_URL`; when unset the
    /// cards simply render without an icon.
    pub brand_icon_url: Option<String>,
}

impl Config {
    /// Load configuration from the environment, validating every field.
    pub fn from_env() -> Result<Self> {
        let prefix = env_str("AURALIX_PREFIX", "&");
        validation::validate_prefix(&prefix).map_err(|e| AuralixError::Config(e.to_string()))?;

        let discord_token = std::env::var("DISCORD_TOKEN")
            .map_err(|_| AuralixError::Config("DISCORD_TOKEN is required (set it in .env)".into()))?
            .trim()
            .to_string();
        if discord_token.is_empty() {
            return Err(AuralixError::Config(
                "DISCORD_TOKEN is empty; provide a bot token".into(),
            ));
        }

        let owner_ids = env_str("AURALIX_OWNER_IDS", "")
            .split(',')
            .filter_map(|s| s.trim().parse::<u64>().ok())
            .collect();

        let database_url = env_str("AURALIX_DATABASE_URL", "sqlite://data/auralix.db");
        if !database_url.starts_with("sqlite://") && !database_url.starts_with("sqlite:") {
            return Err(AuralixError::Config(
                "AURALIX_DATABASE_URL must be a sqlite:// URL".into(),
            ));
        }

        let health_bind = env_str("AURALIX_HEALTH_BIND", "127.0.0.1:8081");
        if !health_bind.contains(':') {
            return Err(AuralixError::Config(
                "AURALIX_HEALTH_BIND must be host:port".into(),
            ));
        }

        let cfg = Self {
            discord_token,
            default_prefix: prefix,
            database_url,
            auto_migrate: env_bool("AURALIX_AUTO_MIGRATE", true),
            log_level: env_str("AURALIX_LOG_LEVEL", "info"),
            owner_ids,
            runtime: RuntimeKind::parse(&env_str("AURALIX_RUNTIME", "mock"))?,
            lxd_bin: env_str("AURALIX_LXD_BIN", "lxc"),
            incus_bin: env_str("AURALIX_INCUS_BIN", "incus"),
            runtime_timeout: Duration::from_secs(env_u64("AURALIX_RUNTIME_TIMEOUT_SECS", 60)),
            free_deploy: env_bool("AURALIX_FREE_DEPLOY", true),
            free_deploy_limit: env_u64("AURALIX_FREE_DEPLOY_LIMIT", 2) as u32,
            global_slot_cap: env_u64("AURALIX_GLOBAL_SLOT_CAP", 20) as u32,
            default_cpu: env_u64("AURALIX_DEFAULT_CPU", 2) as u32,
            default_memory_mb: env_u64("AURALIX_DEFAULT_MEMORY_MB", 2048) as u32,
            default_disk_gb: env_u64("AURALIX_DEFAULT_DISK_GB", 20) as u32,
            max_cpu: env_u64("AURALIX_MAX_CPU", 8) as u32,
            max_memory_mb: env_u64("AURALIX_MAX_MEMORY_MB", 16384) as u32,
            max_disk_gb: env_u64("AURALIX_MAX_DISK_GB", 200) as u32,
            expire_default_days: env_u64("AURALIX_EXPIRE_DEFAULT_DAYS", 30) as i64,
            expire_warning_days: env_u64("AURALIX_EXPIRE_WARNING_DAYS", 1) as i64,
            expire_sweep_secs: env_u64("AURALIX_EXPIRE_SWEEP_SECS", 900),
            ai_enabled: env_bool("AURALIX_AI_ENABLED", true),
            ai_interval_secs: env_u64("AURALIX_AI_INTERVAL_SECS", 600),
            ai_max_vps_per_cycle: env_u64("AURALIX_AI_MAX_VPS_PER_CYCLE", 3) as u32,
            ai_cooldown_secs: env_u64("AURALIX_AI_COOLDOWN_SECS", 900),
            openai_api_key: std::env::var("AURALIX_OPENAI_API_KEY")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
            openai_model: env_str("AURALIX_OPENAI_MODEL", "gpt-4o-mini"),
            health_enabled: env_bool("AURALIX_HEALTH_ENABLED", false),
            health_bind,
            public_host: std::env::var("AURALIX_PUBLIC_HOST")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
            pinggy_enabled: env_bool("AURALIX_PINGGY_ENABLED", true),
            pinggy_proxy: std::env::var("AURALIX_PINGGY_PROXY")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
            cloudflared_enabled: env_bool("AURALIX_CLOUDFLARED_ENABLED", true),
            delete_secret_messages: env_bool("AURALIX_DELETE_SECRET_MESSAGES", true),
            brand: env_str("AURALIX_BRAND", "Auralix VPS"),
            brand_icon_url: std::env::var("AURALIX_BRAND_ICON_URL")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Cross-field validation.
    pub fn validate(&self) -> Result<()> {
        if self.free_deploy_limit == 0 {
            return Err(AuralixError::Config(
                "AURALIX_FREE_DEPLOY_LIMIT must be >= 1".into(),
            ));
        }
        if self.global_slot_cap == 0 {
            return Err(AuralixError::Config(
                "AURALIX_GLOBAL_SLOT_CAP must be >= 1".into(),
            ));
        }
        if let Some(host) = &self.public_host {
            if !validate_public_host(host) {
                return Err(AuralixError::Config(
                    "AURALIX_PUBLIC_HOST must be a bare hostname or IPv4 address (no scheme, port or spaces), e.g. 203.0.113.10 or vps.example.com".into(),
                ));
            }
        }
        if let Some(proxy) = &self.pinggy_proxy {
            let valid = proxy.split_once(':').is_some_and(|(host, port)| {
                !host.is_empty()
                    && host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
                    && port.parse::<u16>().is_ok_and(|p| p > 0)
            });
            if !valid {
                return Err(AuralixError::Config(
                    "AURALIX_PINGGY_PROXY must be a SOCKS5 host:port like 127.0.0.1:9050".into(),
                ));
            }
        }
        if let Some(url) = &self.brand_icon_url {
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err(AuralixError::Config(
                    "AURALIX_BRAND_ICON_URL must be an http(s) URL pointing at the icon image"
                        .into(),
                ));
            }
        }
        if self.default_cpu == 0 || self.default_memory_mb == 0 || self.default_disk_gb == 0 {
            return Err(AuralixError::Config(
                "default CPU/memory/disk must be >= 1".into(),
            ));
        }
        if self.default_cpu > self.max_cpu
            || self.default_memory_mb > self.max_memory_mb
            || self.default_disk_gb > self.max_disk_gb
        {
            return Err(AuralixError::Config(
                "default resources exceed configured maximums".into(),
            ));
        }
        if self.expire_default_days <= 0 {
            return Err(AuralixError::Config(
                "AURALIX_EXPIRE_DEFAULT_DAYS must be positive".into(),
            ));
        }
        Ok(())
    }

    /// Active tunnel mode: `"direct"` when a public host IP/hostname is
    /// configured (recommended; unlimited, free, permanent addresses),
    /// otherwise `"pinggy"` when the free Pinggy fallback is enabled,
    /// otherwise `"disabled"`.
    pub fn tunnel_mode(&self) -> &'static str {
        if self.public_host.is_some() {
            "direct"
        } else if self.pinggy_enabled {
            "pinggy"
        } else {
            "disabled"
        }
    }

    /// Whether any public tunnel exposure is available.
    pub fn tunnels_enabled(&self) -> bool {
        self.tunnel_mode() != "disabled"
    }

    /// Whether the tunnel client binary is even needed. Direct mode only
    /// needs the runtime's host→guest forward, never an `ssh` tunnel
    /// process, so a missing `ssh` client must not block it.
    pub fn needs_tunnel_client(&self) -> bool {
        self.tunnel_mode() == "pinggy"
    }
}

/// Validate a bare public hostname or IPv4 address for
/// `AURALIX_PUBLIC_HOST`: no scheme, port, brackets, whitespace or
/// underscores; labels are alphanumeric/hyphen and dot-separated.
pub fn validate_public_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Whether a configured public host looks local/private and therefore
/// probably unreachable for remote Termius users (used by self-check).
pub fn looks_local_or_private(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if h == "localhost"
        || h.starts_with("127.")
        || h.starts_with("10.")
        || h.starts_with("192.168.")
    {
        return true;
    }
    if let Some(second) = h
        .split('.')
        .nth(1)
        .and_then(|part| part.parse::<u32>().ok())
    {
        if h.starts_with("172.") && (16..=31).contains(&second) {
            return true;
        }
    }
    h == "0.0.0.0"
}

fn env_str(key: &str, default: &str) -> String {
    std::env::var(key)
        .unwrap_or_else(|_| default.to_string())
        .trim()
        .to_string()
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => default,
    }
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_kind_parses() {
        assert_eq!(RuntimeKind::parse("mock").unwrap(), RuntimeKind::Mock);
        assert_eq!(RuntimeKind::parse("LXD").unwrap(), RuntimeKind::Lxd);
        assert_eq!(RuntimeKind::parse("incus").unwrap(), RuntimeKind::Incus);
        assert!(RuntimeKind::parse("docker").is_err());
    }

    #[test]
    fn public_host_validation() {
        assert!(validate_public_host("203.0.113.10"));
        assert!(validate_public_host("vps.example.com"));
        assert!(validate_public_host("node-1.example.com"));
        assert!(validate_public_host("xn--nxasmq6b.example.com"));
        assert!(!validate_public_host(""));
        assert!(!validate_public_host("http://203.0.113.10"));
        assert!(!validate_public_host("203.0.113.10:20176"));
        assert!(!validate_public_host("203.0.113.10:22"));
        assert!(!validate_public_host("has space.example.com"));
        assert!(!validate_public_host("[::1]"));
        assert!(!validate_public_host("under_score.example.com"));
        assert!(!validate_public_host("-bad.example.com"));
        assert!(!validate_public_host("bad-.example.com"));
        assert!(!validate_public_host("a..b"));
    }

    #[test]
    fn local_or_private_detection() {
        assert!(looks_local_or_private("127.0.0.1"));
        assert!(looks_local_or_private("localhost"));
        assert!(looks_local_or_private("10.56.163.93"));
        assert!(looks_local_or_private("192.168.1.5"));
        assert!(looks_local_or_private("172.20.0.5"));
        assert!(!looks_local_or_private("172.32.0.5"));
        assert!(!looks_local_or_private("203.0.113.10"));
        assert!(!looks_local_or_private("vps.example.com"));
    }

    #[test]
    fn env_bool_parses() {
        std::env::set_var("AURALIX_TEST_BOOL", "true");
        assert!(env_bool("AURALIX_TEST_BOOL", false));
        std::env::set_var("AURALIX_TEST_BOOL", "nope");
        assert!(!env_bool("AURALIX_TEST_BOOL", true));
    }
}
