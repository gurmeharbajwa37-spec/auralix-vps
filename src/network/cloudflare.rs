//! Cloudflare tunnel (cloudflared) helpers. Binary-based, no shell strings.

use std::time::Duration;

use crate::errors::{AuralixError, Result};
use crate::process;

/// Status of the cloudflared integration.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CloudflareStatus {
    /// Binary found in PATH.
    pub binary_present: bool,
    /// Binary used.
    pub binary: String,
    /// Enabled in config.
    pub enabled: bool,
}

/// Whether the cloudflared binary exists.
pub fn binary_available(bin: &str) -> bool {
    process::binary_exists(bin)
}

/// Arguments for a quick tunnel to a local port.
pub fn tunnel_args(bin: &str, port: u16) -> Vec<String> {
    vec![
        bin.to_string(),
        "tunnel".into(),
        "--url".into(),
        format!("http://127.0.0.1:{port}"),
        "--no-autoupdate".into(),
    ]
}

/// Status report.
pub fn status(bin: &str, enabled: bool) -> CloudflareStatus {
    CloudflareStatus {
        binary_present: binary_available(bin),
        binary: bin.to_string(),
        enabled,
    }
}

/// Probe the binary (self-check).
pub async fn probe(bin: &str) -> Result<String> {
    if !binary_available(bin) {
        return Err(AuralixError::not_found(format!(
            "'{bin}' is not installed or not in PATH"
        )));
    }
    let out = process::run(bin, &["--version"], Duration::from_secs(15)).await?;
    Ok(out.tail(120))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_shape() {
        let args = tunnel_args("cloudflared", 8080);
        assert_eq!(
            args,
            vec![
                "cloudflared",
                "tunnel",
                "--url",
                "http://127.0.0.1:8080",
                "--no-autoupdate"
            ]
        );
    }

    #[test]
    fn status_shape() {
        let s = status("cloudflared", false);
        assert_eq!(s.binary, "cloudflared");
        assert!(!s.enabled);
    }
}
