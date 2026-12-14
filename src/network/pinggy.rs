//! Pinggy TCP tunnel management (binary-based, argument vectors only).

use std::time::Duration;

use crate::errors::{AuralixError, Result};
use crate::process;

/// Status of the Pinggy integration.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PinggyStatus {
    /// Binary found in PATH.
    pub binary_present: bool,
    /// Binary used.
    pub binary: String,
    /// Whether tunnels are enabled in config.
    pub enabled: bool,
    /// Active tunnel count tracked by this process.
    pub active_tunnels: usize,
}

/// Check whether the pinggy binary is available.
pub fn binary_available(bin: &str) -> bool {
    process::binary_exists(bin)
}

/// Build the argument vector for a tunnel. No shell strings are used.
///
/// `token` may be empty for free tunnels.
pub fn tunnel_args(bin: &str, host: u16, token: &str) -> Vec<String> {
    let mut args = vec![bin.to_string()];
    if token.is_empty() {
        args.push("tcp".into());
    } else {
        args.push("-t".into());
        args.push(token.to_string());
        args.push("tcp".into());
    }
    args.push("-p".into());
    args.push(host.to_string());
    args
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

/// Probe the binary with a short-lived run (used by self-check).
pub async fn probe(bin: &str) -> Result<String> {
    if !binary_available(bin) {
        return Err(AuralixError::not_found(format!(
            "'{bin}' is not installed or not in PATH"
        )));
    }
    let out = process::run(bin, &["--version"], Duration::from_secs(10)).await?;
    Ok(out.tail(120))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_with_token() {
        let args = tunnel_args("/usr/bin/pinggy", 8080, "tok-123");
        assert_eq!(
            args,
            vec!["/usr/bin/pinggy", "-t", "tok-123", "tcp", "-p", "8080"]
        );
    }

    #[test]
    fn args_free() {
        let args = tunnel_args("pinggy", 22, "");
        assert_eq!(args, vec!["pinggy", "tcp", "-p", "22"]);
    }

    #[test]
    fn status_shape() {
        let s = status("pinggy", true, 0);
        assert!(s.binary.is_empty() || s.binary == "pinggy");
    }
}
