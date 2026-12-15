//! SSHX web-terminal sessions (`sshx.io` links).
//!
//! The host's `sshx` CLI opens a real sshx.io session and prints the public
//! link. The link embeds the session key and is therefore treated as a secret:
//! it is delivered only by DM and parked for retry when DMs are closed. The
//! shell attached to the session is always constrained to the VPS guest
//! (`incus exec` / `lxc exec`); on the mock runtime it runs a harmless
//! message-only placeholder so a host shell is never exposed.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};

use crate::errors::{AuralixError, Result};
use crate::security::secrets;
use crate::vps::models::Vps;

/// Session lifetime before the background sshx process is terminated.
pub const SESSION_TTL_SECS: u64 = 1800;

/// Whether the host has the `sshx` CLI.
pub fn available() -> bool {
    crate::process::binary_exists("sshx")
}

/// Extract a real sshx.io session link from one line of CLI output.
pub fn extract_url(line: &str) -> Option<String> {
    let token = line.split_whitespace().find(|word| {
        let w = word.trim_matches(|c: char| matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | ','));
        w.starts_with("https://sshx.io/") || w.starts_with("http://sshx.io/")
    })?;
    let cleaned =
        token.trim_matches(|c: char| matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | ',' | '.'));
    if cleaned.len() <= "https://sshx.io/".len() {
        return None;
    }
    Some(cleaned.to_string())
}

/// Wrapper script passed to `sshx --shell`. It contains only a validated VPS
/// name and never interpolates user-controlled text.
///
/// Details that matter for a sane web terminal:
/// - `-t` forces a PTY inside the guest, so the shell is interactive
///   (prompt and job control appear immediately) regardless of how
///   sshx spawned the wrapper.
/// - The guest command prefers `bash -l`: `/bin/sh` is dash on
///   Debian/Ubuntu, whose login prompt is a bare `#`, and typing `su`
///   then visibly swaps to a different (bash) terminal. Guests without
///   bash (Alpine) fall back to `sh -l`.
/// - `unset PS1` on the wrapper: an empty `PS1` inherited through the
///   exec chain makes Debian's profile/bashrc keep an empty prompt.
pub fn shell_script(runtime: &str, vps_name: &str) -> Result<String> {
    match runtime {
        "incus" => Ok(format!(
            "#!/bin/sh\nunset PS1\nexec incus exec -t {vps_name} -- /bin/sh -lc 'if command -v bash >/dev/null 2>&1; then exec bash -l; else exec sh -l; fi'\n"
        )),
        "lxd" => Ok(format!(
            "#!/bin/sh\nunset PS1\nexec lxc exec -t {vps_name} -- /bin/sh -lc 'if command -v bash >/dev/null 2>&1; then exec bash -l; else exec sh -l; fi'\n"
        )),
        "mock" => Ok(format!(
            "#!/bin/sh\nprintf '%s\\n' 'Auralix VPS mock terminal' 'Instance: {vps_name}' '' 'This bot is running on the mock runtime, so no real guest shell is attached.' 'Switch AURALIX_RUNTIME to a real Incus/LXD host for live terminal access.'\nexec sleep 1800\n"
        )),
        other => Err(AuralixError::runtime(format!(
            "SSHX is not supported for runtime '{other}'"
        ))),
    }
}

/// Start an sshx session for a Linux VPS and return its public `sshx.io` link.
///
/// The spawned process runs for at most [`SESSION_TTL_SECS`] and is cleaned up
/// together with its temporary wrapper script.
pub async fn start_session(vps: &Vps) -> Result<String> {
    if !available() {
        return Err(AuralixError::not_found(
            "sshx is not installed on this host",
        ));
    }
    if vps.os.to_ascii_lowercase().contains("windows") {
        return Err(AuralixError::validation(
            "SSHX web terminal is only available for Linux instances",
        ));
    }
    let script = shell_script(&vps.runtime, &vps.name)?;
    let token = secrets::generate_token(8)?;
    let path: PathBuf = std::env::temp_dir().join(format!("auralix-sshx-{token}.sh"));
    std::fs::write(&path, script)
        .map_err(|e| AuralixError::runtime(format!("could not prepare sshx session: {e}")))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
    }

    let mut command = tokio::process::Command::new("sshx");
    command
        .arg("-q")
        .arg("--name")
        .arg(format!("Auralix VPS - {}", vps.name))
        .arg("--shell")
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            return Err(AuralixError::runtime(format!("failed to start sshx: {e}")));
        }
    };
    let stdout = match child.stdout.take() {
        Some(out) => out,
        None => {
            let _ = child.kill().await;
            let _ = std::fs::remove_file(&path);
            return Err(AuralixError::runtime("sshx produced no output stream"));
        }
    };
    let mut lines = BufReader::new(stdout).lines();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut found: Option<String> = None;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline - now;
        match tokio::time::timeout(remaining, lines.next_line()).await {
            Ok(Ok(Some(line))) => {
                if let Some(url) = extract_url(&line) {
                    found = Some(url);
                    break;
                }
            }
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => break,
        }
    }
    match found {
        Some(url) => {
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(SESSION_TTL_SECS), async {
                    while let Ok(Some(_)) = lines.next_line().await {}
                })
                .await;
                let _ = child.kill().await;
                let _ = child.wait().await;
                let _ = std::fs::remove_file(&path);
            });
            Ok(url)
        }
        None => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = std::fs::remove_file(&path);
            Err(AuralixError::runtime(
                "sshx did not return a session link. Check host connectivity to sshx.io.",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_sshx_links_from_cli_output() {
        let line = "https://sshx.io/s/7TSjhSFIfv#50PWuRwV3O2Vu0";
        assert_eq!(
            extract_url(line).as_deref(),
            Some("https://sshx.io/s/7TSjhSFIfv#50PWuRwV3O2Vu0")
        );
        assert_eq!(
            extract_url("session ready: <https://sshx.io/s/abc#def>").as_deref(),
            Some("https://sshx.io/s/abc#def")
        );
        assert!(extract_url("connecting to server...").is_none());
        assert!(extract_url("https://sshx.io/").is_none());
    }

    #[test]
    fn shell_script_is_guest_scoped_and_safe() {
        let incus = shell_script("incus", "user-123-vps").unwrap();
        assert!(incus.contains("exec incus exec -t user-123-vps -- /bin/sh -lc"));
        assert!(incus.contains("exec bash -l"));
        assert!(incus.contains("else exec sh -l"));
        assert!(incus.contains("unset PS1"));
        let lxd = shell_script("lxd", "user-123-vps").unwrap();
        assert!(lxd.contains("exec lxc exec -t user-123-vps -- /bin/sh -lc"));
        assert!(lxd.contains("exec bash -l"));
        let mock = shell_script("mock", "user-123-vps").unwrap();
        assert!(mock.contains("Auralix VPS mock terminal"));
        assert!(!mock.contains("exec /bin/sh"));
        assert!(shell_script("unknown", "vps-1").is_err());
    }
}
