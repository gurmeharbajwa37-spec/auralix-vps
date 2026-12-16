//! Safe external process execution.
//!
//! Never builds shell strings: every argument is passed as a vector entry to
//! `tokio::process::Command`, with a hard timeout and captured output.

use std::time::Duration;

use tokio::process::Command;

use crate::errors::{AuralixError, Result};

/// Captured output of an external command.
#[derive(Debug, Clone, Default)]
pub struct Output {
    /// Exit code (negative on signal/kill).
    pub code: i32,
    /// Stdout, lossy-decoded.
    pub stdout: String,
    /// Stderr, lossy-decoded.
    pub stderr: String,
    /// True when the command hit the timeout.
    pub timed_out: bool,
}

impl Output {
    /// Whether the process exited successfully.
    pub fn ok(&self) -> bool {
        !self.timed_out && self.code == 0
    }

    /// Combined trimmed output for error messages (redacted by caller).
    ///
    /// Stderr is preferred: tools like `incus launch` write progress
    /// ("Launching …") to stdout and the actual `Error: …` line to
    /// stderr, so stdout-first would hide the real failure.
    pub fn tail(&self, max: usize) -> String {
        let mut text = if self.stderr.trim().is_empty() {
            self.stdout.trim().to_string()
        } else {
            self.stderr.trim().to_string()
        };
        if text.len() > max {
            let cut = text.len() - max;
            text = format!("…{}", &text[cut..]);
        }
        if text.is_empty() {
            text = "(no output)".into();
        }
        text
    }
}

/// Run a program with arguments, capturing output with a timeout.
pub async fn run(bin: &str, args: &[&str], timeout: Duration) -> Result<Output> {
    run_with_stdin(bin, args, None, timeout).await
}

/// Run a program with arguments and optional stdin payload.
///
/// Sensitive payloads (passwords, SSH keys) are passed via stdin instead of
/// argv or shell strings so they never show up in process listings.
pub async fn run_with_stdin(
    bin: &str,
    args: &[&str],
    stdin: Option<&str>,
    timeout: Duration,
) -> Result<Output> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        // Isolate each child in its own process group so a timeout can kill
        // descendants too (nsenter/forked helpers, apt, ssh children, ...).
        .process_group(0);

    let mut child = cmd
        .spawn()
        .map_err(|e| AuralixError::Process(bin.to_string(), format!("failed to start: {e}")))?;
    let child_pid = child.id();

    if let Some(payload) = stdin {
        if let Some(mut stdin_handle) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            let _ = stdin_handle.write_all(payload.as_bytes()).await;
            let _ = stdin_handle.shutdown().await;
        }
    }

    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) => Ok(Output {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
            timed_out: false,
        }),
        Ok(Err(e)) => Err(AuralixError::Process(bin.to_string(), e.to_string())),
        Err(_) => {
            // Kill the whole process group, including descendants that may
            // have outlived the direct child (e.g. nsenter's forked child).
            if let Some(pid) = child_pid {
                let pgid = format!("-{pid}");
                let _ = Command::new("kill")
                    .args(["-KILL", "--", &pgid])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .await;
            }
            Err(AuralixError::Process(
                bin.to_string(),
                format!("timed out after {}s", timeout.as_secs()),
            ))
        }
    }
}

/// Run a program, returning stdout on success or a descriptive error.
pub async fn run_ok(bin: &str, args: &[&str], timeout: Duration) -> Result<String> {
    let out = run(bin, args, timeout).await?;
    if out.ok() {
        Ok(out.stdout.trim().to_string())
    } else {
        Err(AuralixError::Process(
            bin.to_string(),
            format!("exit {}: {}", out.code, out.tail(400)),
        ))
    }
}

/// Check whether a binary exists in PATH.
pub fn binary_exists(bin: &str) -> bool {
    if bin.contains('/') {
        return std::path::Path::new(bin).exists();
    }
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                let p = dir.join(bin);
                p.is_file()
            })
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn runs_echo() {
        let out = run("echo", &["hello"], Duration::from_secs(5))
            .await
            .unwrap();
        assert!(out.ok());
        assert_eq!(out.stdout.trim(), "hello");
    }

    #[tokio::test]
    async fn captures_nonzero() {
        let out = run("false", &[], Duration::from_secs(5)).await.unwrap();
        assert!(!out.ok());
        assert_eq!(out.code, 1);
    }

    #[tokio::test]
    async fn missing_binary_errors() {
        let out = run("definitely-not-a-binary-xyz", &[], Duration::from_secs(5)).await;
        assert!(out.is_err());
    }

    #[tokio::test]
    async fn timeout_kills() {
        let out = run("sleep", &["5"], Duration::from_millis(200)).await;
        assert!(out.is_err());
    }

    #[tokio::test]
    async fn stdin_reaches_process() {
        let out = run_with_stdin("cat", &[], Some("payload"), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(out.ok());
        assert_eq!(out.stdout.trim(), "payload");
    }

    #[test]
    fn tail_prefers_stderr_over_stdout_progress() {
        // `incus launch` prints progress to stdout and errors to stderr;
        // the error detail must surface, not the progress line.
        let out = Output {
            code: 1,
            stdout: "Launching daman-jot-vps\n".into(),
            stderr: "Error: Failed instance creation: boom\n".into(),
            timed_out: false,
        };
        let detail = out.tail(300);
        assert!(detail.contains("Error: Failed instance creation: boom"));
        assert!(!detail.contains("Launching"));
    }

    #[test]
    fn binary_probe() {
        assert!(binary_exists("sh"));
        assert!(!binary_exists("definitely-not-a-binary-xyz"));
    }
}
