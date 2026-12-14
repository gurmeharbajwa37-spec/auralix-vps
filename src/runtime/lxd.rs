//! LXD backend (`lxc` CLI). Thin wrapper over the shared CLI implementation.

use std::sync::Arc;
use std::time::Duration;

use crate::config::RuntimeKind;
use crate::security::redaction::Redactor;

use super::lxd_like::LxdLikeRuntime;

/// Runtime driving the `lxc` binary.
pub type LxdRuntime = LxdLikeRuntime;

/// Construct an LXD runtime for the given binary path.
pub fn new(bin: &str, timeout: Duration, redactor: Arc<Redactor>) -> LxdRuntime {
    LxdLikeRuntime::new(bin.to_string(), RuntimeKind::Lxd, timeout, redactor)
}
