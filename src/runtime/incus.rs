//! Incus backend (`incus` CLI). Thin wrapper over the shared CLI implementation.

use std::sync::Arc;
use std::time::Duration;

use crate::config::RuntimeKind;
use crate::security::redaction::Redactor;

use super::lxd_like::LxdLikeRuntime;

/// Runtime driving the `incus` binary.
pub type IncusRuntime = LxdLikeRuntime;

/// Construct an Incus runtime for the given binary path.
pub fn new(bin: &str, timeout: Duration, redactor: Arc<Redactor>) -> IncusRuntime {
    LxdLikeRuntime::new(bin.to_string(), RuntimeKind::Incus, timeout, redactor)
}
