//! Auralix VPS — production-grade Discord bot for provisioning and managing
//! VPS instances on LXD/Incus. Prefix commands only (default `&`); no slash
//! commands anywhere.

pub mod access;
pub mod ai;
pub mod commands;
pub mod config;
pub mod db;
pub mod errors;
pub mod health_server;
pub mod invites;
pub mod logging;
pub mod monitoring;
pub mod network;
pub mod nodes;
pub mod plans;
pub mod process;
pub mod ptero;
pub mod runtime;
pub mod security;
pub mod selfcheck;
pub mod tasks;
pub mod ui;
pub mod vps;

/// Re-exports commonly used types at the crate root.
pub mod prelude {
    pub use crate::config::Config;
    pub use crate::db::Db;
    pub use crate::errors::{AuralixError, Result};
}
