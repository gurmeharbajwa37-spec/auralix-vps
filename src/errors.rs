//! Central error types for Auralix VPS.

use poise::serenity_prelude as serenity;
use thiserror::Error;

/// Error type used across the whole application.
#[derive(Debug, Error)]
pub enum AuralixError {
    /// Generic error with a user-friendly message.
    #[error("{0}")]
    User(String),

    /// Input failed validation.
    #[error("validation failed: {0}")]
    Validation(String),

    /// The resource was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// The user lacks permission.
    #[error("permission denied: {0}")]
    Permission(String),

    /// Rate limited / cooldown active.
    #[error("rate limited: retry in {0}s")]
    RateLimited(u64),

    /// An external process failed.
    #[error("process error ({0}): {1}")]
    Process(String, String),

    /// Runtime backend failure.
    #[error("runtime error: {0}")]
    Runtime(String),

    /// Database failure.
    #[error("database error: {0}")]
    Database(String),

    /// Configuration problem.
    #[error("configuration error: {0}")]
    Config(String),

    /// Wrapped anyhow error.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl AuralixError {
    /// Shorthand for a user-facing error.
    pub fn user(msg: impl Into<String>) -> Self {
        Self::User(msg.into())
    }

    /// Shorthand for a validation error.
    pub fn validation(msg: impl Into<String>) -> Self {
        Self::Validation(msg.into())
    }

    /// Shorthand for a not-found error.
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::NotFound(msg.into())
    }

    /// Shorthand for a permission error.
    pub fn permission(msg: impl Into<String>) -> Self {
        Self::Permission(msg.into())
    }

    /// Shorthand for a runtime error.
    pub fn runtime(msg: impl Into<String>) -> Self {
        Self::Runtime(msg.into())
    }

    /// Reference id for error cards; stable across logs and messages.
    pub fn code(&self) -> &'static str {
        match self {
            Self::User(_) => "AUR-E-USR",
            Self::Validation(_) => "AUR-E-VAL",
            Self::NotFound(_) => "AUR-E-404",
            Self::Permission(_) => "AUR-E-ACL",
            Self::RateLimited(_) => "AUR-E-RATE",
            Self::Process(..) => "AUR-E-PRC",
            Self::Runtime(_) => "AUR-E-RTM",
            Self::Database(_) => "AUR-E-DB",
            Self::Config(_) => "AUR-E-CFG",
            Self::Other(_) => "AUR-E-INT",
        }
    }
}

impl From<sqlx::Error> for AuralixError {
    fn from(e: sqlx::Error) -> Self {
        Self::Database(e.to_string())
    }
}

impl From<sqlx::migrate::MigrateError> for AuralixError {
    fn from(e: sqlx::migrate::MigrateError) -> Self {
        Self::Database(e.to_string())
    }
}

impl From<serenity::Error> for AuralixError {
    fn from(e: serenity::Error) -> Self {
        Self::User(format!("discord error: {e}"))
    }
}

impl From<reqwest::Error> for AuralixError {
    fn from(e: reqwest::Error) -> Self {
        Self::User(format!("network error: {e}"))
    }
}

impl From<std::io::Error> for AuralixError {
    fn from(e: std::io::Error) -> Self {
        Self::User(format!("io error: {e}"))
    }
}

impl From<serde_json::Error> for AuralixError {
    fn from(e: serde_json::Error) -> Self {
        Self::User(format!("data error: {e}"))
    }
}

impl From<std::env::VarError> for AuralixError {
    fn from(e: std::env::VarError) -> Self {
        Self::Config(format!("missing environment variable: {e}"))
    }
}

impl From<url::ParseError> for AuralixError {
    fn from(e: url::ParseError) -> Self {
        Self::Validation(format!("invalid url: {e}"))
    }
}

/// Alias used throughout the crate.
pub type Result<T> = std::result::Result<T, AuralixError>;
