//! Secret redaction for logs and errors. Tokens, keys and passwords never
//! reach log output: values are replaced before formatting.

use std::sync::Arc;

use parking_lot::RwLock;

/// Global redaction registry. The bot registers every secret it touches so
/// any accidental formatting is scrubbed.
#[derive(Default)]
pub struct Redactor {
    inner: RwLock<Vec<Arc<str>>>,
}

impl Redactor {
    /// Create an empty redactor.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a secret value so it is scrubbed from text output.
    pub fn register(&self, secret: &str) {
        if secret.is_empty() || secret.len() < 8 {
            return;
        }
        let mut guard = self.inner.write();
        if !guard.iter().any(|s| &**s == secret) {
            guard.push(Arc::from(secret));
        }
    }

    /// Remove all registered secrets (used in tests).
    pub fn clear(&self) {
        self.inner.write().clear();
    }

    /// Count of registered secrets (for tests and self-check).
    pub fn len(&self) -> usize {
        self.inner.read().len()
    }

    /// True when no secrets are registered.
    pub fn is_empty(&self) -> bool {
        self.inner.read().is_empty()
    }

    /// Scrub every registered secret out of `text`.
    pub fn scrub(&self, text: &str) -> String {
        let secrets = self.inner.read().clone();
        let mut out = text.to_string();
        for s in secrets {
            if out.contains(&*s) {
                out = out.replace(&*s, "[REDACTED]");
            }
        }
        out
    }
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Redactor({} secrets)", self.len())
    }
}

/// Scrub a token-shaped string for display: keep first and last 3 chars.
pub fn mask_token(token: &str) -> String {
    if token.len() <= 8 {
        return "[REDACTED]".into();
    }
    let head: String = token.chars().take(3).collect();
    let tail: String = token.chars().skip(token.len() - 3).collect();
    format!("{head}…{tail} (redacted)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_registered_secrets() {
        let r = Redactor::new();
        r.register("super-secret-token-value-123");
        let text = "token=super-secret-token-value-123 in url";
        assert_eq!(r.scrub(text), "token=[REDACTED] in url");
    }

    #[test]
    fn ignores_short_secrets() {
        let r = Redactor::new();
        r.register("abc");
        assert!(r.is_empty());
    }

    #[test]
    fn masks_tokens() {
        assert_eq!(mask_token("abcdefghij"), "abc…hij (redacted)");
        assert_eq!(mask_token("short"), "[REDACTED]");
    }
}
