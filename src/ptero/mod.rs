//! Optional Pterodactyl panel integration. Disabled unless
//! `AURALIX_PTERO_URL` and `AURALIX_PTERO_KEY` are set. All requests use the
//! panel REST API with HTTPS enforced.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::errors::{AuralixError, Result};

/// Pterodactyl configuration.
#[derive(Debug, Clone)]
pub struct PteroConfig {
    /// Panel base URL (https).
    pub url: String,
    /// Application API key.
    pub key: String,
}

/// Load Pterodactyl config from the environment.
pub fn config_from_env() -> Option<PteroConfig> {
    let url = std::env::var("AURALIX_PTERO_URL").ok()?;
    let key = std::env::var("AURALIX_PTERO_KEY").ok()?;
    if url.is_empty() || key.is_empty() || !url.starts_with("https://") {
        return None;
    }
    Some(PteroConfig {
        url: url.trim_end_matches('/').to_string(),
        key,
    })
}

/// Whether the module is configured.
pub fn enabled() -> bool {
    config_from_env().is_some()
}

/// A panel node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PteroNode {
    /// Node id.
    pub id: i64,
    /// Node name.
    pub name: String,
    /// fqdn.
    pub fqdn: String,
}

/// A panel server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PteroServer {
    /// Server id.
    pub id: i64,
    /// Identifier (short uuid).
    pub identifier: String,
    /// Server name.
    pub name: String,
}

/// Parsed list response (attributes only).
#[derive(Debug, Deserialize)]
struct ListResponse<T> {
    data: Vec<Wrapper<T>>,
}

#[derive(Debug, Deserialize)]
struct Wrapper<T> {
    attributes: T,
}

/// Node attributes in list responses.
#[derive(Debug, Deserialize)]
struct NodeAttrs {
    id: i64,
    name: String,
    #[serde(default)]
    fqdn: String,
}

/// Server attributes in list responses.
#[derive(Debug, Deserialize)]
struct ServerAttrs {
    id: i64,
    identifier: String,
    name: String,
}

async fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| AuralixError::User(format!("http client: {e}")))
}

/// List nodes.
pub async fn list_nodes(cfg: &PteroConfig) -> Result<Vec<PteroNode>> {
    let resp = client()
        .await?
        .get(format!("{}/api/application/nodes", cfg.url))
        .header("Authorization", format!("Bearer {}", cfg.key))
        .header("Accept", "application/json")
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(AuralixError::User(format!(
            "panel returned {}",
            resp.status()
        )));
    }
    let body: ListResponse<NodeAttrs> = resp.json().await?;
    Ok(body
        .data
        .into_iter()
        .map(|w| PteroNode {
            id: w.attributes.id,
            name: w.attributes.name,
            fqdn: w.attributes.fqdn,
        })
        .collect())
}

/// List servers.
pub async fn list_servers(cfg: &PteroConfig) -> Result<Vec<PteroServer>> {
    let resp = client()
        .await?
        .get(format!("{}/api/application/servers", cfg.url))
        .header("Authorization", format!("Bearer {}", cfg.key))
        .header("Accept", "application/json")
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(AuralixError::User(format!(
            "panel returned {}",
            resp.status()
        )));
    }
    let body: ListResponse<ServerAttrs> = resp.json().await?;
    Ok(body
        .data
        .into_iter()
        .map(|w| PteroServer {
            id: w.attributes.id,
            identifier: w.attributes.identifier,
            name: w.attributes.name,
        })
        .collect())
}

/// Create a server (best-effort minimal payload).
pub async fn create_server(cfg: &PteroConfig, name: &str) -> Result<PteroServer> {
    if name.len() < 3 {
        return Err(AuralixError::validation(
            "server name must be at least 3 characters",
        ));
    }
    let body = serde_json::json!({
        "name": name,
        "user": 1,
        "egg": 1,
        "docker_image": "ghcr.io/pterodactyl/yolks:java_21",
        "startup": "java -Xms128M -Xmx512M -jar {{SERVER_JARFILE}}",
        "environment": {},
        "limits": {"memory": 512, "swap": 0, "disk": 1024, "io": 500, "cpu": 50},
        "feature_limits": {"databases": 0, "backups": 1, "allocations": 1}
    });
    let resp = client()
        .await?
        .post(format!("{}/api/application/servers", cfg.url))
        .header("Authorization", format!("Bearer {}", cfg.key))
        .header("Accept", "application/json")
        .json(&body)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(AuralixError::User(format!(
            "panel rejected server creation ({})",
            resp.status()
        )));
    }
    let wrapper: Wrapper<ServerAttrs> = resp.json().await?;
    Ok(PteroServer {
        id: wrapper.attributes.id,
        identifier: wrapper.attributes.identifier,
        name: wrapper.attributes.name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_requires_https_and_key() {
        std::env::remove_var("AURALIX_PTERO_URL");
        std::env::remove_var("AURALIX_PTERO_KEY");
        assert!(!enabled());
        std::env::set_var("AURALIX_PTERO_URL", "http://insecure.example.invalid");
        std::env::set_var("AURALIX_PTERO_KEY", "k");
        assert!(!enabled());
        std::env::set_var("AURALIX_PTERO_URL", "https://panel.example.invalid");
        std::env::set_var("AURALIX_PTERO_KEY", "ptla_key_123456");
        assert!(enabled());
        let cfg = config_from_env().unwrap();
        assert!(!cfg.url.ends_with('/'));
        std::env::remove_var("AURALIX_PTERO_URL");
        std::env::remove_var("AURALIX_PTERO_KEY");
    }

    #[tokio::test]
    async fn create_validates_name() {
        let cfg = PteroConfig {
            url: "https://panel.example.invalid".into(),
            key: "k".into(),
        };
        assert!(create_server(&cfg, "ab").await.is_err());
    }
}
