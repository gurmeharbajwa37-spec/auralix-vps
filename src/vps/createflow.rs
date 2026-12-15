//! Guided VPS creation state machine.
//!
//! A `&create` request is persisted between component interactions (node →
//! virtualization → image) as JSON in the `keyvals` table, keyed by an
//! unguessable token. Keeping the state in SQLite means it survives restarts
//! and expires with the card, and no secrets are ever stored here.

use serde::{Deserialize, Serialize};

use crate::db::Db;
use crate::errors::{AuralixError, Result};
use crate::security::{secrets, validation};

use super::osimages;

/// One in-progress guided creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateFlow {
    /// User who ran `&create` (button authorization).
    pub author_id: u64,
    /// Guild where the flow started, if any.
    pub guild_id: Option<u64>,
    /// User who will own the new VPS (may differ for admins).
    pub owner_id: u64,
    /// Pre-generated VPS name (stable across the steps).
    pub name: String,
    /// Requested memory in MiB.
    pub memory_mb: u32,
    /// Requested vCPUs.
    pub cpu: u32,
    /// Requested disk in GiB.
    pub disk_gb: u32,
    /// Selected node (runtime registry key).
    pub node: Option<String>,
    /// `Some(true)` for a KVM virtual machine, `Some(false)` for a container.
    pub kvm: Option<bool>,
    /// Selected OS image key.
    pub image: Option<String>,
    /// Unix timestamp when the flow was started (used to expire abandoned
    /// flows so the keyvals table cannot grow without bound).
    #[serde(default)]
    pub created_at: i64,
}

/// Key used for the persisted flow.
pub fn kv_key(token: &str) -> String {
    format!("create-flow:{token}")
}

/// Fresh unguessable flow token (also used in component custom ids).
pub fn new_token() -> Result<String> {
    secrets::generate_token(16)
}

/// Generate a valid, collision-resistant default VPS name.
pub fn new_name() -> Result<String> {
    Ok(format!(
        "vps-{}",
        secrets::generate_token(8)?.to_ascii_lowercase()
    ))
}

/// Turn a Discord username/display name into a VPS-name slug.
///
/// Lowercases ASCII, replaces separators with single dashes and splits
/// letter↔digit boundaries so `user123usa` becomes `user-123-usa`.
pub fn slug_username(username: &str) -> String {
    let lowered = username.trim().trim_start_matches('@').to_ascii_lowercase();
    let mut out = String::new();
    let mut prev: Option<char> = None;
    let mut last_dash = true;
    for ch in lowered.chars() {
        if ch.is_ascii_alphanumeric() {
            if let Some(prev_ch) = prev {
                if prev_ch.is_ascii_alphabetic() != ch.is_ascii_alphabetic() && !last_dash {
                    out.push('-');
                }
            }
            out.push(ch);
            prev = Some(ch);
            last_dash = false;
        } else if !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
            prev = None;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn trim_base(base: &str, max_len: usize) -> String {
    let mut b: String = base.chars().take(max_len).collect();
    while b.ends_with('-') {
        b.pop();
    }
    if b.is_empty() {
        "user".to_string()
    } else {
        b
    }
}

/// VPS name following the owner's Discord username, e.g.
/// `user123usa` → `user-123-usa-vps`.
pub fn name_for_username(username: &str) -> String {
    let slug = slug_username(username);
    let base = if slug.is_empty() {
        "user".to_string()
    } else {
        slug
    };
    let suffix = "-vps";
    let trimmed = trim_base(&base, 32 - suffix.len());
    format!("{trimmed}{suffix}")
}

/// Numbered variant used to resolve collisions: `base`, `base-2`, `base-3`…
pub fn numbered_name(base: &str, n: u32) -> String {
    if n <= 1 {
        return base.to_string();
    }
    let suffix = format!("-{n}");
    let max_base = 32usize.saturating_sub(suffix.len());
    let trimmed = trim_base(base, max_base);
    format!("{trimmed}{suffix}")
}

impl CreateFlow {
    /// Assemble a new request. Resources are validated by the caller with
    /// [`CreateFlow::validate_resources`] so the configured maxima apply.
    pub fn new(
        author_id: u64,
        guild_id: Option<u64>,
        owner_id: u64,
        memory_mb: u32,
        cpu: u32,
        disk_gb: u32,
    ) -> Result<Self> {
        Ok(Self {
            author_id,
            guild_id,
            owner_id,
            name: new_name()?,
            memory_mb,
            cpu,
            disk_gb,
            node: None,
            kvm: None,
            image: None,
            created_at: chrono::Utc::now().timestamp(),
        })
    }

    /// Override the pre-generated name (validated).
    pub fn with_name(mut self, name: &str) -> Result<Self> {
        self.name = validation::validate_vps_name(name)?;
        Ok(self)
    }

    /// Validate the resource request against the configured maxima.
    pub fn validate_resources(
        &self,
        max_cpu: u32,
        max_memory_mb: u32,
        max_disk_gb: u32,
    ) -> Result<()> {
        validation::validate_resources(
            self.cpu,
            self.memory_mb,
            self.disk_gb,
            max_cpu,
            max_memory_mb,
            max_disk_gb,
        )?;
        // The persisted name must always be a valid instance name.
        validation::validate_vps_name(&self.name)?;
        Ok(())
    }

    /// Record the chosen node.
    pub fn with_node(mut self, node: &str) -> Result<Self> {
        let node = node.trim();
        if node.is_empty() || node.chars().any(|c| c.is_whitespace() || c == ':') {
            return Err(AuralixError::validation("invalid node name"));
        }
        self.node = Some(node.to_string());
        Ok(self)
    }

    /// Record the chosen virtualization (true = KVM virtual machine).
    pub fn with_virt(mut self, kvm: bool) -> Self {
        self.kvm = Some(kvm);
        self
    }

    /// Record the chosen image, enforcing virtualization compatibility.
    pub fn with_image(mut self, key: &str) -> Result<Self> {
        let image = osimages::find(key)
            .ok_or_else(|| AuralixError::validation(format!("unknown OS '{key}'. Run &os-list")))?;
        if image.kvm && !self.kvm.unwrap_or(false) {
            return Err(AuralixError::validation(format!(
                "{} requires a virtual machine (KVM), not a container",
                image.label
            )));
        }
        self.image = Some(image.key);
        Ok(self)
    }

    /// Persist the flow under its token.
    pub async fn save(&self, db: &Db, token: &str) -> Result<()> {
        let raw = serde_json::to_string(self)
            .map_err(|e| AuralixError::Other(anyhow::anyhow!("flow encode: {e}")))?;
        db.kv_set(&kv_key(token), &raw).await
    }

    /// Load a flow, if the token is still valid.
    pub async fn load(db: &Db, token: &str) -> Result<Option<Self>> {
        let Some(raw) = db.kv_get(&kv_key(token)).await? else {
            return Ok(None);
        };
        let flow: Self = serde_json::from_str(&raw)
            .map_err(|e| AuralixError::Other(anyhow::anyhow!("flow decode: {e}")))?;
        if flow.is_expired(chrono::Utc::now().timestamp()) {
            db.kv_clear(&kv_key(token)).await?;
            return Ok(None);
        }
        Ok(Some(flow))
    }

    /// Whether this flow has outlived the guided session window.
    pub fn is_expired(&self, now: i64) -> bool {
        const FLOW_TTL_SECS: i64 = 15 * 60;
        now.saturating_sub(self.created_at) > FLOW_TTL_SECS
    }

    /// Drop a flow after deployment or cancellation.
    pub async fn clear(db: &Db, token: &str) -> Result<()> {
        db.kv_clear(&kv_key(token)).await
    }

    /// Human-readable request summary used by the step cards.
    pub fn summary(&self) -> String {
        let virt = match self.kvm {
            Some(true) => "virtual machine (KVM)",
            Some(false) => "container",
            None => "not selected",
        };
        format!(
            "**Owner** <@{}>\n**Name** `{}`\n**Size** {} GB RAM \u{2022} {} vCPU \u{2022} {} GB disk\n**Node** {}\n**Type** {}\n**OS** {}",
            self.owner_id,
            self.name,
            self.memory_mb / 1024,
            self.cpu,
            self.disk_gb,
            self.node.as_deref().unwrap_or("not selected"),
            virt,
            self.image.as_deref().unwrap_or("not selected"),
        )
    }

    /// Whether every step has been chosen.
    pub fn is_complete(&self) -> bool {
        self.node.is_some() && self.kvm.is_some() && self.image.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow() -> CreateFlow {
        CreateFlow::new(1, Some(2), 3, 2048, 2, 20).expect("flow")
    }

    #[test]
    fn generated_names_are_valid() {
        for _ in 0..32 {
            let name = new_name().expect("name");
            assert!(validation::validate_vps_name(&name).is_ok(), "{name}");
        }
    }

    #[test]
    fn names_follow_discord_username() {
        assert_eq!(slug_username("@user123usa"), "user-123-usa");
        assert_eq!(name_for_username("user123usa"), "user-123-usa-vps");
        assert_eq!(name_for_username("John_Doe.99"), "john-doe-99-vps");
        assert_eq!(name_for_username("---"), "user-vps");
        assert!(validation::validate_vps_name(&name_for_username("user123usa")).is_ok());
        let long = name_for_username(&"abcdefghij".repeat(6));
        assert!(long.len() <= 32);
        assert!(long.ends_with("-vps"));
        assert!(validation::validate_vps_name(&long).is_ok());
        assert_eq!(numbered_name("user-123-usa-vps", 2), "user-123-usa-vps-2");
        let long_num = numbered_name(&name_for_username(&"abcdefghij".repeat(6)), 12);
        assert!(long_num.len() <= 32);
        assert!(
            validation::validate_vps_name(&long_num).is_ok(),
            "{long_num}"
        );
    }

    #[test]
    fn resource_validation_uses_maxima() {
        let f = flow();
        assert!(f.validate_resources(8, 16384, 200).is_ok());
        assert!(f.validate_resources(1, 16384, 200).is_err());
        assert!(f.validate_resources(8, 1024, 200).is_err());
        assert!(f.validate_resources(8, 16384, 10).is_err());
    }

    #[test]
    fn vm_flow_accepts_catalog_images() {
        // The catalog is Linux-only now; a VM flow accepts the same
        // publisher images as a container flow.
        let g = flow().with_virt(true);
        assert!(g.with_image("debian-13").is_ok());
        assert!(flow().with_virt(true).with_image("kali").is_ok());
    }

    #[test]
    fn container_images_are_accepted() {
        let f = flow().with_virt(false);
        assert_eq!(
            f.with_image("debian-12").expect("image").image.as_deref(),
            Some("debian-12")
        );
        assert!(flow().with_image("nope").is_err());
    }

    #[test]
    fn node_values_are_checked() {
        assert!(flow().with_node("local").is_ok());
        assert!(flow().with_node("  ").is_err());
        assert!(flow().with_node("bad:node").is_err());
    }

    #[test]
    fn completeness_requires_all_steps() {
        let mut f = flow();
        assert!(!f.is_complete());
        f = f.with_node("local").expect("node");
        assert!(!f.is_complete());
        f = f.with_virt(false);
        assert!(!f.is_complete());
        f = f.with_image("ubuntu-24.04").expect("image");
        assert!(f.is_complete());
    }

    #[tokio::test]
    async fn roundtrip_persistence() {
        let db = Db::connect_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let token = new_token().expect("token");
        let f = flow()
            .with_node("local")
            .expect("node")
            .with_virt(true)
            .with_image("alma-10")
            .expect("image");
        f.save(&db, &token).await.expect("save");
        let got = CreateFlow::load(&db, &token).await.expect("load");
        assert_eq!(got.as_ref(), Some(&f));
        CreateFlow::clear(&db, &token).await.expect("clear");
        assert!(CreateFlow::load(&db, &token).await.expect("load").is_none());
    }

    #[test]
    fn flows_expire_after_the_session_window() {
        let mut f = flow();
        let now = f.created_at;
        assert!(!f.is_expired(now));
        assert!(!f.is_expired(now + 900));
        assert!(f.is_expired(now + 901));
        f.created_at = now - 3600;
        assert!(f.is_expired(now));
    }

    #[test]
    fn summary_mentions_every_step() {
        let f = flow()
            .with_node("local")
            .expect("node")
            .with_virt(false)
            .with_image("debian-12")
            .expect("image");
        let s = f.summary();
        assert!(s.contains("local"));
        assert!(s.contains("debian-12"));
        assert!(s.contains("container"));
        assert!(s.contains("2 GB RAM"));
    }
}
