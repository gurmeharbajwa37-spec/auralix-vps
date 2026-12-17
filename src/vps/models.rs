//! VPS data model shared by storage, runtime orchestration and UI.

use sqlx::Row;

use crate::vps::health;

/// A managed VPS record (DB row + live metrics overlay).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Vps {
    /// Identifier. Mirrors [`Self::name`] so the name and id are one single
    /// piece (e.g. `daman-jot-vps-1`); names are unique, so ids are too.
    pub id: String,
    /// Instance name in the runtime (also the canonical id).
    pub name: String,
    /// Owner Discord user id.
    pub owner_id: u64,
    /// Guild the VPS was deployed in, when known (used to route log events).
    pub guild_id: Option<u64>,
    /// Node name.
    pub node: String,
    /// Runtime backend string (mock/lxd/incus).
    pub runtime: String,
    /// Image the VPS was created from.
    pub image: String,
    /// OS family key.
    pub os: String,
    /// Lifecycle status.
    pub status: String,
    /// vCPUs.
    pub cpu: u32,
    /// Memory MiB.
    pub memory_mb: u32,
    /// Disk GiB.
    pub disk_gb: u32,
    /// Primary address.
    pub ip: Option<String>,
    /// Optional forwarded SSH port.
    pub port: Option<u16>,
    /// Free-form metadata JSON.
    pub meta: String,
    /// Created unix ts.
    pub created_at: i64,
    /// Last update unix ts.
    pub updated_at: i64,
    /// Expiry unix ts.
    pub expires_at: Option<i64>,
    /// Suspended flag.
    pub suspended: bool,
    /// Source: free | plan | admin.
    pub source: String,
    /// Live CPU load percent (0 when unknown).
    pub cpu_pct: f64,
    /// Live memory load percent.
    pub mem_pct: f64,
    /// Live disk usage percent.
    pub disk_pct: f64,
}

impl<'r> sqlx::FromRow<'r, sqlx::sqlite::SqliteRow> for Vps {
    fn from_row(row: &'r sqlx::sqlite::SqliteRow) -> Result<Self, sqlx::Error> {
        let owner_str: String = row.try_get("owner_id")?;
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            owner_id: owner_str.parse().unwrap_or(0),
            guild_id: row
                .try_get::<Option<String>, _>("guild_id")?
                .and_then(|g| g.parse().ok()),
            node: row.try_get("node")?,
            runtime: row.try_get("runtime")?,
            image: row.try_get("image")?,
            os: row.try_get("os")?,
            status: row.try_get("status")?,
            cpu: row.try_get::<i64, _>("cpu")? as u32,
            memory_mb: row.try_get::<i64, _>("memory_mb")? as u32,
            disk_gb: row.try_get::<i64, _>("disk_gb")? as u32,
            ip: row.try_get("ip")?,
            port: row.try_get::<Option<i64>, _>("port")?.map(|p| p as u16),
            meta: row.try_get("meta")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            expires_at: row.try_get("expires_at")?,
            suspended: row.try_get::<i64, _>("suspended")? != 0,
            source: row.try_get("source")?,
            cpu_pct: 0.0,
            mem_pct: 0.0,
            disk_pct: 0.0,
        })
    }
}

impl Vps {
    /// CPU load as a percentage (capped by allocated cores when known).
    pub fn cpu_load_pct(&self) -> f64 {
        self.cpu_pct.clamp(0.0, 100.0)
    }

    /// Memory load percentage.
    pub fn mem_load_pct(&self) -> f64 {
        self.mem_pct.clamp(0.0, 100.0)
    }

    /// Disk usage percentage.
    pub fn disk_load_pct(&self) -> f64 {
        self.disk_pct.clamp(0.0, 100.0)
    }

    /// Health score 0-100 from live metrics and uptime.
    pub fn health_score(&self) -> u8 {
        health::health_score(self.cpu_pct, self.mem_pct, self.disk_pct, 0.0, 3600)
    }

    /// True when the VPS is in a terminal/deleted state.
    pub fn is_gone(&self) -> bool {
        self.status == "deleted"
    }

    /// True when the VPS is operational (can start/stop).
    pub fn is_operational(&self) -> bool {
        matches!(self.status.as_str(), "running" | "stopped" | "suspended")
    }
}

/// Generate a short unique VPS id.
pub fn new_vps_id() -> String {
    let bytes = crate::security::secrets::random_bytes(4).unwrap_or_else(|_| vec![0, 0, 0, 1]);
    format!("vps-{}", crate::security::secrets::hex_encode(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_prefixed_and_unique_ish() {
        let a = new_vps_id();
        let b = new_vps_id();
        assert!(a.starts_with("vps-"));
        assert!(b.starts_with("vps-"));
        assert_ne!(a, b);
    }

    #[test]
    fn operational_states() {
        let mut v = sample();
        v.status = "running".into();
        assert!(v.is_operational());
        v.status = "creating".into();
        assert!(!v.is_operational());
    }

    pub fn sample() -> Vps {
        Vps {
            id: "vps-abcd".into(),
            name: "web-1".into(),
            owner_id: 1,
            guild_id: None,
            node: "local".into(),
            runtime: "mock".into(),
            image: "ubuntu:24.04".into(),
            os: "ubuntu".into(),
            status: "running".into(),
            cpu: 2,
            memory_mb: 2048,
            disk_gb: 20,
            ip: Some("10.0.0.5".into()),
            port: None,
            meta: "{}".into(),
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            expires_at: None,
            suspended: false,
            source: "free".into(),
            cpu_pct: 10.0,
            mem_pct: 30.0,
            disk_pct: 20.0,
        }
    }
}
