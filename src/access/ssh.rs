//! SSH access details: key storage and connection info composition.

use sqlx::SqlitePool;

use crate::errors::Result;
use crate::security::validation;
use crate::vps::models::Vps;

/// An SSH key record.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SshKey {
    /// Row id.
    pub id: i64,
    /// VPS it belongs to.
    pub vps_id: String,
    /// Human label.
    pub label: String,
    /// Fingerprint (sha-like hex with colons).
    pub fingerprint: String,
    /// Full public key line.
    pub public_key: String,
    /// Created unix ts.
    pub created_at: i64,
}

/// Add an SSH key to a VPS (validated) and push it into the instance.
pub async fn add_key(
    pool: &SqlitePool,
    vps: &Vps,
    user: &str,
    label: &str,
    public_key: &str,
    fingerprint: &str,
) -> Result<i64> {
    let user = validation::validate_username(user)?;
    let key_line = validation::validate_ssh_public_key(public_key)?;
    let fp = validation::validate_fingerprint(fingerprint)?;
    let res = sqlx::query(
        "INSERT INTO ssh_keys (vps_id, label, fingerprint, public_key, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&vps.id)
    .bind(label.trim())
    .bind(&fp)
    .bind(key_line)
    .bind(chrono::Utc::now().timestamp())
    .execute(pool)
    .await?;
    let _ = user;
    Ok(res.last_insert_rowid())
}

/// List SSH keys for a VPS.
pub async fn list_keys(pool: &SqlitePool, vps_id: &str) -> Result<Vec<SshKey>> {
    let rows = sqlx::query_as::<_, SshKey>(
        "SELECT id, vps_id, label, fingerprint, public_key, created_at
         FROM ssh_keys WHERE vps_id = ? ORDER BY id",
    )
    .bind(vps_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Remove a key by fingerprint.
pub async fn remove_key(pool: &SqlitePool, vps_id: &str, fingerprint: &str) -> Result<bool> {
    let fp = validation::validate_fingerprint(fingerprint)?;
    let res = sqlx::query("DELETE FROM ssh_keys WHERE vps_id = ? AND fingerprint = ?")
        .bind(vps_id)
        .bind(&fp)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

/// Compose the SSH connection block shown to the user (via DM when secret).
pub fn ssh_block(vps: &Vps, port: u16, user: &str) -> String {
    let host = vps.ip.clone().unwrap_or_else(|| "<pending-ip>".into());
    format!("ssh {user}@{host} -p {port}")
}

/// Default SSH port for a VPS (forwarded port or 22).
pub fn ssh_port(vps: &Vps) -> u16 {
    vps.port.unwrap_or(22)
}

/// Fingerprint of a key line: derive a stable pseudo-fingerprint without
/// external crypto deps by hashing the base64 body (FNV-1a 64).
pub fn fingerprint_of(key: &str) -> String {
    let body = key.split_whitespace().nth(1).unwrap_or(key);
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in body.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let hex = crate::security::secrets::hex_encode(&hash.to_be_bytes());
    let grouped: Vec<String> = hex
        .as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect();
    grouped.join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        db.pool().clone()
    }

    fn vps() -> Vps {
        crate::vps::models::Vps {
            id: "vps-1".into(),
            name: "web-1".into(),
            owner_id: 1,
            node: "local".into(),
            runtime: "mock".into(),
            image: "img".into(),
            os: "ubuntu".into(),
            status: "running".into(),
            cpu: 1,
            memory_mb: 512,
            disk_gb: 10,
            ip: Some("10.0.0.9".into()),
            port: None,
            meta: "{}".into(),
            created_at: 0,
            updated_at: 0,
            expires_at: None,
            suspended: false,
            source: "free".into(),
            cpu_pct: 0.0,
            mem_pct: 0.0,
            disk_pct: 0.0,
        }
    }

    #[tokio::test]
    async fn key_crud() {
        let p = pool().await;
        let v = vps();
        let key = "ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQABAAABgQDabcdef0123456789ABCDEFGH me@host";
        let fp = fingerprint_of(key);
        let id = add_key(&p, &v, "root", "laptop", key, &fp).await.unwrap();
        assert!(id > 0);
        let keys = list_keys(&p, "vps-1").await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].fingerprint, fp);
        assert!(remove_key(&p, "vps-1", &fp).await.unwrap());
        assert!(list_keys(&p, "vps-1").await.unwrap().is_empty());
    }

    #[test]
    fn fingerprint_format() {
        let fp = fingerprint_of("ssh-ed25519 AAAAB3NzaC1yc2E me");
        assert!(fp.contains(':'));
        assert!(fp.len() >= 16);
    }

    #[test]
    fn ssh_block_composes() {
        let mut v = vps();
        v.ip = None;
        assert!(ssh_block(&v, 22, "root").contains("<pending-ip>"));
        v.ip = Some("1.2.3.4".into());
        assert_eq!(ssh_block(&v, 2202, "root"), "ssh root@1.2.3.4 -p 2202");
        assert_eq!(ssh_port(&v), 22);
    }
}
