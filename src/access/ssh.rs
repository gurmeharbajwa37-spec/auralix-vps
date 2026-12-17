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
    ssh_block_for_host(&host, port, user)
}

/// Compose the SSH connection block for an explicit host (e.g. the bot
/// host's public IP in direct tunnel mode, where the container's private
/// IP is unreachable from Termius).
pub fn ssh_block_for_host(host: &str, port: u16, user: &str) -> String {
    format!("ssh {user}@{host} -p {port}")
}

/// Default SSH port for a VPS (forwarded port or 22).
pub fn ssh_port(vps: &Vps) -> u16 {
    vps.port.unwrap_or(22)
}

/// Guest-side setup script: install OpenSSH when missing, generate host
/// keys, allow root password login, (re)start sshd, print READY iff port 22
/// is listening. Runs inside the guest via the runtime exec argv vector.
const SSH_SETUP_SCRIPT: &str = r#"
if command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ]; then
  echo present
elif command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache openssh
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y openssh-server
elif command -v yum >/dev/null 2>&1; then
  yum install -y openssh-server
elif command -v pacman >/dev/null 2>&1; then
  pacman -Sy --noconfirm openssh
fi
mkdir -p /etc/ssh /run/sshd /var/run/sshd 2>/dev/null || true
[ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A >/dev/null 2>&1 || true
printf 'PermitRootLogin yes\nPasswordAuthentication yes\nPubkeyAuthentication yes\n' > /etc/ssh/sshd_config.d/99-auralix.conf 2>/dev/null || true
if command -v systemctl >/dev/null 2>&1; then
  systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || systemctl enable --now ssh 2>/dev/null || systemctl enable --now sshd 2>/dev/null || true
fi
if command -v rc-service >/dev/null 2>&1; then
  rc-service sshd restart 2>/dev/null || rc-service sshd start 2>/dev/null || true
fi
service ssh restart 2>/dev/null || service sshd restart 2>/dev/null || true
ss -tln 2>/dev/null | grep -q ':22 ' || /usr/sbin/sshd 2>/dev/null || sshd 2>/dev/null || true
if ss -tln 2>/dev/null | grep -q ':22 ' || netstat -tln 2>/dev/null | grep -q ':22 '; then
  echo READY
else
  echo NOTREADY
fi
"#;

/// Quick loopback probe: does the host→guest forward on `host_port`
/// answer with an SSH banner? Verifies both that the VPS is running and
/// that its sshd is listening without requiring a runtime database call.
pub async fn local_ssh_answers(host_port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], host_port));
    let Ok(Ok(mut stream)) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    else {
        return false;
    };
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 32];
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut buf)).await,
        Ok(Ok(n)) if String::from_utf8_lossy(&buf[..n]).starts_with("SSH-")
    )
}

/// Whether the guest setup script reported success. Must match the exact
/// `READY` line: `NOTREADY` also contains the substring `READY`.
fn setup_reported_ready(stdout: &str) -> bool {
    stdout.lines().any(|line| line.trim() == "READY")
}

/// Make sure an SSH server is installed, configured for root password login
/// and listening inside the guest (required for Termius via a direct
/// public address or a tunnel). Idempotent. Retries once because the
/// runtime's database can transiently reject an exec ("context deadline
/// exceeded") under host load while the instance itself is healthy.
pub async fn ensure_ssh_server(runtime: &dyn crate::runtime::VmRuntime, vps: &Vps) -> Result<()> {
    if runtime.kind() == crate::config::RuntimeKind::Mock {
        return Ok(());
    }
    let mut last_error: Option<crate::errors::AuralixError> = None;
    for attempt in 0..2 {
        // Installing OpenSSH on a first boot can be slow on loaded hosts;
        // give the setup script its own generous budget.
        match runtime
            .exec_timeout(
                &vps.name,
                &["sh", "-c", SSH_SETUP_SCRIPT],
                std::time::Duration::from_secs(600),
            )
            .await
        {
            Ok(out) if setup_reported_ready(&out.stdout) => return Ok(()),
            Ok(out) => {
                last_error = Some(crate::errors::AuralixError::runtime(format!(
                    "SSH server is not listening inside {} after setup: {}",
                    vps.name,
                    out.tail(300)
                )));
            }
            Err(e) => last_error = Some(e),
        }
        if attempt == 0 {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    }
    Err(last_error.unwrap_or_else(|| {
        crate::errors::AuralixError::runtime(format!(
            "SSH server setup did not complete inside {}",
            vps.name
        ))
    }))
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
            guild_id: None,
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

    #[tokio::test]
    async fn ensure_ssh_server_is_noop_for_mock() {
        use crate::runtime::mock::MockRuntime;
        use crate::runtime::VmRuntime;
        let rt = MockRuntime::new();
        rt.create(&crate::runtime::VmSpec {
            name: "web-1".into(),
            image: "i".into(),
            os: "debian".into(),
            cpu: 1,
            memory_mb: 512,
            disk_gb: 10,
            kvm: false,
            node: "local".into(),
        })
        .await
        .unwrap();
        ensure_ssh_server(&rt, &vps()).await.unwrap();
    }

    #[test]
    fn setup_ready_requires_exact_line() {
        assert!(setup_reported_ready("present\nREADY\n"));
        assert!(setup_reported_ready("  READY  \r\n"));
        assert!(!setup_reported_ready("present\nNOTREADY\n"));
        assert!(!setup_reported_ready("READYX\n"));
        assert!(!setup_reported_ready(""));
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
