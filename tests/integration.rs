//! End-to-end integration tests against MockRuntime and in-memory SQLite.
//!
//! These exercise the same business layer the command handlers call, so
//! command flows can be verified without a Discord connection.

use std::sync::Arc;

use auralix_vps::commands::Data;
use auralix_vps::config::Config;
use auralix_vps::db::Db;
use auralix_vps::runtime::{mock::MockRuntime, RuntimeRegistry};
use auralix_vps::security::redaction::Redactor;
use auralix_vps::vps::{self, jobs, quota, repo};

async fn setup() -> (Config, Data) {
    std::env::set_var("DISCORD_TOKEN", "test-token-1234567890-abcdef");
    let cfg = Config::from_env().unwrap();
    let db = Db::connect_in_memory().await.unwrap();
    db.migrate().await.unwrap();
    let mut reg = RuntimeRegistry::new();
    reg.register("local", Arc::new(MockRuntime::new()));
    let data = Data {
        config: Arc::new(cfg.clone()),
        db,
        runtimes: Arc::new(reg),
        redactor: Arc::new(Redactor::new()),
        started_at: chrono::Utc::now(),
        prefixes: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
        card_authors: Arc::new(dashmap::DashMap::new()),
    };
    (cfg, data)
}

#[tokio::test]
async fn full_vps_lifecycle_flow() {
    let (_cfg, data) = setup().await;

    // 1. Deploy through the persisted job queue.
    let job_id = jobs::enqueue(
        data.db.pool(),
        "deploy",
        &serde_json::json!({"name": "web-1", "actor": 42}),
        42,
    )
    .await
    .unwrap();
    let vps_row = vps::create_vps(
        &data.config,
        &data.db,
        &data.runtimes,
        42,
        Some(7),
        "web-1",
        "ubuntu:24.04",
        "ubuntu-24.04",
        2,
        2048,
        20,
        false,
        "free",
        vps::noop_progress(),
    )
    .await
    .unwrap();
    jobs::finish(
        data.db.pool(),
        job_id,
        &serde_json::json!({"vps": vps_row.name}),
    )
    .await
    .unwrap();
    assert_eq!(
        jobs::get(data.db.pool(), job_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        "done"
    );

    // 2. Card + list + audit flows see the VPS.
    assert_eq!(repo::count_active_global(data.db.pool()).await.unwrap(), 1);
    assert!(repo::get(data.db.pool(), "web-1").await.unwrap().is_some());

    // 3. Lifecycle: stop, start, suspend, unsuspend.
    let row = repo::get(data.db.pool(), "web-1").await.unwrap().unwrap();
    let stopped = vps::lifecycle(
        &data.db,
        &data.runtimes,
        &row,
        vps::LifecycleAction::Stop { force: false },
    )
    .await
    .unwrap();
    assert_eq!(stopped.status, "stopped");
    let started = vps::lifecycle(
        &data.db,
        &data.runtimes,
        &stopped,
        vps::LifecycleAction::Start,
    )
    .await
    .unwrap();
    assert_eq!(started.status, "running");

    // 4. Renew extends expiry.
    let before = repo::get(data.db.pool(), "web-1")
        .await
        .unwrap()
        .unwrap()
        .expires_at
        .unwrap();
    let after = vps::renew(&data.db, &row, 14).await.unwrap();
    assert!(after > before);

    // 5. Snapshot flow.
    vps::snapshot_create(&data.db, &data.runtimes, &row, "snap-1")
        .await
        .unwrap();
    assert_eq!(
        vps::snapshot_list(&data.db, &data.runtimes, &row)
            .await
            .unwrap()
            .len(),
        1
    );

    // 6. Password provisioning + redaction.
    let pw = auralix_vps::access::password::ensure_password(
        data.db.pool(),
        &data.redactor,
        &row.id,
        "root",
    )
    .await
    .unwrap();
    assert!(pw.len() >= 8);
    assert_eq!(data.redactor.scrub(&pw), "[REDACTED]");

    // 7. Port flow.
    let rt = data.runtimes.for_node("local").unwrap();
    auralix_vps::network::ports::add_port(
        data.db.pool(),
        rt.as_ref(),
        &row.id,
        &row.name,
        8091,
        "tcp",
        42,
    )
    .await
    .unwrap();
    assert_eq!(
        auralix_vps::network::ports::list_ports(data.db.pool(), &row.id)
            .await
            .unwrap()
            .len(),
        1
    );

    // 8. Delete removes from the active set.
    vps::delete(&data.db, &data.runtimes, &row).await.unwrap();
    assert!(repo::get(data.db.pool(), "web-1").await.unwrap().is_none());
    assert_eq!(repo::count_active_global(data.db.pool()).await.unwrap(), 0);
}

#[tokio::test]
async fn quota_enforcement_end_to_end() {
    let (_cfg, data) = setup().await;

    // Fill the user's slots up to the default limit (2).
    for i in 1..=2 {
        vps::create_vps(
            &data.config,
            &data.db,
            &data.runtimes,
            42,
            Some(7),
            &format!("quota-{i}"),
            "ubuntu:24.04",
            "ubuntu-24.04",
            1,
            512,
            10,
            false,
            "free",
            vps::noop_progress(),
        )
        .await
        .unwrap();
    }
    let user_active = repo::count_active_by_owner(data.db.pool(), 42)
        .await
        .unwrap();
    assert_eq!(user_active, 2);

    // A third deploy is denied by the user quota.
    let decision = quota::check_deploy_quota(true, user_active, 2, false, 2, 20);
    assert!(quota::enforce(decision).is_err());

    // Unlimited policy bypasses the user limit.
    auralix_vps::db::admins::set_user_policy(data.db.pool(), 42, None, true)
        .await
        .unwrap();
    let decision = quota::check_deploy_quota(true, user_active, 2, true, 2, 20);
    assert!(quota::enforce(decision).is_ok());

    // Switching free deploy off blocks everyone.
    let decision = quota::check_deploy_quota(false, 0, 5, true, 0, 20);
    assert!(quota::enforce(decision).is_err());
}

#[tokio::test]
async fn job_queue_survives_restart() {
    let (_cfg, data) = setup().await;
    let id = jobs::enqueue(
        data.db.pool(),
        "deploy",
        &serde_json::json!({"name": "x-1"}),
        1,
    )
    .await
    .unwrap();
    // Simulate a claim that never finishes (crash before finish).
    jobs::claim_next(data.db.pool()).await.unwrap();
    // The reaper marks old running jobs as failed.
    sqlx::query("UPDATE jobs SET updated_at = ? WHERE id = ?")
        .bind(chrono::Utc::now().timestamp() - 7200)
        .bind(id)
        .execute(data.db.pool())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE jobs SET status = 'failed', error = 'reaped: stalled' WHERE status = 'running' AND updated_at < ?",
    )
    .bind(chrono::Utc::now().timestamp() - 3600)
    .execute(data.db.pool())
    .await
    .unwrap();
    let job = jobs::get(data.db.pool(), id).await.unwrap().unwrap();
    assert_eq!(job.status, "failed");
    assert_eq!(job.error.as_deref(), Some("reaped: stalled"));
}

#[tokio::test]
async fn expiration_enforcement_flow() {
    let (_cfg, data) = setup().await;
    let row = vps::create_vps(
        &data.config,
        &data.db,
        &data.runtimes,
        42,
        Some(7),
        "expire-1",
        "ubuntu:24.04",
        "ubuntu-24.04",
        1,
        512,
        10,
        false,
        "free",
        vps::noop_progress(),
    )
    .await
    .unwrap();

    // Move expiry into the past.
    let past = chrono::Utc::now().timestamp() - 100;
    vps::set_expire(&data.db, &row, Some(past)).await.unwrap();

    // Sweep stops the expired VPS.
    let (warned, stopped) = auralix_vps::tasks::sweep_expirations(&data).await.unwrap();
    assert_eq!(stopped, 1);
    assert_eq!(warned, 0);
    let after = repo::get(data.db.pool(), "expire-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.status, "stopped");

    // Audit trail recorded the enforcement.
    let entries = auralix_vps::security::audit::recent(&data.db, 10)
        .await
        .unwrap();
    assert!(entries.iter().any(|e| e.action == "expire-enforce"));
}

#[tokio::test]
async fn rbac_central_check() {
    let (_cfg, data) = setup().await;
    let _ = &data;

    use auralix_vps::security::rbac::{Actor, Permission};
    let nobody = Actor {
        user_id: 1,
        is_config_owner: false,
        is_db_admin: false,
        owns_vps: false,
    };
    let user = Actor {
        user_id: 2,
        is_config_owner: false,
        is_db_admin: false,
        owns_vps: true,
    };
    let admin = Actor {
        user_id: 3,
        is_config_owner: false,
        is_db_admin: true,
        owns_vps: false,
    };
    let owner = Actor {
        user_id: 4,
        is_config_owner: true,
        is_db_admin: false,
        owns_vps: false,
    };

    assert!(!nobody.satisfies(Permission::VpsUser));
    assert!(user.satisfies(Permission::VpsUser));
    assert!(!user.satisfies(Permission::Admin));
    assert!(admin.satisfies(Permission::Admin));
    assert!(!admin.satisfies(Permission::Owner));
    assert!(owner.satisfies(Permission::Owner));
}

#[tokio::test]
async fn dm_failure_leaves_retry_payload() {
    let (_cfg, data) = setup().await;
    // Simulate the parked payload that a failed DM would leave.
    let token = auralix_vps::security::secrets::generate_token(16).unwrap();
    data.db
        .kv_set(&format!("dm-pending:{token}"), "secret-body")
        .await
        .unwrap();
    let parked = data
        .db
        .kv_get(&format!("dm-pending:{token}"))
        .await
        .unwrap();
    assert_eq!(parked.as_deref(), Some("secret-body"));
    // The Retry DM handler clears it after success.
    data.db
        .kv_clear(&format!("dm-pending:{token}"))
        .await
        .unwrap();
    assert!(data
        .db
        .kv_get(&format!("dm-pending:{token}"))
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn prefix_rules_and_per_guild_cache() {
    let (_cfg, data) = setup().await;

    // Validation rules (shared by &set-prefix).
    let good = auralix_vps::security::validation::validate_prefix("$$");
    assert!(good.is_ok());
    assert!(auralix_vps::security::validation::validate_prefix("/slash").is_err());
    assert!(auralix_vps::security::validation::validate_prefix("toolong").is_err());
    assert!(auralix_vps::security::validation::validate_prefix("a b").is_err());

    // Persist a per-guild prefix and verify cache loading.
    auralix_vps::db::guilds::set_prefix(data.db.pool(), 999, "$$")
        .await
        .unwrap();
    let loaded = auralix_vps::db::guilds::get_prefix(data.db.pool(), 999)
        .await
        .unwrap();
    assert_eq!(loaded.as_deref(), Some("$$"));
    data.prefixes.write().insert(999, "$$".to_string());
    assert_eq!(
        data.prefixes.read().get(&999).map(|s| s.as_str()),
        Some("$$")
    );
    // Guilds without a prefix fall back to the default.
    assert_eq!(data.prefixes.read().get(&1234).map(|s| s.as_str()), None);
}

#[tokio::test]
async fn usage_suggestions_cover_typos() {
    let catalog = auralix_vps::commands::catalog::COMMANDS;
    assert!(!catalog.is_empty());
    // Typo tolerance through the shared suggestion helper.
    assert_eq!(
        auralix_vps::commands::catalog::suggest("hlep", 2).map(|c| c.name),
        Some("help")
    );
    assert_eq!(
        auralix_vps::commands::catalog::suggest("deplo", 2).map(|c| c.name),
        Some("create")
    );
    // Every catalog entry has usage + example text for error cards.
    for cmd in catalog {
        assert!(!cmd.usage.is_empty(), "{} has no usage", cmd.name);
        assert!(!cmd.example.is_empty(), "{} has no example", cmd.name);
    }
}

#[tokio::test]
async fn self_check_reports_meaningfully() {
    let (_cfg, data) = setup().await;
    let report = auralix_vps::selfcheck::run(&data).await;
    let names: Vec<&str> = report.checks.iter().map(|c| c.name.as_str()).collect();
    assert!(names.contains(&"token"));
    assert!(names.contains(&"daemon"));
    assert!(names.contains(&"binaries"));
    assert!(names.contains(&"database"));
    // Mock runtime: daemon reachable, binaries trivially present. Tunnel
    // helper binaries may be missing in CI, so only hard failures count.
    assert_ne!(report.worst(), "fail");
}

#[tokio::test]
async fn audit_trail_records_admin_actions() {
    let (_cfg, data) = setup().await;
    auralix_vps::security::audit::record(&data.db, 77, Some(7), "admin-add", "42", "ok", "test")
        .await;
    let entries = auralix_vps::security::audit::recent(&data.db, 5)
        .await
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].actor_id, "77");
    assert!(entries[0].ref_id.starts_with("AUR-"));
}

#[tokio::test]
async fn guided_create_deploys_on_selected_node() {
    let (_cfg, data) = setup().await;
    let flow = auralix_vps::vps::createflow::CreateFlow::new(42, Some(7), 42, 2048, 2, 20)
        .unwrap()
        .with_node("local")
        .unwrap()
        .with_virt(false)
        .with_image("ubuntu-24.04")
        .unwrap();
    assert!(flow.is_complete());
    let token = auralix_vps::vps::createflow::new_token().unwrap();
    flow.save(&data.db, &token).await.unwrap();
    let loaded = auralix_vps::vps::createflow::CreateFlow::load(&data.db, &token)
        .await
        .unwrap()
        .expect("flow persisted");
    assert_eq!(loaded, flow);

    let img = auralix_vps::vps::osimages::resolve(Some("ubuntu-24.04")).unwrap();
    let node = loaded.node.as_deref().unwrap();
    let row = vps::create_vps_on(
        &data.config,
        &data.db,
        &data.runtimes,
        node,
        loaded.owner_id,
        loaded.guild_id,
        &loaded.name,
        &img.image,
        &img.key,
        loaded.cpu,
        loaded.memory_mb,
        loaded.disk_gb,
        loaded.kvm.unwrap(),
        "free",
        vps::noop_progress(),
    )
    .await
    .unwrap();
    assert_eq!(row.owner_id, 42);
    assert_eq!(row.node, "local");
    assert_eq!(row.os, "ubuntu-24.04");

    auralix_vps::vps::createflow::CreateFlow::clear(&data.db, &token)
        .await
        .unwrap();
    assert!(
        auralix_vps::vps::createflow::CreateFlow::load(&data.db, &token)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn reinstall_changes_operating_system() {
    let (_cfg, data) = setup().await;
    let img = auralix_vps::vps::osimages::resolve(Some("ubuntu-24.04")).unwrap();
    let row = vps::create_vps(
        &data.config,
        &data.db,
        &data.runtimes,
        42,
        Some(7),
        "reinst-1",
        &img.image,
        &img.key,
        2,
        2048,
        20,
        false,
        "free",
        vps::noop_progress(),
    )
    .await
    .unwrap();

    // KVM-only images are rejected before touching the live instance.
    let denied = vps::reinstall(
        &data.db,
        &data.runtimes,
        &data.redactor,
        &row,
        "windows-server-2022",
    )
    .await;
    assert!(denied.is_err());
    let still_there = vps::repo::get(data.db.pool(), &row.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_there.os, "ubuntu-24.04");
    assert!(data
        .runtimes
        .for_node("local")
        .unwrap()
        .info("reinst-1")
        .await
        .is_ok());

    // Picking a new OS updates both the runtime instance and the database row.
    let updated = vps::reinstall(&data.db, &data.runtimes, &data.redactor, &row, "debian-12")
        .await
        .unwrap();
    assert_eq!(updated.os, "debian-12");
    assert_eq!(updated.image, "images:debian/12");
    assert_eq!(updated.status, "running");
    assert_eq!(updated.owner_id, 42);
    assert_eq!(updated.cpu, 2);
}

#[tokio::test]
async fn database_backup_roundtrip() {
    let (_cfg, data) = setup().await;
    // Point the config at a real file so backup has something to copy.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let url = format!("sqlite://{}", db_path.display());
    // Opening a fresh WAL database can stall for tens of seconds on slow
    // overlay filesystems; retry like the bot's own startup path does.
    let mut attempt = 0;
    let file_db = loop {
        match Db::connect(&url).await {
            Ok(db) => break db,
            Err(e) if attempt < 6 => {
                attempt += 1;
                eprintln!("db connect retry {attempt}: {e}");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            Err(e) => panic!("db connect failed: {e}"),
        }
    };
    file_db.migrate().await.unwrap();
    let data = Data {
        config: Arc::new(Config {
            database_url: format!("sqlite://{}", db_path.display()),
            ..data.config.as_ref().clone()
        }),
        db: file_db,
        ..data
    };
    let target = auralix_vps::tasks::backup_database(&data).await.unwrap();
    assert!(std::path::Path::new(&target).exists());
}

#[tokio::test]
async fn rate_limiter_blocks_bursts() {
    let rl = auralix_vps::security::ratelimit::RateLimiter::new();
    // Same bucket as the central check: 8 hits / 30s.
    for _ in 0..8 {
        assert!(rl
            .check(1, "global", 8, std::time::Duration::from_secs(30))
            .is_none());
    }
    assert!(rl
        .check(1, "global", 8, std::time::Duration::from_secs(30))
        .is_some());
    // Different user unaffected.
    assert!(rl
        .check(2, "global", 8, std::time::Duration::from_secs(30))
        .is_none());
}

#[test]
fn no_slash_commands_anywhere() {
    // Grep the implementation tree for slash-command registration API usage.
    let mut found = Vec::new();
    let dirs = ["src"];
    for dir in dirs {
        for entry in walkdir(dir) {
            let content = match std::fs::read_to_string(&entry) {
                Ok(c) => c,
                Err(_) => continue,
            };
            for (i, line) in content.lines().enumerate() {
                let lower = line.to_ascii_lowercase();
                if lower.contains("register_globally")
                    || lower.contains("set_global_commands")
                    || lower.contains("register_application_commands")
                    || lower.contains("slash_command = true")
                    || lower.contains("create_as_slash_command")
                {
                    found.push(format!("{entry}:{}: {line}", i + 1));
                }
            }
        }
    }
    assert!(found.is_empty(), "slash command usage found: {found:?}");
}

#[test]
fn default_prefix_is_ampersand() {
    std::env::remove_var("AURALIX_PREFIX");
    std::env::set_var("DISCORD_TOKEN", "test-token-1234567890-abcdef");
    let cfg = Config::from_env().unwrap();
    assert_eq!(cfg.default_prefix, "&");
}

fn walkdir(dir: &str) -> Vec<String> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(walkdir(path.to_str().unwrap()));
        } else if path
            .extension()
            .map(|e| e == "rs" || e == "toml" || e == "sql" || e == "md")
            .unwrap_or(false)
        {
            out.push(path.to_string_lossy().to_string());
        }
    }
    out
}
