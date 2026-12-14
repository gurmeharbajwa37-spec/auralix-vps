-- Auralix VPS initial schema (SQLite).
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS guild_settings (
    guild_id        TEXT PRIMARY KEY NOT NULL,
    prefix          TEXT NOT NULL DEFAULT '&',
    log_channel_id  TEXT,
    motd            TEXT,
    maintenance     INTEGER NOT NULL DEFAULT 0,
    deploy_switch   INTEGER NOT NULL DEFAULT 1,
    per_user_limit  INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id      TEXT PRIMARY KEY NOT NULL,
    deploy_count INTEGER NOT NULL DEFAULT 0,
    deploy_limit INTEGER,
    unlimited    INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admins (
    user_id    TEXT PRIMARY KEY NOT NULL,
    level      INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    name      TEXT PRIMARY KEY NOT NULL,
    kind      TEXT NOT NULL DEFAULT 'local',
    runtime   TEXT NOT NULL DEFAULT 'mock',
    url       TEXT,
    api_key   TEXT,
    enabled   INTEGER NOT NULL DEFAULT 1,
    capacity  INTEGER NOT NULL DEFAULT 10,
    tags      TEXT NOT NULL DEFAULT '',
    weight    INTEGER NOT NULL DEFAULT 1,
    status    TEXT NOT NULL DEFAULT 'unknown',
    last_seen INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vps (
    id         TEXT PRIMARY KEY NOT NULL,
    name       TEXT NOT NULL UNIQUE,
    owner_id   TEXT NOT NULL,
    node       TEXT NOT NULL DEFAULT 'local',
    runtime    TEXT NOT NULL DEFAULT 'mock',
    image      TEXT NOT NULL DEFAULT 'ubuntu:24.04',
    os         TEXT NOT NULL DEFAULT 'linux',
    status     TEXT NOT NULL DEFAULT 'creating',
    cpu        INTEGER NOT NULL DEFAULT 2,
    memory_mb  INTEGER NOT NULL DEFAULT 2048,
    disk_gb    INTEGER NOT NULL DEFAULT 20,
    ip         TEXT,
    port       INTEGER,
    meta       TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    expires_at INTEGER,
    suspended  INTEGER NOT NULL DEFAULT 0,
    source     TEXT NOT NULL DEFAULT 'free'
);
CREATE INDEX IF NOT EXISTS idx_vps_owner  ON vps(owner_id);
CREATE INDEX IF NOT EXISTS idx_vps_status ON vps(status);
CREATE INDEX IF NOT EXISTS idx_vps_node   ON vps(node);

CREATE TABLE IF NOT EXISTS jobs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL,
    payload    TEXT NOT NULL DEFAULT '{}',
    status     TEXT NOT NULL DEFAULT 'queued',
    attempts   INTEGER NOT NULL DEFAULT 0,
    progress   TEXT NOT NULL DEFAULT '',
    result     TEXT,
    error      TEXT,
    actor_id   TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id   TEXT NOT NULL,
    guild_id   TEXT,
    target     TEXT,
    action     TEXT NOT NULL,
    result     TEXT NOT NULL,
    detail     TEXT,
    ref_id     TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_time  ON audit_log(created_at);

CREATE TABLE IF NOT EXISTS metrics (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    vps_id      TEXT NOT NULL,
    ts          INTEGER NOT NULL,
    cpu_pct     REAL NOT NULL DEFAULT 0,
    mem_pct     REAL NOT NULL DEFAULT 0,
    disk_pct    REAL NOT NULL DEFAULT 0,
    net_in_kbps REAL NOT NULL DEFAULT 0,
    net_out_kbps REAL NOT NULL DEFAULT 0,
    uptime_s    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_metrics_vps ON metrics(vps_id, ts);

CREATE TABLE IF NOT EXISTS alerts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    vps_id     TEXT,
    kind       TEXT NOT NULL,
    message    TEXT NOT NULL,
    severity   TEXT NOT NULL DEFAULT 'warning',
    acked      INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS thresholds (
    guild_id     TEXT NOT NULL,
    vps_id       TEXT,
    cpu_pct      REAL NOT NULL DEFAULT 85,
    mem_pct      REAL NOT NULL DEFAULT 85,
    disk_pct     REAL NOT NULL DEFAULT 90,
    bandwidth_gb REAL NOT NULL DEFAULT 100,
    PRIMARY KEY (guild_id, vps_id)
);

CREATE TABLE IF NOT EXISTS plans (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id   TEXT,
    code       TEXT NOT NULL,
    name       TEXT NOT NULL,
    cpu        INTEGER NOT NULL,
    memory_mb  INTEGER NOT NULL,
    disk_gb    INTEGER NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS plan_requests (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id     TEXT,
    user_id      TEXT NOT NULL,
    plan_code    TEXT NOT NULL,
    note         TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'open',
    closed_by    TEXT,
    close_reason TEXT,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS invites (
    guild_id   TEXT NOT NULL,
    inviter_id TEXT NOT NULL,
    invitee_id TEXT NOT NULL,
    joined_at  INTEGER NOT NULL,
    left_at    INTEGER,
    active     INTEGER NOT NULL DEFAULT 1,
    rewarded   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (guild_id, invitee_id)
);
CREATE INDEX IF NOT EXISTS idx_invites_inviter ON invites(guild_id, inviter_id);

CREATE TABLE IF NOT EXISTS invite_rewards (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id      TEXT,
    role_id       TEXT NOT NULL,
    invites_needed INTEGER NOT NULL DEFAULT 1,
    title         TEXT NOT NULL DEFAULT 'Invite reward',
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS keyvals (
    key        TEXT PRIMARY KEY NOT NULL,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshots (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    vps_id     TEXT NOT NULL,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL DEFAULT 'snapshot',
    size_mb    INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_vps ON snapshots(vps_id);

CREATE TABLE IF NOT EXISTS ports (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    vps_id     TEXT NOT NULL,
    port       INTEGER NOT NULL,
    protocol   TEXT NOT NULL DEFAULT 'tcp',
    owner_id   TEXT,
    created_at INTEGER NOT NULL,
    UNIQUE (vps_id, port, protocol)
);

CREATE TABLE IF NOT EXISTS ssh_keys (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    vps_id      TEXT NOT NULL,
    label       TEXT NOT NULL DEFAULT 'key',
    fingerprint TEXT NOT NULL,
    public_key  TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS shares (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    vps_id     TEXT NOT NULL,
    token      TEXT NOT NULL UNIQUE,
    kind       TEXT NOT NULL DEFAULT 'web',
    share_user TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    active     INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS whitelist (
    vps_id     TEXT NOT NULL,
    user_id    TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (vps_id, user_id)
);

CREATE TABLE IF NOT EXISTS suspensions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    vps_id     TEXT NOT NULL,
    actor_id   TEXT NOT NULL,
    action     TEXT NOT NULL,
    reason     TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS anti_mining (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    vps_id     TEXT NOT NULL,
    score      INTEGER NOT NULL DEFAULT 0,
    reason     TEXT NOT NULL DEFAULT '',
    resolved   INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
