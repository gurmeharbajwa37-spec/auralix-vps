-- Purge-decision requests: an admin asks to purge a VPS and the owner has a
-- confirmation window (12h) to keep it. Unconfirmed, past-deadline requests
-- are auto-purged by a background task. `status` is one of
-- pending | confirmed | purged | cancelled.

CREATE TABLE IF NOT EXISTS purge_requests (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    vps_id       TEXT NOT NULL,
    vps_name     TEXT NOT NULL,
    owner_id     TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    guild_id     TEXT,
    deadline     INTEGER NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_purge_requests_status ON purge_requests(status);
CREATE INDEX IF NOT EXISTS idx_purge_requests_vps    ON purge_requests(vps_id);