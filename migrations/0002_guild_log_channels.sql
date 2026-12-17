-- Per-guild private log channels and a guild association on VPS rows so
-- fleet-wide events (creation, monitoring, suspension) can be routed to the
-- owning server's admin-only log channels.

ALTER TABLE vps ADD COLUMN guild_id TEXT;
CREATE INDEX IF NOT EXISTS idx_vps_guild ON vps(guild_id);

ALTER TABLE guild_settings ADD COLUMN log_creation_channel TEXT;
ALTER TABLE guild_settings ADD COLUMN log_monitoring_channel TEXT;
ALTER TABLE guild_settings ADD COLUMN log_suspension_channel TEXT;