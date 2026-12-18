-- Split the log channels: the old "monitoring" channel is merged into a new
-- abuser / high-specs channel, and a dedicated materials channel is added for
-- the bot's logos and branding assets.
--
--   log_creation_channel   -> VPS creation events
--   log_abuser_channel     -> abuser / high-specs (RAM warnings, auto-suspends,
--                             resource changes)  [absorbs the old monitoring]
--   log_suspension_channel -> suspension / resume events
--   log_materials_channel  -> bot logos & materials hub
--
-- log_monitoring_channel (0002) is retained but no longer written to.

ALTER TABLE guild_settings ADD COLUMN log_abuser_channel TEXT;
ALTER TABLE guild_settings ADD COLUMN log_materials_channel TEXT;