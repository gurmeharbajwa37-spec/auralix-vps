-- Make every VPS id equal to its human-readable name.
--
-- New rows already store `id = name`, but rows created before that change
-- carry a random `vps-xxxxxxxx` id, which surfaced in the &manage panel.
-- Every reference is rewritten from the old id to the name before the
-- primary key on `vps` itself is updated.

UPDATE metrics
SET vps_id = (SELECT v.name FROM vps v WHERE v.id = metrics.vps_id)
WHERE EXISTS (SELECT 1 FROM vps v WHERE v.id = metrics.vps_id AND v.id != v.name);

UPDATE alerts
SET vps_id = (SELECT v.name FROM vps v WHERE v.id = alerts.vps_id)
WHERE EXISTS (SELECT 1 FROM vps v WHERE v.id = alerts.vps_id AND v.id != v.name);

UPDATE thresholds
SET vps_id = (SELECT v.name FROM vps v WHERE v.id = thresholds.vps_id)
WHERE EXISTS (SELECT 1 FROM vps v WHERE v.id = thresholds.vps_id AND v.id != v.name);

UPDATE snapshots
SET vps_id = (SELECT v.name FROM vps v WHERE v.id = snapshots.vps_id)
WHERE EXISTS (SELECT 1 FROM vps v WHERE v.id = snapshots.vps_id AND v.id != v.name);

UPDATE ports
SET vps_id = (SELECT v.name FROM vps v WHERE v.id = ports.vps_id)
WHERE EXISTS (SELECT 1 FROM vps v WHERE v.id = ports.vps_id AND v.id != v.name);

UPDATE ssh_keys
SET vps_id = (SELECT v.name FROM vps v WHERE v.id = ssh_keys.vps_id)
WHERE EXISTS (SELECT 1 FROM vps v WHERE v.id = ssh_keys.vps_id AND v.id != v.name);

UPDATE shares
SET vps_id = (SELECT v.name FROM vps v WHERE v.id = shares.vps_id)
WHERE EXISTS (SELECT 1 FROM vps v WHERE v.id = shares.vps_id AND v.id != v.name);

UPDATE whitelist
SET vps_id = (SELECT v.name FROM vps v WHERE v.id = whitelist.vps_id)
WHERE EXISTS (SELECT 1 FROM vps v WHERE v.id = whitelist.vps_id AND v.id != v.name);

UPDATE suspensions
SET vps_id = (SELECT v.name FROM vps v WHERE v.id = suspensions.vps_id)
WHERE EXISTS (SELECT 1 FROM vps v WHERE v.id = suspensions.vps_id AND v.id != v.name);

UPDATE anti_mining
SET vps_id = (SELECT v.name FROM vps v WHERE v.id = anti_mining.vps_id)
WHERE EXISTS (SELECT 1 FROM vps v WHERE v.id = anti_mining.vps_id AND v.id != v.name);

UPDATE purge_requests
SET vps_id = (SELECT v.name FROM vps v WHERE v.id = purge_requests.vps_id)
WHERE EXISTS (SELECT 1 FROM vps v WHERE v.id = purge_requests.vps_id AND v.id != v.name);

-- keyvals keys that embed the VPS id:
--   pw:<vps_id>:<user>
--   pinggy-fwd:<vps_id>:<guest_port>
--   ssh-setup:<vps_id>
UPDATE keyvals
SET key = 'pw:' || (
        SELECT v.name FROM vps v
        WHERE v.id != v.name AND keyvals.key LIKE 'pw:' || v.id || ':%'
    ) || substr(
        keyvals.key,
        length('pw:') + length((
            SELECT v.id FROM vps v
            WHERE v.id != v.name AND keyvals.key LIKE 'pw:' || v.id || ':%'
        )) + 1
    )
WHERE EXISTS (
    SELECT 1 FROM vps v
    WHERE v.id != v.name AND keyvals.key LIKE 'pw:' || v.id || ':%'
);

UPDATE keyvals
SET key = 'pinggy-fwd:' || (
        SELECT v.name FROM vps v
        WHERE v.id != v.name AND keyvals.key LIKE 'pinggy-fwd:' || v.id || ':%'
    ) || substr(
        keyvals.key,
        length('pinggy-fwd:') + length((
            SELECT v.id FROM vps v
            WHERE v.id != v.name AND keyvals.key LIKE 'pinggy-fwd:' || v.id || ':%'
        )) + 1
    )
WHERE EXISTS (
    SELECT 1 FROM vps v
    WHERE v.id != v.name AND keyvals.key LIKE 'pinggy-fwd:' || v.id || ':%'
);

UPDATE keyvals
SET key = 'ssh-setup:' || (
        SELECT v.name FROM vps v
        WHERE v.id != v.name AND keyvals.key = 'ssh-setup:' || v.id
    )
WHERE EXISTS (
    SELECT 1 FROM vps v
    WHERE v.id != v.name AND keyvals.key = 'ssh-setup:' || v.id
);

UPDATE vps SET id = name WHERE id != name;
