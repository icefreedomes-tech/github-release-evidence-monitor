-- Run only during an offline rollback. Keep the new state so no quota history is lost.
-- Version 1 ignores this table and does not enforce its limits.
BEGIN IMMEDIATE;
CREATE INDEX IF NOT EXISTS snapshots_repo ON snapshots(repo, id);
PRAGMA user_version=1;
COMMIT;
