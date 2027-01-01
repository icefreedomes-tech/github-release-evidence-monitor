-- Additive version 2 migration. No existing observations or proofs are rewritten.
BEGIN IMMEDIATE;
CREATE INDEX IF NOT EXISTS ix_snapshots_repo_observed ON snapshots(repo, observed, id);
CREATE TABLE IF NOT EXISTS monitor_state (
    name TEXT NOT NULL CONSTRAINT pk_monitor_state PRIMARY KEY,
    value INTEGER NOT NULL CONSTRAINT ck_monitor_state_nonnegative CHECK (value >= 0)
);
PRAGMA user_version=2;
COMMIT;
