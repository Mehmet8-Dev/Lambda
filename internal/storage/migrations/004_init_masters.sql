CREATE TABLE IF NOT EXISTS masters (
    id TEXT PRIMARY KEY,
    addr TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'online',
    is_leader BOOLEAN NOT NULL DEFAULT TRUE,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_masters_status_last_seen ON masters (status, last_seen);
