CREATE TABLE IF NOT EXISTS slaves (
	id TEXT PRIMARY KEY,
	status TEXT NOT NULL DEFAULT 'online',
	last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_slaves_status_last_seen ON slaves (status, last_seen);
