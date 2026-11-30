CREATE TABLE IF NOT EXISTS tasks (
	id TEXT PRIMARY KEY,
	slave_id TEXT NOT NULL REFERENCES slaves(id) ON DELETE CASCADE,
	action TEXT NOT NULL,
	payload BYTEA,
	status TEXT NOT NULL DEFAULT 'pending',
	result BYTEA,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_tasks_status_created ON tasks (status, created_at);
