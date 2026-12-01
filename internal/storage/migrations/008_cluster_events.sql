CREATE TABLE IF NOT EXISTS cluster_events (
	id BIGSERIAL PRIMARY KEY,
	origin_master TEXT NOT NULL,
	envelope_json JSONB NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cluster_events_created ON cluster_events (created_at);
