package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

const DefaultPostgresDSN = "postgres://localhost:5099/lambda?sslmode=disable"

type SlaveRecord struct {
	ID       string
	Status   string
	LastSeen time.Time
}

type Store interface {
	Migrate(ctx context.Context) error
	UpsertSlave(ctx context.Context, id, status string) error
	UpdateHeartbeat(ctx context.Context, id string) error
	MarkOfflineStale(ctx context.Context, ttl time.Duration) (int64, error)
	ListAliveSlaves(ctx context.Context) ([]SlaveRecord, error)
	Close() error
}

type PostgresStore struct {
	primary *sql.DB // write operations
	replica *sql.DB // read-only operations
}

func NewPostgresStore(primaryDSN, replicaDSN string) (*PostgresStore, error) {
	if primaryDSN == "" {
		primaryDSN = DefaultPostgresDSN
	}
	primary, err := sql.Open("pgx", primaryDSN)
	if err != nil {
		return nil, fmt.Errorf("open primary db: %w", err)
	}
	primary.SetMaxOpenConns(25)
	primary.SetMaxIdleConns(10)
	primary.SetConnMaxLifetime(30 * time.Minute)

	replica := primary
	if replicaDSN != "" && replicaDSN != primaryDSN {
		replica, err = sql.Open("pgx", replicaDSN)
		if err != nil {
			_ = primary.Close()
			return nil, fmt.Errorf("open replica db: %w", err)
		}
		replica.SetMaxOpenConns(25)
		replica.SetMaxIdleConns(10)
		replica.SetConnMaxLifetime(30 * time.Minute)
	}

	return &PostgresStore{primary: primary, replica: replica}, nil
}

func (s *PostgresStore) Migrate(ctx context.Context) error {
	const schema = `
CREATE TABLE IF NOT EXISTS slaves (
	id TEXT PRIMARY KEY,
	status TEXT NOT NULL DEFAULT 'online',
	last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_slaves_status_last_seen ON slaves (status, last_seen);

CREATE TABLE IF NOT EXISTS tasks (
	id TEXT PRIMARY KEY,
	slave_id TEXT NOT NULL REFERENCES slaves(id) ON DELETE CASCADE,
	action TEXT NOT NULL,
	payload BYTEA,
	status TEXT NOT NULL DEFAULT 'pending',
	result BYTEA,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);`
	_, err := s.primary.ExecContext(ctx, schema)
	return err
}

func (s *PostgresStore) UpsertSlave(ctx context.Context, id, status string) error {
	const q = `
INSERT INTO slaves (id, status, last_seen)
VALUES ($1, $2, NOW())
ON CONFLICT (id) DO UPDATE
SET status = EXCLUDED.status, last_seen = NOW();`
	_, err := s.primary.ExecContext(ctx, q, id, status)
	return err
}

func (s *PostgresStore) UpdateHeartbeat(ctx context.Context, id string) error {
	const q = `
UPDATE slaves
SET status = 'online', last_seen = NOW()
WHERE id = $1;`
	_, err := s.primary.ExecContext(ctx, q, id)
	return err
}

func (s *PostgresStore) MarkOfflineStale(ctx context.Context, ttl time.Duration) (int64, error) {
	const q = `
UPDATE slaves
SET status = 'offline'
WHERE status = 'online' AND last_seen < NOW() - ($1 * INTERVAL '1 millisecond');`
	res, err := s.primary.ExecContext(ctx, q, ttl.Milliseconds())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *PostgresStore) ListAliveSlaves(ctx context.Context) ([]SlaveRecord, error) {
	const q = `
SELECT id, status, last_seen
FROM slaves
WHERE status = 'online'
ORDER BY last_seen DESC;`
	rows, err := s.replica.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SlaveRecord
	for rows.Next() {
		var r SlaveRecord
		if err := rows.Scan(&r.ID, &r.Status, &r.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PostgresStore) Close() error {
	var err1 error
	if s.replica != nil && s.replica != s.primary {
		err1 = s.replica.Close()
	}
	err2 := s.primary.Close()
	if err1 != nil {
		return err1
	}
	return err2
}
