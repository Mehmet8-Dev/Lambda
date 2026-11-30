package storage

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

const DefaultPostgresDSN = "postgres://localhost:5099/lambda?sslmode=disable"

type DBConfig struct {
	PrimaryDSN      string
	ReplicaDSN      string
	RequireTLS      bool
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
}

type SlaveRecord struct {
	ID       string
	Status   string
	LastSeen time.Time
}

type TaskRecord struct {
	ID      string
	SlaveID string
	Action  string
	Payload []byte
}

type TaskDetail struct {
	ID        string    `json:"id"`
	SlaveID   string    `json:"slave_id"`
	Action    string    `json:"action"`
	Payload   []byte    `json:"payload,omitempty"`
	Status    string    `json:"status"`
	Result    []byte    `json:"result,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type PeerRecord struct {
	SlaveID      string
	Addr         string
	Capabilities string
	UpdatedAt    time.Time
}

type Store interface {
	Migrate(ctx context.Context) error
	UpsertSlave(ctx context.Context, id, status string) error
	UpdateHeartbeat(ctx context.Context, id string) error
	MarkOfflineStale(ctx context.Context, ttl time.Duration) (int64, error)
	ListAliveSlaves(ctx context.Context) ([]SlaveRecord, error)
	ClaimPendingTasks(ctx context.Context, limit int) ([]TaskRecord, error)
	UpdateTaskResult(ctx context.Context, id, status string, result []byte) error
	UpsertPeer(ctx context.Context, slaveID, addr, capabilities string) error
	ListPeers(ctx context.Context) ([]PeerRecord, error)
	LogAudit(ctx context.Context, slaveID, action, status, detail string) error
	QueryPGStats(ctx context.Context) (activeConns int, replicationLagBytes int64, err error)
	CreateTask(ctx context.Context, id, slaveID, action string, payload []byte) error
	GetTask(ctx context.Context, id string) (TaskDetail, error)
	Close() error
}

type PostgresStore struct {
	primary     *sql.DB
	replica     *sql.DB
	primaryDown atomic.Bool
}

func NewPostgresStore(primaryDSN, replicaDSN string) (*PostgresStore, error) {
	return NewPostgresStoreWithConfig(DBConfig{
		PrimaryDSN: primaryDSN,
		ReplicaDSN: replicaDSN,
	})
}

func NewPostgresStoreWithConfig(cfg DBConfig) (*PostgresStore, error) {
	if cfg.PrimaryDSN == "" {
		cfg.PrimaryDSN = DefaultPostgresDSN
	}
	if cfg.RequireTLS && strings.Contains(cfg.PrimaryDSN, "sslmode=disable") {
		cfg.PrimaryDSN = strings.Replace(cfg.PrimaryDSN, "sslmode=disable", "sslmode=require", 1)
	}
	if cfg.MaxOpenConns <= 0 {
		cfg.MaxOpenConns = 50
	}
	if cfg.MaxIdleConns <= 0 {
		cfg.MaxIdleConns = 20
	}
	if cfg.ConnMaxLifetime <= 0 {
		cfg.ConnMaxLifetime = 30 * time.Minute
	}

	primary, err := sql.Open("pgx", cfg.PrimaryDSN)
	if err != nil {
		return nil, fmt.Errorf("open primary db: %w", err)
	}
	primary.SetMaxOpenConns(cfg.MaxOpenConns)
	primary.SetMaxIdleConns(cfg.MaxIdleConns)
	primary.SetConnMaxLifetime(cfg.ConnMaxLifetime)

	replica := primary
	if cfg.ReplicaDSN != "" && cfg.ReplicaDSN != cfg.PrimaryDSN {
		if cfg.RequireTLS && strings.Contains(cfg.ReplicaDSN, "sslmode=disable") {
			cfg.ReplicaDSN = strings.Replace(cfg.ReplicaDSN, "sslmode=disable", "sslmode=require", 1)
		}
		replica, err = sql.Open("pgx", cfg.ReplicaDSN)
		if err != nil {
			_ = primary.Close()
			return nil, fmt.Errorf("open replica db: %w", err)
		}
		replica.SetMaxOpenConns(cfg.MaxOpenConns)
		replica.SetMaxIdleConns(cfg.MaxIdleConns)
		replica.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	}

	return &PostgresStore{primary: primary, replica: replica}, nil
}

// writeDB returns primary, or falls back to replica if primary is marked down (fail-over).
func (s *PostgresStore) writeDB() *sql.DB {
	if s.primaryDown.Load() && s.replica != nil {
		return s.replica
	}
	return s.primary
}

func (s *PostgresStore) Migrate(ctx context.Context) error {
	return runMigrations(ctx, s.writeDB())
}

func (s *PostgresStore) UpsertSlave(ctx context.Context, id, status string) error {
	const q = `
INSERT INTO slaves (id, status, last_seen)
VALUES ($1, $2, NOW())
ON CONFLICT (id) DO UPDATE
SET status = EXCLUDED.status, last_seen = NOW();`
	_, err := s.writeDB().ExecContext(ctx, q, id, status)
	return err
}

func (s *PostgresStore) UpdateHeartbeat(ctx context.Context, id string) error {
	const q = `
UPDATE slaves
SET status = 'online', last_seen = NOW()
WHERE id = $1;`
	_, err := s.writeDB().ExecContext(ctx, q, id)
	return err
}

func (s *PostgresStore) MarkOfflineStale(ctx context.Context, ttl time.Duration) (int64, error) {
	const q = `
UPDATE slaves
SET status = 'offline'
WHERE status = 'online' AND last_seen < NOW() - ($1 * INTERVAL '1 millisecond');`
	res, err := s.writeDB().ExecContext(ctx, q, ttl.Milliseconds())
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

func (s *PostgresStore) ClaimPendingTasks(ctx context.Context, limit int) ([]TaskRecord, error) {
	if limit <= 0 {
		limit = 32
	}
	const q = `
UPDATE tasks
SET status = 'dispatched', updated_at = NOW()
WHERE id IN (
	SELECT id FROM tasks
	WHERE status = 'pending'
	ORDER BY created_at ASC
	LIMIT $1
	FOR UPDATE SKIP LOCKED
)
RETURNING id, slave_id, action, payload;`
	rows, err := s.writeDB().QueryContext(ctx, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TaskRecord
	for rows.Next() {
		var t TaskRecord
		if err := rows.Scan(&t.ID, &t.SlaveID, &t.Action, &t.Payload); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpdateTaskResult(ctx context.Context, id, status string, result []byte) error {
	const q = `
UPDATE tasks
SET status = $2, result = $3, updated_at = NOW()
WHERE id = $1;`
	_, err := s.writeDB().ExecContext(ctx, q, id, status, result)
	return err
}

func (s *PostgresStore) CreateTask(ctx context.Context, id, slaveID, action string, payload []byte) error {
	const q = `
	INSERT INTO tasks (id, slave_id, action, payload, status)
	VALUES ($1, $2, $3, $4, 'pending');`
	_, err := s.writeDB().ExecContext(ctx, q, id, slaveID, action, payload)
	return err
}

func (s *PostgresStore) GetTask(ctx context.Context, id string) (TaskDetail, error) {
	const q = `
	SELECT id, slave_id, action, payload, status, result, created_at, updated_at
	FROM tasks
	WHERE id = $1;`
	var t TaskDetail
	err := s.replica.QueryRowContext(ctx, q, id).Scan(
		&t.ID, &t.SlaveID, &t.Action, &t.Payload,
		&t.Status, &t.Result, &t.CreatedAt, &t.UpdatedAt,
	)
	return t, err
}

func (s *PostgresStore) UpsertPeer(ctx context.Context, slaveID, addr, capabilities string) error {
	const q = `
INSERT INTO slave_peers (slave_id, addr, capabilities, updated_at)
VALUES ($1, $2, $3, NOW())
ON CONFLICT (slave_id) DO UPDATE
SET addr = EXCLUDED.addr, capabilities = EXCLUDED.capabilities, updated_at = NOW();`
	_, err := s.writeDB().ExecContext(ctx, q, slaveID, addr, capabilities)
	return err
}

func (s *PostgresStore) ListPeers(ctx context.Context) ([]PeerRecord, error) {
	const q = `
SELECT p.slave_id, p.addr, p.capabilities, p.updated_at
FROM slave_peers p
JOIN slaves s ON s.id = p.slave_id
WHERE s.status = 'online'
ORDER BY p.updated_at DESC;`
	rows, err := s.replica.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PeerRecord
	for rows.Next() {
		var r PeerRecord
		if err := rows.Scan(&r.SlaveID, &r.Addr, &r.Capabilities, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PostgresStore) LogAudit(ctx context.Context, slaveID, action, status, detail string) error {
	const q = `INSERT INTO audit_logs (slave_id, action, status, detail) VALUES ($1, $2, $3, $4);`
	_, err := s.writeDB().ExecContext(ctx, q, slaveID, action, status, detail)
	return err
}

func (s *PostgresStore) QueryPGStats(ctx context.Context) (int, int64, error) {
	var activeConns int
	if err := s.primary.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_stat_activity`).Scan(&activeConns); err != nil {
		return 0, 0, err
	}
	var lagBytes sql.NullInt64
	_ = s.primary.QueryRowContext(ctx, `SELECT COALESCE(MAX(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)), 0)::BIGINT FROM pg_stat_replication`).Scan(&lagBytes)
	return activeConns, lagBytes.Int64, nil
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
