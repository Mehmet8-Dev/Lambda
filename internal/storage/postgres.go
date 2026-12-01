package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
)

var ErrSlaveNotFound = errors.New("slave not found")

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
	SlaveID      string    `json:"SlaveID"`
	Addr         string    `json:"Addr"`
	Capabilities string    `json:"Capabilities"`
	Region       string    `json:"region,omitempty"`
	EdgeHTTPAddr string    `json:"edge_http_addr,omitempty"`
	EdgeQUICAddr string    `json:"edge_quic_addr,omitempty"`
	EdgeP2PAddr  string    `json:"edge_p2p_addr,omitempty"`
	UpdatedAt    time.Time `json:"UpdatedAt"`
}

type MasterRecord struct {
	ID        string    `json:"id"`
	Addr      string    `json:"addr"`
	Status    string    `json:"status"`
	IsLeader  bool      `json:"is_leader"`
	StartedAt time.Time `json:"started_at"`
	LastSeen  time.Time `json:"last_seen"`
}

type Store interface {
	Migrate(ctx context.Context) error
	UpsertSlave(ctx context.Context, id, status string) error
	UpdateHeartbeat(ctx context.Context, id string) error
	MarkOfflineStale(ctx context.Context, ttl time.Duration) (int64, error)
	ListAliveSlaves(ctx context.Context) ([]SlaveRecord, error)
	ClaimPendingTasks(ctx context.Context, limit int) ([]TaskRecord, error)
	AcknowledgeTask(ctx context.Context, id, slaveID string) (bool, error)
	CompleteTask(ctx context.Context, id, slaveID, status string, result []byte) (bool, error)
	ReleaseTask(ctx context.Context, id, reason string) error
	RequeueExpiredTasks(ctx context.Context, maxAttempts int) (int64, error)
	UpsertPeer(ctx context.Context, slaveID, addr, capabilities string) error
	ListPeers(ctx context.Context) ([]PeerRecord, error)
	LogAudit(ctx context.Context, slaveID, action, status, detail string) error
	QueryPGStats(ctx context.Context) (activeConns int, replicationLagBytes int64, err error)
	CreateTask(ctx context.Context, id, slaveID, action string, payload []byte) error
	GetTask(ctx context.Context, id string) (TaskDetail, error)
	Close() error
}

type PostgresStore struct {
	primary    *sql.DB
	replica    *sql.DB
	leaderMu   sync.Mutex
	leaderConn *sql.Conn
	leaderID   string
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

// writeDB returns the primary writer database handle.
func (s *PostgresStore) writeDB() *sql.DB {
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
SET status = CASE WHEN status = 'draining' THEN 'draining' ELSE 'online' END,
    last_seen = NOW()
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
	// Task placement is membership-critical; read the writer so a just
	// registered/offlined member is not hidden by replica lag.
	rows, err := s.writeDB().QueryContext(ctx, q)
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
SET status = 'leased', attempt_count = attempt_count + 1,
    lease_until = NOW() + INTERVAL '2 minutes', updated_at = NOW()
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

func (s *PostgresStore) AcknowledgeTask(ctx context.Context, id, slaveID string) (bool, error) {
	const q = `
UPDATE tasks
SET status = 'delivered', delivered_at = NOW(), updated_at = NOW()
WHERE id = $1 AND slave_id = $2 AND status = 'leased';`
	result, err := s.writeDB().ExecContext(ctx, q, id, slaveID)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

func (s *PostgresStore) CompleteTask(ctx context.Context, id, slaveID, status string, payload []byte) (bool, error) {
	if status != "completed" && status != "failed" {
		return false, fmt.Errorf("invalid terminal task status %q", status)
	}
	const q = `
UPDATE tasks
SET status = $3, result = $4, completed_at = NOW(), lease_until = NULL, updated_at = NOW()
WHERE id = $1 AND slave_id = $2 AND status IN ('leased', 'delivered');`
	result, err := s.writeDB().ExecContext(ctx, q, id, slaveID, status, payload)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

func (s *PostgresStore) ReleaseTask(ctx context.Context, id, reason string) error {
	_, err := s.writeDB().ExecContext(ctx, `UPDATE tasks SET status = 'pending', lease_until = NULL, last_error = $2, updated_at = NOW() WHERE id = $1 AND status = 'leased'`, id, reason)
	return err
}

func (s *PostgresStore) RequeueExpiredTasks(ctx context.Context, maxAttempts int) (int64, error) {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	const q = `
WITH expired AS (
 UPDATE tasks SET status = CASE WHEN attempt_count >= $1 THEN 'dead_letter' ELSE 'pending' END,
  lease_until = NULL, last_error = 'delivery lease expired', updated_at = NOW()
 WHERE status IN ('leased', 'delivered') AND lease_until < NOW()
 RETURNING id
) SELECT COUNT(*) FROM expired;`
	var n int64
	err := s.writeDB().QueryRowContext(ctx, q, maxAttempts).Scan(&n)
	return n, err
}

func (s *PostgresStore) CreateTask(ctx context.Context, id, slaveID, action string, payload []byte) error {
	const q = `
	INSERT INTO tasks (id, slave_id, action, payload, status)
	VALUES ($1, $2, $3, $4, 'pending');`
	if _, err := s.writeDB().ExecContext(ctx, q, id, slaveID, action, payload); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return fmt.Errorf("%w: %s", ErrSlaveNotFound, slaveID)
		}
		return err
	}
	return nil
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
SELECT p.slave_id, p.addr, p.capabilities, p.region, p.edge_http_addr, p.edge_quic_addr, p.edge_p2p_addr, p.updated_at
FROM slave_peers p
JOIN slaves s ON s.id = p.slave_id
WHERE s.status = 'online'
ORDER BY p.updated_at DESC;`
	// Peer propagation is membership-critical; do not wait for replica lag.
	rows, err := s.writeDB().QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PeerRecord
	for rows.Next() {
		var r PeerRecord
		if err := rows.Scan(&r.SlaveID, &r.Addr, &r.Capabilities, &r.Region, &r.EdgeHTTPAddr, &r.EdgeQUICAddr, &r.EdgeP2PAddr, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertMaster records this master instance so deployments can observe active
// control-plane members even when currently operating in single-leader mode.
func (s *PostgresStore) UpsertMaster(ctx context.Context, id, addr, status string) error {
	const q = `
INSERT INTO masters (id, addr, status, is_leader, started_at, last_seen)
VALUES ($1, $2, $3, FALSE, NOW(), NOW())
ON CONFLICT (id) DO UPDATE SET addr = EXCLUDED.addr, status = EXCLUDED.status, is_leader = FALSE, last_seen = NOW();`
	_, err := s.writeDB().ExecContext(ctx, q, id, addr, status)
	return err
}

const leaderLockID int64 = 622479293

// AcquireLeadership holds a PostgreSQL advisory lock on a dedicated connection.
// At most one live master can obtain it for a database cluster.
func (s *PostgresStore) AcquireLeadership(ctx context.Context, id string) (bool, error) {
	s.leaderMu.Lock()
	defer s.leaderMu.Unlock()
	if s.leaderConn != nil {
		if err := s.leaderConn.PingContext(ctx); err == nil {
			return true, nil
		}
		_ = s.leaderConn.Close()
		s.leaderConn = nil
		s.leaderID = ""
	}
	conn, err := s.primary.Conn(ctx)
	if err != nil {
		return false, err
	}
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, leaderLockID).Scan(&acquired); err != nil {
		conn.Close()
		return false, err
	}
	if !acquired {
		conn.Close()
		return false, nil
	}
	if _, err := conn.ExecContext(ctx, `UPDATE masters SET is_leader = (id = $1) WHERE status = 'online'`, id); err != nil {
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, leaderLockID)
		conn.Close()
		return false, err
	}
	s.leaderConn = conn
	s.leaderID = id
	return true, nil
}

func (s *PostgresStore) ReleaseLeadership(ctx context.Context, id string) error {
	s.leaderMu.Lock()
	defer s.leaderMu.Unlock()
	if s.leaderConn == nil {
		return nil
	}
	targetID := id
	if targetID == "" {
		targetID = s.leaderID
	}
	_, err := s.leaderConn.ExecContext(ctx, `UPDATE masters SET is_leader = FALSE WHERE id = $1`, targetID)
	_, unlockErr := s.leaderConn.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, leaderLockID)
	closeErr := s.leaderConn.Close()
	s.leaderConn = nil
	s.leaderID = ""
	if err != nil {
		return err
	}
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}

func (s *PostgresStore) UpdateMasterHeartbeat(ctx context.Context, id string) error {
	_, err := s.writeDB().ExecContext(ctx, `UPDATE masters SET status = 'online', last_seen = NOW() WHERE id = $1`, id)
	return err
}

func (s *PostgresStore) SetMasterStatus(ctx context.Context, id, status string) error {
	_, err := s.writeDB().ExecContext(ctx, `UPDATE masters SET status = $2, last_seen = NOW() WHERE id = $1`, id, status)
	return err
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

func (s *PostgresStore) PrimaryDB() *sql.DB { return s.primary }

func (s *PostgresStore) Close() error {
	_ = s.ReleaseLeadership(context.Background(), "")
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
