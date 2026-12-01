package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"github.com/jackc/pgx/v5"
)

const clusterChannel = "lambda_control_events"

// ClusterBus synchronizes Broker broadcasts across multiple Control Plane Master instances
// using PostgreSQL cluster_events + LISTEN/NOTIFY with reconnect catch-up.
type ClusterBus struct {
	db          *sql.DB
	dsn         string
	masterID    string
	broker      *connection.Broker
	lastEventID atomic.Int64
}

func NewClusterBus(db *sql.DB, primaryDSN, masterID string, broker *connection.Broker) *ClusterBus {
	if primaryDSN == "" {
		primaryDSN = DefaultPostgresDSN
	}
	return &ClusterBus{
		db:       db,
		dsn:      primaryDSN,
		masterID: masterID,
		broker:   broker,
	}
}

// BroadcastEnvelope delivers env to locally connected sessions and notifies peer Masters.
func (b *ClusterBus) BroadcastEnvelope(ctx context.Context, env protocol.Envelope) int {
	local := b.broker.Publish(env)
	if b.db == nil {
		return local
	}
	raw, err := json.Marshal(env)
	if err != nil {
		log.Printf("[cluster-bus] marshal envelope: %v", err)
		return local
	}
	pubCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var eventID int64
	if err := b.db.QueryRowContext(
		pubCtx,
		`INSERT INTO cluster_events (origin_master, envelope_json) VALUES ($1, $2::jsonb) RETURNING id`,
		b.masterID, string(raw),
	).Scan(&eventID); err != nil {
		log.Printf("[cluster-bus] insert event: %v", err)
		return local
	}
	_, _ = b.db.ExecContext(pubCtx, `SELECT pg_notify($1, $2)`, clusterChannel, strconv.FormatInt(eventID, 10))
	_, _ = b.db.ExecContext(pubCtx, `DELETE FROM cluster_events WHERE created_at < NOW() - INTERVAL '5 minutes'`)
	return local
}

// ListenLoop subscribes to PostgreSQL NOTIFY events and replays remote Master broadcasts locally.
func (b *ClusterBus) ListenLoop(ctx context.Context) {
	if b.db == nil || b.dsn == "" {
		return
	}
	for ctx.Err() == nil {
		if err := b.listenOnce(ctx); err != nil && ctx.Err() == nil {
			log.Printf("[cluster-bus] listen reconnect: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(1 * time.Second):
			}
		}
	}
}

func (b *ClusterBus) listenOnce(ctx context.Context) error {
	conn, err := pgx.Connect(ctx, b.dsn)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())

	if _, err := conn.Exec(ctx, "LISTEN "+clusterChannel); err != nil {
		return err
	}
	// On initial startup capture current max event ID; on reconnect replay missed events.
	if b.lastEventID.Load() == 0 {
		var maxID int64
		if err := b.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM cluster_events`).Scan(&maxID); err == nil {
			b.lastEventID.Store(maxID)
		}
	} else {
		b.catchUp(ctx)
	}
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		eventID, err := strconv.ParseInt(n.Payload, 10, 64)
		if err != nil || eventID <= 0 {
			continue
		}
		b.replayEvent(ctx, eventID)
	}
}

func (b *ClusterBus) catchUp(ctx context.Context) {
	qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	rows, err := b.db.QueryContext(
		qCtx,
		`SELECT id, origin_master, envelope_json::text FROM cluster_events WHERE id > $1 ORDER BY id ASC`,
		b.lastEventID.Load(),
	)
	if err != nil {
		return
	}
	defer rows.Close()

	for rows.Next() {
		var id int64
		var originMaster, raw string
		if err := rows.Scan(&id, &originMaster, &raw); err != nil {
			return
		}
		b.advanceLastEventID(id)
		b.replayRow(id, originMaster, raw)
	}
}

func (b *ClusterBus) replayEvent(ctx context.Context, eventID int64) {
	qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	var originMaster, raw string
	if err := b.db.QueryRowContext(
		qCtx,
		`SELECT origin_master, envelope_json::text FROM cluster_events WHERE id = $1`,
		eventID,
	).Scan(&originMaster, &raw); err != nil {
		return
	}
	b.advanceLastEventID(eventID)
	b.replayRow(eventID, originMaster, raw)
}

func (b *ClusterBus) replayRow(eventID int64, originMaster, raw string) {
	if originMaster == b.masterID {
		return
	}
	var env protocol.Envelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		log.Printf("[cluster-bus] unmarshal event %d: %v", eventID, err)
		return
	}
	b.broker.Publish(env)
}

func (b *ClusterBus) advanceLastEventID(eventID int64) {
	for {
		cur := b.lastEventID.Load()
		if eventID <= cur {
			return
		}
		if b.lastEventID.CompareAndSwap(cur, eventID) {
			return
		}
	}
}
