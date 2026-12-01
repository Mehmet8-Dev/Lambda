package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

// ConfigStore persists arbitrary cluster-wide configuration blobs in the configs table.
type ConfigStore interface {
	UpsertConfig(ctx context.Context, key, value string) error
	GetConfig(ctx context.Context, key string) (string, bool, error)
}

// ClusterAdminStore extends Store with zero-touch enrollment tokens, master inventory, and edge drain state.
type ClusterAdminStore interface {
	ListMasters(ctx context.Context) ([]MasterRecord, error)
	CreateEnrollmentToken(ctx context.Context, tokenHash, edgeIDHint, region string, maxUses int, expiresAt time.Time) error
	ConsumeEnrollmentToken(ctx context.Context, tokenHash, edgeID string) (region string, ok bool, err error)
	SetSlaveDraining(ctx context.Context, slaveID string, draining bool) (bool, error)
}

// APITokenRecord represents a scoped RBAC token for Control REST API authentication.
type APITokenRecord struct {
	TokenHash  string     `json:"-"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	Scopes     string     `json:"scopes,omitempty"`
	CreatedBy  string     `json:"created_by"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// TokenStore manages scoped Control Plane API tokens.
type TokenStore interface {
	CreateAPIToken(ctx context.Context, rec APITokenRecord) error
	LookupAPIToken(ctx context.Context, tokenHash string) (APITokenRecord, bool, error)
	ListAPITokens(ctx context.Context) ([]APITokenRecord, error)
	RevokeAPIToken(ctx context.Context, name string) (bool, error)
}

// CDNStore extends Store with origin policy management, security bans, and edge CDN telemetry.
type CDNStore interface {
	UpsertOrigin(ctx context.Context, rule protocol.OriginRule) error
	DeleteOrigin(ctx context.Context, host string) (bool, error)
	ListOrigins(ctx context.Context) ([]protocol.OriginRule, error)
	ReplaceSecurityBans(ctx context.Context, blockedIPs []string) error
	ListSecurityBans(ctx context.Context) ([]string, error)
	UpsertEdgePeer(ctx context.Context, slaveID, addr, capabilities, region, httpAddr, quicAddr, p2pAddr string) error
	UpdateEdgeTelemetry(ctx context.Context, slaveID string, telemetry protocol.EdgeTelemetry) error
	ListEdges(ctx context.Context) ([]protocol.EdgeNodeInfo, error)
}

type originExtraPolicy struct {
	IgnoreQueryParams    []string           `json:"ignore_query_params,omitempty"`
	VaryHeaders          []string           `json:"vary_headers,omitempty"`
	BypassCookies        []string           `json:"bypass_cookies,omitempty"`
	BypassPathPrefixes   []string           `json:"bypass_path_prefixes,omitempty"`
	StripResponseCookies bool               `json:"strip_response_cookies,omitempty"`
	ClusterRateLimitRPS  float64            `json:"cluster_rate_limit_rps,omitempty"`
	RateLimitBurst       int                `json:"rate_limit_burst,omitempty"`
	WAFMode              string             `json:"waf_mode,omitempty"`
	DisabledWAFRules     []string           `json:"disabled_waf_rules,omitempty"`
	WAFInspectBody       bool               `json:"waf_inspect_body,omitempty"`
	WAFScoreThreshold    int                `json:"waf_score_threshold,omitempty"`
	CustomWAFRules       []protocol.WAFRule `json:"custom_waf_rules,omitempty"`
}

func (s *PostgresStore) UpsertOrigin(ctx context.Context, rule protocol.OriginRule) error {
	methods := strings.Join(rule.CacheableMethods, ",")
	if methods == "" {
		methods = "GET,HEAD"
	}
	if rule.DefaultTTLSeconds <= 0 {
		rule.DefaultTTLSeconds = 60
	}
	if rule.MaxObjectBytes <= 0 {
		rule.MaxObjectBytes = 64 << 20
	}
	extraRaw, err := json.Marshal(originExtraPolicy{
		IgnoreQueryParams:    rule.IgnoreQueryParams,
		VaryHeaders:          rule.VaryHeaders,
		BypassCookies:        rule.BypassCookies,
		BypassPathPrefixes:   rule.BypassPathPrefixes,
		StripResponseCookies: rule.StripResponseCookies,
		ClusterRateLimitRPS:  rule.ClusterRateLimitRPS,
		RateLimitBurst:       rule.RateLimitBurst,
		WAFMode:              rule.WAFMode,
		DisabledWAFRules:     rule.DisabledWAFRules,
		WAFInspectBody:       rule.WAFInspectBody,
		WAFScoreThreshold:    rule.WAFScoreThreshold,
		CustomWAFRules:       rule.CustomWAFRules,
	})
	if err != nil {
		return err
	}
	const q = `
INSERT INTO cdn_origins (
	host, origin_url, default_ttl_seconds, max_object_bytes,
	cacheable_methods, stale_while_revalidate_seconds, policy_json, updated_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, NOW())
ON CONFLICT (host) DO UPDATE
SET origin_url = EXCLUDED.origin_url,
    default_ttl_seconds = EXCLUDED.default_ttl_seconds,
    max_object_bytes = EXCLUDED.max_object_bytes,
    cacheable_methods = EXCLUDED.cacheable_methods,
    stale_while_revalidate_seconds = EXCLUDED.stale_while_revalidate_seconds,
    policy_json = EXCLUDED.policy_json,
    updated_at = NOW();`
	_, err = s.writeDB().ExecContext(ctx, q,
		strings.ToLower(strings.TrimSpace(rule.Host)),
		strings.TrimSpace(rule.OriginURL),
		rule.DefaultTTLSeconds,
		rule.MaxObjectBytes,
		methods,
		rule.StaleWhileRevalidateSeconds,
		string(extraRaw),
	)
	return err
}

func (s *PostgresStore) DeleteOrigin(ctx context.Context, host string) (bool, error) {
	res, err := s.writeDB().ExecContext(ctx, `DELETE FROM cdn_origins WHERE host = $1`, strings.ToLower(strings.TrimSpace(host)))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *PostgresStore) ListOrigins(ctx context.Context) ([]protocol.OriginRule, error) {
	const q = `
SELECT host, origin_url, default_ttl_seconds, max_object_bytes,
       cacheable_methods, stale_while_revalidate_seconds, COALESCE(policy_json::text, '{}'), updated_at
FROM cdn_origins
ORDER BY host ASC;`
	rows, err := s.writeDB().QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.OriginRule
	for rows.Next() {
		var r protocol.OriginRule
		var methodsRaw, policyRaw string
		if err := rows.Scan(
			&r.Host, &r.OriginURL, &r.DefaultTTLSeconds, &r.MaxObjectBytes,
			&methodsRaw, &r.StaleWhileRevalidateSeconds, &policyRaw, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		for _, m := range strings.Split(methodsRaw, ",") {
			if m = strings.TrimSpace(strings.ToUpper(m)); m != "" {
				r.CacheableMethods = append(r.CacheableMethods, m)
			}
		}
		if policyRaw != "" {
			var extra originExtraPolicy
			if json.Unmarshal([]byte(policyRaw), &extra) == nil {
				r.IgnoreQueryParams = extra.IgnoreQueryParams
				r.VaryHeaders = extra.VaryHeaders
				r.BypassCookies = extra.BypassCookies
				r.BypassPathPrefixes = extra.BypassPathPrefixes
				r.StripResponseCookies = extra.StripResponseCookies
				r.ClusterRateLimitRPS = extra.ClusterRateLimitRPS
				r.RateLimitBurst = extra.RateLimitBurst
				r.WAFMode = extra.WAFMode
				r.DisabledWAFRules = extra.DisabledWAFRules
				r.WAFInspectBody = extra.WAFInspectBody
				r.WAFScoreThreshold = extra.WAFScoreThreshold
				r.CustomWAFRules = extra.CustomWAFRules
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PostgresStore) ReplaceSecurityBans(ctx context.Context, blockedIPs []string) error {
	tx, err := s.writeDB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM security_bans`); err != nil {
		return err
	}
	for _, raw := range blockedIPs {
		cidr := strings.TrimSpace(raw)
		if cidr == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO security_bans (cidr, updated_at) VALUES ($1, NOW()) ON CONFLICT (cidr) DO UPDATE SET updated_at = NOW()`,
			cidr,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *PostgresStore) ListSecurityBans(ctx context.Context) ([]string, error) {
	rows, err := s.writeDB().QueryContext(ctx, `SELECT cidr FROM security_bans ORDER BY cidr ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var cidr string
		if err := rows.Scan(&cidr); err != nil {
			return nil, err
		}
		out = append(out, cidr)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpsertEdgePeer(ctx context.Context, slaveID, addr, capabilities, region, httpAddr, quicAddr, p2pAddr string) error {
	const q = `
INSERT INTO slave_peers (
	slave_id, addr, capabilities, region, edge_http_addr, edge_quic_addr, edge_p2p_addr, updated_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
ON CONFLICT (slave_id) DO UPDATE
SET addr = EXCLUDED.addr,
    capabilities = EXCLUDED.capabilities,
    region = EXCLUDED.region,
    edge_http_addr = EXCLUDED.edge_http_addr,
    edge_quic_addr = EXCLUDED.edge_quic_addr,
    edge_p2p_addr = EXCLUDED.edge_p2p_addr,
    updated_at = NOW();`
	_, err := s.writeDB().ExecContext(ctx, q, slaveID, addr, capabilities, region, httpAddr, quicAddr, p2pAddr)
	return err
}

func (s *PostgresStore) UpdateEdgeTelemetry(ctx context.Context, slaveID string, telemetry protocol.EdgeTelemetry) error {
	raw, err := json.Marshal(telemetry)
	if err != nil {
		return err
	}
	const q = `
UPDATE slave_peers
SET telemetry_json = $2::jsonb,
    region = CASE WHEN $3 <> '' THEN $3 ELSE region END,
    edge_http_addr = CASE WHEN $4 <> '' THEN $4 ELSE edge_http_addr END,
    edge_quic_addr = CASE WHEN $5 <> '' THEN $5 ELSE edge_quic_addr END,
    edge_p2p_addr = CASE WHEN $6 <> '' THEN $6 ELSE edge_p2p_addr END,
    updated_at = NOW()
WHERE slave_id = $1;`
	_, err = s.writeDB().ExecContext(ctx, q,
		slaveID, string(raw),
		telemetry.Region, telemetry.HTTPAddr, telemetry.QUICAddr, telemetry.P2PAddr,
	)
	return err
}

func (s *PostgresStore) ListEdges(ctx context.Context) ([]protocol.EdgeNodeInfo, error) {
	const q = `
SELECT s.id, s.status, s.last_seen,
       COALESCE(p.addr, ''), COALESCE(p.capabilities, ''),
       COALESCE(p.region, ''), COALESCE(p.edge_http_addr, ''),
       COALESCE(p.edge_quic_addr, ''), COALESCE(p.edge_p2p_addr, ''),
       COALESCE(p.telemetry_json::text, '{}')
FROM slaves s
LEFT JOIN slave_peers p ON p.slave_id = s.id
ORDER BY s.last_seen DESC;`
	rows, err := s.writeDB().QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.EdgeNodeInfo
	for rows.Next() {
		var item protocol.EdgeNodeInfo
		var region, httpAddr, quicAddr, p2pAddr, telRaw string
		if err := rows.Scan(
			&item.ID, &item.Status, &item.LastSeen,
			&item.PeerAddr, &item.Capabilities,
			&region, &httpAddr, &quicAddr, &p2pAddr, &telRaw,
		); err != nil {
			return nil, err
		}
		if telRaw != "" {
			_ = json.Unmarshal([]byte(telRaw), &item.Telemetry)
		}
		if item.Telemetry.Region == "" {
			item.Telemetry.Region = region
		}
		if item.Telemetry.HTTPAddr == "" {
			item.Telemetry.HTTPAddr = httpAddr
		}
		if item.Telemetry.QUICAddr == "" {
			item.Telemetry.QUICAddr = quicAddr
		}
		if item.Telemetry.P2PAddr == "" {
			item.Telemetry.P2PAddr = p2pAddr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpsertConfig(ctx context.Context, key, value string) error {
	const q = `
INSERT INTO configs (key, value, updated_at)
VALUES ($1, $2, NOW())
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW();`
	_, err := s.writeDB().ExecContext(ctx, q, strings.TrimSpace(key), value)
	return err
}

func (s *PostgresStore) GetConfig(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := s.writeDB().QueryRowContext(ctx, `SELECT value FROM configs WHERE key = $1`, strings.TrimSpace(key)).Scan(&val)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}
	return val, true, nil
}

func (s *PostgresStore) ListMasters(ctx context.Context) ([]MasterRecord, error) {
	const q = `
SELECT id, addr, status, is_leader, started_at, last_seen
FROM masters
ORDER BY is_leader DESC, last_seen DESC, id ASC;`
	rows, err := s.writeDB().QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []MasterRecord
	for rows.Next() {
		var m MasterRecord
		if err := rows.Scan(&m.ID, &m.Addr, &m.Status, &m.IsLeader, &m.StartedAt, &m.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *PostgresStore) CreateEnrollmentToken(ctx context.Context, tokenHash, edgeIDHint, region string, maxUses int, expiresAt time.Time) error {
	if maxUses <= 0 {
		maxUses = 1
	}
	region = strings.TrimSpace(region)
	if region == "" {
		region = "default"
	}
	const q = `
INSERT INTO enrollment_tokens (token_hash, edge_id_hint, region, max_uses, uses, expires_at, created_at)
VALUES ($1, $2, $3, $4, 0, $5, NOW());`
	_, err := s.writeDB().ExecContext(ctx, q, tokenHash, strings.TrimSpace(edgeIDHint), region, maxUses, expiresAt)
	return err
}

func (s *PostgresStore) ConsumeEnrollmentToken(ctx context.Context, tokenHash, edgeID string) (string, bool, error) {
	const q = `
UPDATE enrollment_tokens
SET uses = uses + 1,
    last_used_at = NOW()
WHERE token_hash = $1
  AND uses < max_uses
  AND expires_at > NOW()
  AND (edge_id_hint = '' OR edge_id_hint = $2)
RETURNING region;`
	var region string
	err := s.writeDB().QueryRowContext(ctx, q, tokenHash, strings.TrimSpace(edgeID)).Scan(&region)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}
	return region, true, nil
}

func (s *PostgresStore) SetSlaveDraining(ctx context.Context, slaveID string, draining bool) (bool, error) {
	status := "online"
	if draining {
		status = "draining"
	}
	res, err := s.writeDB().ExecContext(ctx, `UPDATE slaves SET status = $2, last_seen = NOW() WHERE id = $1`, strings.TrimSpace(slaveID), status)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *PostgresStore) CreateAPIToken(ctx context.Context, rec APITokenRecord) error {
	const q = `
INSERT INTO api_tokens (token_hash, name, role, scopes, created_by, expires_at, created_at)
VALUES ($1, $2, $3, $4, $5, $6, NOW());`
	_, err := s.writeDB().ExecContext(ctx, q,
		rec.TokenHash,
		strings.TrimSpace(rec.Name),
		strings.ToLower(strings.TrimSpace(rec.Role)),
		strings.TrimSpace(rec.Scopes),
		strings.TrimSpace(rec.CreatedBy),
		rec.ExpiresAt,
	)
	return err
}

func (s *PostgresStore) LookupAPIToken(ctx context.Context, tokenHash string) (APITokenRecord, bool, error) {
	const q = `
UPDATE api_tokens
SET last_used_at = NOW()
WHERE token_hash = $1
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > NOW())
RETURNING token_hash, name, role, scopes, created_by, expires_at, revoked_at, last_used_at, created_at;`
	var rec APITokenRecord
	err := s.writeDB().QueryRowContext(ctx, q, tokenHash).Scan(
		&rec.TokenHash, &rec.Name, &rec.Role, &rec.Scopes, &rec.CreatedBy,
		&rec.ExpiresAt, &rec.RevokedAt, &rec.LastUsedAt, &rec.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return APITokenRecord{}, false, nil
		}
		return APITokenRecord{}, false, err
	}
	return rec, true, nil
}

func (s *PostgresStore) ListAPITokens(ctx context.Context) ([]APITokenRecord, error) {
	const q = `
SELECT name, role, scopes, created_by, expires_at, revoked_at, last_used_at, created_at
FROM api_tokens
ORDER BY created_at DESC, name ASC;`
	rows, err := s.writeDB().QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []APITokenRecord
	for rows.Next() {
		var rec APITokenRecord
		if err := rows.Scan(
			&rec.Name, &rec.Role, &rec.Scopes, &rec.CreatedBy,
			&rec.ExpiresAt, &rec.RevokedAt, &rec.LastUsedAt, &rec.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *PostgresStore) RevokeAPIToken(ctx context.Context, name string) (bool, error) {
	res, err := s.writeDB().ExecContext(ctx, `UPDATE api_tokens SET revoked_at = NOW() WHERE name = $1 AND revoked_at IS NULL`, strings.TrimSpace(name))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
