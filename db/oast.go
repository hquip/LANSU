package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"lansu/oast"
)

// InsertOASTToken persists a freshly minted correlation token and returns its
// row id. Implements oast.Store.
func (d *DB) InsertOASTToken(ctx context.Context, rec oast.TokenRecord) (int64, error) {
	var intent sql.NullInt64
	if rec.IntentID != 0 {
		intent = sql.NullInt64{Int64: rec.IntentID, Valid: true}
	}
	var expires sql.NullTime
	if rec.ExpiresAt != nil {
		expires = sql.NullTime{Time: *rec.ExpiresAt, Valid: true}
	}
	var id int64
	err := d.QueryRowContext(ctx, `
INSERT INTO oast_tokens(token, task_id, exploration_id, intent_id, vuln_class, note, worker, expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		rec.Token, rec.TaskID, rec.ExplorationID, intent, rec.VulnClass, rec.Note, rec.Worker, expires).Scan(&id)
	return id, err
}

// ActiveOASTTokens loads every non-expired token so the receiver can rebuild its
// in-memory match index after a restart. Implements oast.Store.
func (d *DB) ActiveOASTTokens(ctx context.Context) ([]oast.TokenRecord, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, token, task_id, exploration_id, COALESCE(intent_id,0), vuln_class, note, worker, created_at, expires_at
FROM oast_tokens
WHERE expires_at IS NULL OR expires_at > now()
ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []oast.TokenRecord
	for rows.Next() {
		var rec oast.TokenRecord
		var expires sql.NullTime
		if err := rows.Scan(&rec.ID, &rec.Token, &rec.TaskID, &rec.ExplorationID, &rec.IntentID,
			&rec.VulnClass, &rec.Note, &rec.Worker, &rec.CreatedAt, &expires); err != nil {
			return nil, err
		}
		if expires.Valid {
			t := expires.Time
			rec.ExpiresAt = &t
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// InsertOASTInteraction persists one received callback. Implements oast.Store.
func (d *DB) InsertOASTInteraction(ctx context.Context, rec oast.InteractionRecord) (int64, error) {
	var tokenID sql.NullInt64
	if rec.TokenID != 0 {
		tokenID = sql.NullInt64{Int64: rec.TokenID, Valid: true}
	}
	raw, err := json.Marshal(cleanOASTMeta(rec.Meta))
	if err != nil {
		return 0, err
	}
	if rec.ReceivedAt.IsZero() {
		rec.ReceivedAt = time.Now().UTC()
	}
	var id int64
	err = d.QueryRowContext(ctx, `
INSERT INTO oast_interactions(token_id, token, protocol, remote_addr, query_type, host, path, raw, meta, received_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
		tokenID, utf8Clean(rec.Token), utf8Clean(rec.Protocol), utf8Clean(rec.RemoteAddr), utf8Clean(rec.QueryType), utf8Clean(rec.Host), utf8Clean(rec.Path), utf8Clean(rec.Raw), string(raw), rec.ReceivedAt).Scan(&id)
	return id, err
}

// OASTTokenByToken loads a token by its raw string, or (nil,nil) when unknown.
func (d *DB) OASTTokenByToken(ctx context.Context, token string) (*oast.TokenRecord, error) {
	var rec oast.TokenRecord
	var expires sql.NullTime
	err := d.QueryRowContext(ctx, `
SELECT id, token, task_id, exploration_id, COALESCE(intent_id,0), vuln_class, note, worker, created_at, expires_at
FROM oast_tokens WHERE token=$1`, token).Scan(&rec.ID, &rec.Token, &rec.TaskID, &rec.ExplorationID,
		&rec.IntentID, &rec.VulnClass, &rec.Note, &rec.Worker, &rec.CreatedAt, &expires)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if expires.Valid {
		t := expires.Time
		rec.ExpiresAt = &t
	}
	return &rec, nil
}

// ListOASTInteractions returns the most recent interactions recorded for a
// token, newest first.
func (d *DB) ListOASTInteractions(ctx context.Context, tokenID int64, limit int) ([]oast.InteractionRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, token, protocol, remote_addr, query_type, host, path, raw, meta, received_at
FROM oast_interactions WHERE token_id=$1 ORDER BY id DESC LIMIT $2`, tokenID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []oast.InteractionRecord
	for rows.Next() {
		var rec oast.InteractionRecord
		var metaRaw []byte
		rec.TokenID = tokenID
		if err := rows.Scan(&rec.ID, &rec.Token, &rec.Protocol, &rec.RemoteAddr, &rec.QueryType,
			&rec.Host, &rec.Path, &rec.Raw, &metaRaw, &rec.ReceivedAt); err != nil {
			return nil, err
		}
		if len(metaRaw) > 0 {
			_ = json.Unmarshal(metaRaw, &rec.Meta)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// OASTIntentValid reports whether intentID is an intent node of taskID's
// exploration — the same cross-task guard used by finding recording.
func (d *DB) OASTIntentValid(ctx context.Context, taskID, intentID int64) (bool, error) {
	var ok bool
	err := d.QueryRowContext(ctx, `
SELECT EXISTS(SELECT 1 FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE n.id=$1 AND t.id=$2 AND n.kind='intent')`, intentID, taskID).Scan(&ok)
	return ok, err
}

// OASTWritebackNode returns the exploration node id a prior callback for this
// token already reflected into the graph, or 0 when none has — the idempotency
// guard so repeated callbacks for one token do not duplicate findings.
func (d *DB) OASTWritebackNode(ctx context.Context, tokenID int64) (int64, error) {
	var node int64
	err := d.QueryRowContext(ctx, `
SELECT COALESCE(MAX(writeback_node_id),0) FROM oast_interactions
WHERE token_id=$1 AND writeback_node_id IS NOT NULL`, tokenID).Scan(&node)
	return node, err
}

// SetOASTInteractionWriteback records which exploration node an interaction was
// reflected into.
func (d *DB) SetOASTInteractionWriteback(ctx context.Context, interactionID, nodeID int64) error {
	_, err := d.ExecContext(ctx, `UPDATE oast_interactions SET writeback_node_id=$2 WHERE id=$1`, interactionID, nodeID)
	return err
}

// cleanOASTMeta strips NUL bytes and invalid UTF-8 from interaction metadata so
// a binary or garbage callback body cannot abort the insert — PostgreSQL rejects
// \u0000 in both text and jsonb, which would otherwise drop the whole callback.
func cleanOASTMeta(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch t := v.(type) {
		case string:
			out[k] = utf8Clean(t)
		case []string:
			cs := make([]string, len(t))
			for i, sv := range t {
				cs[i] = utf8Clean(sv)
			}
			out[k] = cs
		default:
			out[k] = v
		}
	}
	return out
}
