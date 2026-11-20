package db

import (
	"context"
	"database/sql"
	"strconv"
	"time"
)

type ValidationSource struct {
	Kind string    `json:"kind"`
	ID   string    `json:"id"`
	Tool string    `json:"tool"`
	At   time.Time `json:"at"`
}

func (d *DB) FindingValidationSources(ctx context.Context, id int64) ([]ValidationSource, error) {
	result := []ValidationSource{}
	var taskID, expID sql.NullInt64
	if err := d.QueryRowContext(ctx, "SELECT f.task_id,t.exploration_id FROM findings f LEFT JOIN tasks t ON t.id=f.task_id WHERE f.id=$1", id).Scan(&taskID, &expID); err != nil {
		return result, err
	}
	queries := []struct {
		kind, sql string
		args      []any
	}{
		{"command", `SELECT u.id,COALESCE(u.tool,''),u.created_at FROM activity u WHERE u.exploration_id=$1 AND u.kind='tool_use' AND u.tool_use_id<>'' AND EXISTS(SELECT 1 FROM activity r WHERE r.exploration_id=u.exploration_id AND r.worker IS NOT DISTINCT FROM u.worker AND r.tool_use_id=u.tool_use_id AND r.kind='tool_result' AND r.id>u.id) ORDER BY u.id DESC LIMIT 200`, []any{expID.Int64}},
		{"conversation_command", `SELECT u.id,COALESCE(u.tool,''),u.created_at FROM conversation_activities u JOIN finding_retests rt ON rt.conversation_id=u.conversation_id WHERE rt.finding_id=$1 AND u.kind='tool_use' AND u.tool_use_id<>'' AND EXISTS(SELECT 1 FROM conversation_activities r WHERE r.conversation_id=u.conversation_id AND r.worker IS NOT DISTINCT FROM u.worker AND r.tool_use_id=u.tool_use_id AND r.kind='tool_result' AND r.id>u.id) ORDER BY u.id DESC LIMIT 100`, []any{id}},
		{"traffic", `SELECT b.id,s.method||' '||s.url,s.created_at FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 ORDER BY b.id DESC LIMIT 100`, []any{id}},
	}
	for _, query := range queries {
		rows, err := d.QueryContext(ctx, query.sql, query.args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var item ValidationSource
			var n int64
			if err = rows.Scan(&n, &item.Tool, &item.At); err != nil {
				rows.Close()
				return nil, err
			}
			item.ID = strconv.FormatInt(n, 10)
			item.Kind = query.kind
			result = append(result, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}
