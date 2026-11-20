package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

const C2AgentKey = "c2_agent"
const C2LabSetting = "c2.lab.v1"

// Called while the target agent row is locked. Settings updates lock that same
// row, so turning the feature off and admitting a new job are serialized.
func requireC2GateTx(ctx context.Context, tx *sql.Tx) error {
	var raw string
	if e := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, C2LabSetting).Scan(&raw); e != nil {
		return errors.New("C2 Agent开关未开启")
	}
	var cfg struct {
		Enabled bool `json:"enabled"`
	}
	if json.Unmarshal([]byte(raw), &cfg) != nil || !cfg.Enabled {
		return errors.New("C2 Agent开关未开启")
	}
	return nil
}
