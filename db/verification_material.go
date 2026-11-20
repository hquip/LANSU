package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

func (d *DB) setVerificationMaterialColumn(id int64, column, key, value string) (int64, error) {
	if column != "severity" && column != "vulnclass" {
		return 0, errors.New("invalid material column")
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err = LockFindingEvidenceTx(tx, id, nil); err != nil {
		if errors.Is(err, ErrFindingNotFound) {
			return 0, nil
		}
		return 0, err
	}
	var state, current string
	var version int64
	if err = tx.QueryRow("SELECT verification_state,verification_version,"+column+" FROM findings WHERE id=$1 FOR UPDATE", id).Scan(&state, &version, &current); err == sql.ErrNoRows {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	if current == value {
		return 1, tx.Commit()
	}
	if state == "confirmed" {
		return 0, errors.New("已证实记录的类别与评级需重新验证；请先在复核面板标记无法确认，再更正材料并提交")
	}
	if _, err = tx.Exec("UPDATE findings SET "+column+"=$2 WHERE id=$1", id, value); err != nil {
		return 0, err
	}
	if _, err = tx.Exec("UPDATE exploration_nodes SET payload=jsonb_set(payload,'{"+key+"}',to_jsonb($2::text)) WHERE id=(SELECT node_id FROM findings WHERE id=$1)", id, value); err != nil {
		return 0, err
	}
	if version > 0 {
		if _, err = tx.Exec("UPDATE findings SET verification_state='candidate',verification_version=verification_version+1 WHERE id=$1", id); err != nil {
			return 0, err
		}
		if _, err = tx.Exec("UPDATE finding_review_queue SET state='obsolete',error='材料已改变，需重新提交' WHERE finding_id=$1", id); err != nil {
			return 0, err
		}
		if _, err = tx.Exec("UPDATE exploration_nodes SET state='candidate',payload=jsonb_set(payload,'{verification_state}','\"candidate\"') WHERE id=(SELECT node_id FROM findings WHERE id=$1)", id); err != nil {
			return 0, err
		}
	}
	if err = withdrawFindingNotificationsTx(context.Background(), tx, id); err != nil {
		return 0, fmt.Errorf("withdraw stale notification: %w", err)
	}
	return 1, tx.Commit()
}
