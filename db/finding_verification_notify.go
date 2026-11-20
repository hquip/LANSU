package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"lansu/notify"
)

func notifyVerifiedFindingTx(ctx context.Context, tx *sql.Tx, id int64) error {
	var value notify.Snapshot
	var task sql.NullInt64
	var assets []byte
	if err := tx.QueryRowContext(ctx, "SELECT task_id,vulnclass,name,severity,summary,asset_ids FROM findings WHERE id=$1", id).Scan(&task, &value.VulnClass, &value.Name, &value.Severity, &value.Summary, &assets); err != nil {
		return err
	}
	value.Kind = notify.EventFindingCreated
	value.FindingID = id
	value.TaskID = task.Int64
	json.Unmarshal(assets, &value.AssetIDs)
	RecordNotificationEventTx(ctx, tx, notify.EventFindingCreated, id, value)
	return nil
}

func withdrawFindingNotificationsTx(ctx context.Context, tx *sql.Tx, id int64) error {
	if _, err := tx.ExecContext(ctx, "UPDATE notification_events SET fanned_out=true WHERE finding_id=$1 AND kind='finding_created'", id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE notification_deliveries d SET state='skipped',last_error='验证状态发生变化，撤回尚未完成的漏洞通知' FROM notification_events e WHERE e.id=d.event_id AND e.finding_id=$1 AND e.kind='finding_created' AND d.state IN ('pending','sending')", id)
	return err
}
