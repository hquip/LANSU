package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

type AuthProfileRecord struct {
	ID       string
	TaskID   int64
	Metadata json.RawMessage
	Sealed   []byte
	Version  int64
}

func (d *DB) AuthProfile(ctx context.Context, taskID int64, id string) (AuthProfileRecord, error) {
	var row AuthProfileRecord
	err := d.QueryRowContext(ctx, "SELECT id,task_id,metadata,sealed,version FROM task_auth_profiles WHERE task_id=$1 AND id=$2", taskID, id).Scan(&row.ID, &row.TaskID, &row.Metadata, &row.Sealed, &row.Version)
	return row, err
}
func (d *DB) AuthProfiles(ctx context.Context, taskID int64) ([]AuthProfileRecord, error) {
	rows, err := d.QueryContext(ctx, "SELECT id,task_id,metadata,version FROM task_auth_profiles WHERE task_id=$1 ORDER BY id", taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuthProfileRecord{}
	for rows.Next() {
		var row AuthProfileRecord
		if err = rows.Scan(&row.ID, &row.TaskID, &row.Metadata, &row.Version); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
func (d *DB) AllAuthProfiles(ctx context.Context) ([]AuthProfileRecord, error) {
	rows, err := d.QueryContext(ctx, `
		SELECT p.id, p.task_id, p.metadata, p.version
		FROM task_auth_profiles p
		JOIN tasks t ON t.id = p.task_id
		WHERE t.deleted_at IS NULL
		ORDER BY p.task_id, p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuthProfileRecord{}
	for rows.Next() {
		var row AuthProfileRecord
		if err = rows.Scan(&row.ID, &row.TaskID, &row.Metadata, &row.Version); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
func (d *DB) SaveAuthProfile(ctx context.Context, row AuthProfileRecord) (int64, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err = LockTaskEvidenceTx(tx, row.TaskID); err != nil {
		return 0, err
	}
	var version int64
	if row.Version == 0 {
		err = tx.QueryRowContext(ctx, "INSERT INTO task_auth_profiles(id,task_id,metadata,sealed) VALUES($1,$2,$3,$4) RETURNING version", row.ID, row.TaskID, string(row.Metadata), row.Sealed).Scan(&version)
	} else {
		err = tx.QueryRowContext(ctx, "UPDATE task_auth_profiles SET metadata=$3,sealed=$4,version=version+1,updated_at=now() WHERE id=$1 AND task_id=$2 AND version=$5 RETURNING version", row.ID, row.TaskID, string(row.Metadata), row.Sealed, row.Version).Scan(&version)
	}
	if err != nil {
		return 0, errors.New("身份配置已变化或不可用，请重新读取")
	}
	return version, tx.Commit()
}
func (d *DB) DeleteAuthProfile(ctx context.Context, taskID int64, id string, version int64) error {
	result, err := d.ExecContext(ctx, "DELETE FROM task_auth_profiles WHERE id=$1 AND task_id=$2 AND version=$3", id, taskID, version)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}
