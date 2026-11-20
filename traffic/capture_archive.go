package traffic

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// The ledger is streamed separately so raw Hook history need not fit in RAM.
// Restores preserve IDs and never reactivate listeners or device configuration.
type captureArchiveRow struct {
	Kind      string
	TaskID    int64
	Version   int
	Binding   *CaptureBinding
	Hook      *archivedCaptureHook
	Action    *CaptureAction
	ActionID  string
	TrafficID string
	Relation  string
	Config    json.RawMessage
}
type archivedCaptureHook struct {
	ID, Binding, Runtime, Session, Peer, Direction, Hash, Created string
	Function                                                      string
	StoredHash                                                    string
	StreamID                                                      string
	StreamOffset                                                  int64
	PID                                                           uint32
	Length                                                        int
	Raw                                                           []byte
	Truncated                                                     bool
}

func (t *Traffic) ExportCaptureLedger(taskID int64, dir string) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	return t.exportCaptureLedger(taskID, dir)
}
func (t *Traffic) exportCaptureLedger(taskID int64, dir string) error {
	if taskID <= 0 {
		return errors.New("invalid archive task")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "capture-ledger-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	encoder := json.NewEncoder(f)
	if err = encoder.Encode(captureArchiveRow{Kind: "header", TaskID: taskID, Version: 1}); err != nil {
		return err
	}
	rows, err := t.db.Query("SELECT id,task_id,runtime,platform,device,app,pid,hook_session,address,state,created FROM capture_bindings WHERE task_id=? ORDER BY id", taskID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var b CaptureBinding
		if err = rows.Scan(&b.ID, &b.TaskID, &b.Runtime, &b.Platform, &b.Device, &b.App, &b.PID, &b.HookSession, &b.Address, &b.State, &b.Created); err != nil {
			rows.Close()
			return err
		}
		if err = encoder.Encode(captureArchiveRow{Kind: "binding", Binding: &b}); err != nil {
			rows.Close()
			return err
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	rows, err = t.db.Query("SELECT c.binding_id,c.options FROM capture_device_configs c JOIN capture_bindings b ON c.binding_id=b.id WHERE b.task_id=? ORDER BY c.binding_id", taskID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, raw string
		if err = rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		if err = encoder.Encode(captureArchiveRow{Kind: "device_config", TrafficID: id, Config: json.RawMessage(raw)}); err != nil {
			rows.Close()
			return err
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	rows, err = t.db.Query("SELECT h.id,h.binding_id,h.runtime,h.hook_session,h.pid,h.peer,h.direction,h.source_length,h.raw,h.sha256,h.truncated,h.created,h.stream_id,h.stream_offset,h.function FROM capture_hooks h JOIN capture_bindings b ON h.binding_id=b.id WHERE b.task_id=? ORDER BY h.id", taskID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var h archivedCaptureHook
		if err = rows.Scan(&h.ID, &h.Binding, &h.Runtime, &h.Session, &h.PID, &h.Peer, &h.Direction, &h.Length, &h.Raw, &h.Hash, &h.Truncated, &h.Created, &h.StreamID, &h.StreamOffset, &h.Function); err != nil {
			rows.Close()
			return err
		}
		storedHash := sha256.Sum256(h.Raw)
		h.StoredHash = hex.EncodeToString(storedHash[:])
		if err = encoder.Encode(captureArchiveRow{Kind: "hook", Hook: &h}); err != nil {
			rows.Close()
			return err
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	rows, err = t.db.Query("SELECT a.* FROM capture_actions a JOIN capture_bindings b ON a.binding_id=b.id WHERE b.task_id=? ORDER BY a.id", taskID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var a CaptureAction
		if err = rows.Scan(&a.ID, &a.BindingID, &a.Kind, &a.ToolCallID, &a.State, &a.Started, &a.Finished, &a.Error); err != nil {
			rows.Close()
			return err
		}
		if err = encoder.Encode(captureArchiveRow{Kind: "action", Action: &a}); err != nil {
			rows.Close()
			return err
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	rows, err = t.db.Query("SELECT x.action_id,x.traffic_id,x.relation FROM capture_action_traffic x JOIN capture_actions a ON x.action_id=a.id JOIN capture_bindings b ON a.binding_id=b.id WHERE b.task_id=? ORDER BY x.action_id,x.traffic_id", taskID)
	if err != nil {
		return err
	}
	for rows.Next() {
		r := captureArchiveRow{Kind: "link"}
		if err = rows.Scan(&r.ActionID, &r.TrafficID, &r.Relation); err != nil {
			rows.Close()
			return err
		}
		if err = encoder.Encode(r); err != nil {
			rows.Close()
			return err
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, "capture-ledger.ndjson"))
}
func (t *Traffic) ImportCaptureLedger(taskID int64, dir string) error {
	f, err := os.Open(filepath.Join(dir, "capture-ledger.ndjson"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	t.wmu.Lock()
	defer t.wmu.Unlock()
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 8192), 512<<10)
	bindings := map[string]bool{}
	actions := map[string]string{}
	line := 0
	for scanner.Scan() {
		line++
		var r captureArchiveRow
		decoder := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&r); err != nil {
			return fmt.Errorf("capture ledger line %d: %w", line, err)
		}
		if err = decoder.Decode(new(any)); err != io.EOF {
			return errors.New("unexpected capture ledger content")
		}
		if line == 1 {
			if r.Kind != "header" || r.Version != 1 || r.TaskID != taskID {
				return errors.New("capture ledger task/version mismatch")
			}
			continue
		}
		switch r.Kind {
		case "binding":
			b := r.Binding
			if b == nil || b.ID == "" || b.TaskID != taskID || bindings[b.ID] {
				return errors.New("invalid archived capture binding")
			}
			bindings[b.ID] = true
			var owner int64
			if err = tx.QueryRow("SELECT task_id FROM capture_bindings WHERE id=?", b.ID).Scan(&owner); err == nil && owner != taskID {
				return errors.New("capture binding belongs to another task")
			}
			// Local rows always win; incoming addresses are never trusted or reopened.
			if _, err = tx.Exec("INSERT OR IGNORE INTO capture_bindings VALUES(?,?,?,?,?,?,?,?,?,'interrupted',?)", b.ID, taskID, "archive", b.Platform, b.Device, b.App, b.PID, b.HookSession, "", b.Created); err != nil {
				return err
			}
			if _, err = tx.Exec("UPDATE capture_bindings SET state='interrupted',address='' WHERE id=? AND state='frozen'", b.ID); err != nil {
				return err
			}
		case "device_config":
			if !bindings[r.TrafficID] || len(r.Config) > 16384 {
				return errors.New("invalid archived capture configuration")
			}
			var options DeviceCaptureOptions
			if err = json.Unmarshal(r.Config, &options); err != nil {
				return err
			}
			raw, err := json.Marshal(options)
			if err != nil {
				return err
			}
			if _, err = tx.Exec("INSERT OR IGNORE INTO capture_device_configs VALUES(?,?)", r.TrafficID, string(raw)); err != nil {
				return err
			}
		case "hook":
			h := r.Hook
			if h == nil || h.ID == "" || !bindings[h.Binding] || len(h.Raw) > 256<<10 || h.Length < 0 {
				return errors.New("invalid archived Hook")
			}
			sum := sha256.Sum256(h.Raw)
			// Older truncated entries may hash the full source rather than the prefix.
			if h.StoredHash != "" && h.StoredHash != hex.EncodeToString(sum[:]) {
				return errors.New("archived Hook stored bytes checksum mismatch")
			}
			if !h.Truncated && (h.Hash != hex.EncodeToString(sum[:]) || h.Length != len(h.Raw)) {
				return errors.New("archived Hook checksum mismatch")
			}
			var owner string
			if err = tx.QueryRow("SELECT binding_id FROM capture_hooks WHERE id=?", h.ID).Scan(&owner); err == nil && owner != h.Binding {
				return errors.New("Hook belongs to another binding")
			}
			if _, err = tx.Exec("INSERT OR IGNORE INTO capture_hooks(id,binding_id,runtime,hook_session,pid,peer,direction,source_length,raw,sha256,truncated,created,stream_id,stream_offset,function) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", h.ID, h.Binding, h.Runtime, h.Session, h.PID, h.Peer, h.Direction, h.Length, h.Raw, h.Hash, h.Truncated, h.Created, h.StreamID, h.StreamOffset, h.Function); err != nil {
				return err
			}
		case "action":
			a := r.Action
			if a == nil || a.ID == "" || !bindings[a.BindingID] || actions[a.ID] != "" {
				return errors.New("invalid archived capture action")
			}
			actions[a.ID] = a.BindingID
			var owner string
			if err = tx.QueryRow("SELECT binding_id FROM capture_actions WHERE id=?", a.ID).Scan(&owner); err == nil && owner != a.BindingID {
				return errors.New("action belongs to another binding")
			}
			if a.State == "running" {
				a.State = "interrupted"
			}
			if _, err = tx.Exec("INSERT OR IGNORE INTO capture_actions VALUES(?,?,?,?,?,?,?,?)", a.ID, a.BindingID, a.Kind, a.ToolCallID, a.State, a.Started, a.Finished, a.Error); err != nil {
				return err
			}
		case "link":
			if actions[r.ActionID] == "" || r.TrafficID == "" || (r.Relation != "candidate" && r.Relation != "operator_confirmed") {
				return errors.New("invalid archived action link")
			}
			var owner string
			if err = tx.QueryRow("SELECT binding_id FROM capture_lineage WHERE traffic_id=?", r.TrafficID).Scan(&owner); err != nil || owner != actions[r.ActionID] {
				return errors.New("archived action traffic does not belong to task channel")
			}
			if _, err = tx.Exec("INSERT OR IGNORE INTO capture_action_traffic VALUES(?,?,?)", r.ActionID, r.TrafficID, r.Relation); err != nil {
				return err
			}
		default:
			return errors.New("unknown capture ledger record")
		}
	}
	if err = scanner.Err(); err != nil {
		return err
	}
	if line == 0 {
		return errors.New("empty capture ledger")
	}
	return tx.Commit()
}
