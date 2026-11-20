package traffic

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"lansu/capture"
	"net"
	"strconv"
	"sync"
	"time"
)

const linkageSchema = `
CREATE TABLE IF NOT EXISTS capture_bindings(id TEXT PRIMARY KEY,task_id INTEGER NOT NULL,runtime TEXT NOT NULL,platform TEXT NOT NULL,device TEXT NOT NULL,app TEXT NOT NULL,pid INTEGER NOT NULL,hook_session TEXT NOT NULL,address TEXT NOT NULL,state TEXT NOT NULL,created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS capture_lineage(traffic_id TEXT PRIMARY KEY,binding_id TEXT NOT NULL,task_id INTEGER NOT NULL,mode TEXT NOT NULL,peer TEXT NOT NULL,client_addr TEXT NOT NULL,flow_id TEXT NOT NULL,relation TEXT NOT NULL,observed_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS capture_lineage_task ON capture_lineage(task_id,binding_id);
CREATE TABLE IF NOT EXISTS capture_hooks(id TEXT PRIMARY KEY,binding_id TEXT NOT NULL,runtime TEXT NOT NULL,hook_session TEXT NOT NULL,pid INTEGER NOT NULL,peer TEXT NOT NULL,direction TEXT NOT NULL,source_length INTEGER NOT NULL,raw BLOB NOT NULL,sha256 TEXT NOT NULL,truncated INTEGER NOT NULL,created TEXT NOT NULL,stream_id TEXT NOT NULL DEFAULT '',stream_offset INTEGER NOT NULL DEFAULT -1,function TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS capture_device_configs(binding_id TEXT PRIMARY KEY,options TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS capture_actions(id TEXT PRIMARY KEY,binding_id TEXT NOT NULL,kind TEXT NOT NULL,tool_call_id TEXT NOT NULL,state TEXT NOT NULL,started TEXT NOT NULL,finished TEXT NOT NULL,error TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS capture_action_traffic(action_id TEXT NOT NULL,traffic_id TEXT NOT NULL,relation TEXT NOT NULL,PRIMARY KEY(action_id,traffic_id));
`

type CaptureBinding struct {
	ID          string `json:"id"`
	TaskID      int64  `json:"task_id"`
	Runtime     string `json:"runtime"`
	Platform    string `json:"platform"`
	Device      string `json:"device"`
	App         string `json:"app"`
	PID         uint32 `json:"pid"`
	HookSession string `json:"hook_session"`
	Address     string `json:"address"`
	State       string `json:"state"`
	Created     string `json:"created"`
}
type CaptureProvenance struct {
	BindingID  string `json:"binding_id"`
	TaskID     int64  `json:"task_id"`
	Mode       string `json:"mode"`
	Peer       string `json:"peer"`
	ClientAddr string `json:"client_addr"`
	FlowID     string `json:"flow_id"`
	Relation   string `json:"relation"`
	ObservedAt int64  `json:"observed_at_ns"`
}
type captureLinks struct {
	sync.Mutex
	runtime string
	ingress map[string]*capture.LinkedIngress
}

func freshCaptureID() string {
	var data [16]byte
	if _, err := rand.Read(data[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(data[:])
}
func (t *Traffic) initLinkage() error {
	if _, err := t.db.Exec(linkageSchema); err != nil {
		return err
	}
	for name, definition := range map[string]string{"stream_id": "TEXT NOT NULL DEFAULT ''", "stream_offset": "INTEGER NOT NULL DEFAULT -1", "function": "TEXT NOT NULL DEFAULT ''"} {
		var count int
		if err := t.db.QueryRow("SELECT count(*) FROM pragma_table_info('capture_hooks') WHERE name=?", name).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			if _, err := t.db.Exec("ALTER TABLE capture_hooks ADD COLUMN " + name + " " + definition); err != nil {
				return err
			}
		}
	}
	// Older linkage previews did not persist sub-second observation times.
	var columns int
	if err := t.db.QueryRow("SELECT count(*) FROM pragma_table_info('capture_lineage') WHERE name='observed_at'").Scan(&columns); err != nil {
		return err
	}
	if columns == 0 {
		if _, err := t.db.Exec("ALTER TABLE capture_lineage ADD COLUMN observed_at INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
	}
	if _, err := t.db.Exec("UPDATE capture_actions SET state='interrupted' WHERE state='running'"); err != nil {
		return err
	}
	t.links = &captureLinks{runtime: freshCaptureID(), ingress: map[string]*capture.LinkedIngress{}}
	_, err := t.db.Exec("UPDATE capture_bindings SET state='interrupted',address='' WHERE state='active'")
	return err
}
func (t *Traffic) CreateCaptureBinding(input CaptureBinding) (CaptureBinding, error) {
	if input.TaskID <= 0 {
		return input, errors.New("请选择已有任务")
	}
	switch input.Platform {
	case "android", "ios", "wechat", "browser", "generic":
	default:
		return input, errors.New("invalid capture platform")
	}
	if len(input.Device) > 256 || len(input.App) > 256 || len(input.HookSession) > 128 {
		return input, errors.New("capture label too long")
	}
	if input.HookSession != "" && input.PID == 0 {
		return input, errors.New("Hook 绑定需要明确的 PID 和会话 ID")
	}
	core, err := t.CaptureService()
	if err != nil {
		return input, err
	}
	t.links.Lock()
	defer t.links.Unlock()
	if t.stopping() {
		return input, errors.New("capture is closing")
	}
	var active int
	if err = t.db.QueryRow("SELECT count(*) FROM capture_bindings WHERE state='active'").Scan(&active); err != nil {
		return input, err
	}
	if active >= 16 {
		return input, errors.New("too many active capture bindings")
	}
	if input.HookSession != "" {
		var count int
		if err = t.db.QueryRow("SELECT count(*) FROM capture_bindings WHERE runtime=? AND hook_session=? AND pid=? AND state='active'", t.links.runtime, input.HookSession, input.PID).Scan(&count); err != nil {
			return input, err
		}
		if count > 0 {
			return input, errors.New("该 Hook 会话已绑定，请先停止原绑定")
		}
	}
	input.ID = freshCaptureID()
	input.Runtime = t.links.runtime
	input.State = "active"
	input.Created = time.Now().UTC().Format(time.RFC3339Nano)
	ingress, err := core.OpenLinkedIngress(input.ID)
	if err != nil {
		return input, err
	}
	input.Address = "http://" + ingress.Address
	t.wmu.Lock()
	defer t.wmu.Unlock()
	tx, err := t.db.Begin()
	if err != nil {
		ingress.Close()
		return input, err
	}
	defer tx.Rollback()
	_, err = tx.Exec("INSERT INTO capture_bindings VALUES(?,?,?,?,?,?,?,?,?,?,?)", input.ID, input.TaskID, input.Runtime, input.Platform, input.Device, input.App, input.PID, input.HookSession, input.Address, input.State, input.Created)
	if err != nil {
		ingress.Close()
		return input, err
	}
	if input.HookSession != "" {
		_, err = tx.Exec("UPDATE capture_hooks SET binding_id=? WHERE binding_id='' AND runtime=? AND hook_session=? AND pid=?", input.ID, input.Runtime, input.HookSession, input.PID)
		if err != nil {
			ingress.Close()
			return input, err
		}
	}
	if err = tx.Commit(); err != nil {
		ingress.Close()
		return input, err
	}
	t.links.ingress[input.ID] = ingress
	return input, nil
}
func (t *Traffic) CaptureBinding(id string) (CaptureBinding, error) {
	var b CaptureBinding
	err := t.db.QueryRow("SELECT id,task_id,runtime,platform,device,app,pid,hook_session,address,state,created FROM capture_bindings WHERE id=?", id).Scan(&b.ID, &b.TaskID, &b.Runtime, &b.Platform, &b.Device, &b.App, &b.PID, &b.HookSession, &b.Address, &b.State, &b.Created)
	return b, err
}
func (t *Traffic) CaptureBindings(taskID int64) ([]CaptureBinding, error) {
	rows, err := t.db.Query("SELECT id FROM capture_bindings WHERE (?=0 OR task_id=?) ORDER BY (state='active') DESC,created DESC LIMIT 200", taskID, taskID)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	out := []CaptureBinding{}
	for _, id := range ids {
		b, err := t.CaptureBinding(id)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}
func (t *Traffic) StopCaptureBinding(id string) error {
	t.links.Lock()
	defer t.links.Unlock()
	ingress := t.links.ingress[id]
	if ingress != nil {
		_, raw, _ := net.SplitHostPort(ingress.Address)
		port, _ := strconv.Atoi(raw)
		t.coreMu.Lock()
		core := t.core
		t.coreMu.Unlock()
		if core != nil {
			if err := core.StopLinkedDevice(id); err != nil {
				return err
			}
			if err := core.StopLinkedAndroid(port); err != nil {
				return fmt.Errorf("恢复 Android 代理失败，通道仍保留：%w", err)
			}
		}
	}
	delete(t.links.ingress, id)
	if ingress != nil {
		_ = ingress.Close()
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE capture_bindings SET state='stopped',address='' WHERE id=?", id); err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE capture_actions SET state='interrupted' WHERE binding_id=? AND state='running'", id); err != nil {
		return err
	}
	return tx.Commit()
}
func (t *Traffic) closeCaptureBindings() {
	if t.links == nil {
		return
	}
	t.links.Lock()
	all := t.links.ingress
	t.links.ingress = map[string]*capture.LinkedIngress{}
	t.links.Unlock()
	for _, ingress := range all {
		_ = ingress.Close()
	}
}
func (t *Traffic) captureProvenance(tx *capture.Transaction) *CaptureProvenance {
	p := &CaptureProvenance{ObservedAt: tx.TS.UnixNano(), Mode: tx.CaptureMode, Peer: tx.CapturePeer, ClientAddr: tx.ClientAddr, FlowID: tx.FlowID, Relation: "unassigned"}
	if tx.CaptureMode == "lansu_linked" {
		b, err := t.CaptureBinding(tx.CapturePeer)
		if err == nil {
			p.BindingID = b.ID
			p.TaskID = b.TaskID
			p.Relation = "channel_observed"
		}
	}
	return p
}
func (t *Traffic) CaptureLinks(bindingID string) ([]map[string]any, error) {
	rows, err := t.db.Query("SELECT l.traffic_id,l.task_id,l.mode,l.peer,l.client_addr,l.flow_id,l.relation,e.method,e.url,e.status,e.body_truncated FROM capture_lineage l JOIN exchanges e ON e.id=l.traffic_id WHERE l.binding_id=? ORDER BY e.rowid DESC LIMIT 200", bindingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, mode, peer, client, flow, relation, method, url string
		var task int64
		var status int
		var truncated bool
		if err = rows.Scan(&id, &task, &mode, &peer, &client, &flow, &relation, &method, &url, &status, &truncated); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"traffic_id": id, "task_id": task, "mode": mode, "peer": peer, "client_addr": client, "flow_id": flow, "relation": relation, "method": method, "url": url, "status": status, "body_truncated": truncated})
	}
	return out, rows.Err()
}

// CountTaskCaptureExchanges is a total, independent of the bounded link preview.
func (t *Traffic) CountTaskCaptureExchanges(taskID int64) (int, error) {
	var count int
	err := t.db.QueryRow(`SELECT count(DISTINCT l.traffic_id) FROM capture_lineage l JOIN exchanges e ON e.id=l.traffic_id WHERE l.task_id=?`, taskID).Scan(&count)
	return count, err
}
func (t *Traffic) recordHook(h *capture.HookRecord) {
	if h == nil || t.stopping() {
		return
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if t.stopping() {
		return
	}
	raw := h.Raw
	sum := sha256.Sum256(raw)
	truncated := h.Truncated || len(raw) != h.Len || len(raw) > 256<<10
	if len(raw) > 256<<10 {
		raw = raw[:256<<10]
	}
	binding := ""
	if h.SessionID != "" && h.PID != 0 {
		rows, err := t.db.Query("SELECT id FROM capture_bindings WHERE runtime=? AND hook_session=? AND pid=? AND state='active'", t.links.runtime, h.SessionID, h.PID)
		if err == nil {
			ids := []string{}
			var scanErr error
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					scanErr = err
					break
				}
				ids = append(ids, id)
			}
			if scanErr == nil {
				scanErr = rows.Err()
			}
			rows.Close()
			if scanErr == nil && len(ids) == 1 {
				binding = ids[0]
			}
		}
	}
	streamID := ""
	if h.StreamID != "" {
		streamID = t.links.runtime + "/" + h.SessionID + "/" + h.StreamID
	}
	id := fmt.Sprintf("hook-%s-%d", t.links.runtime, h.EventID)
	_, err := t.db.Exec("INSERT OR IGNORE INTO capture_hooks(id,binding_id,runtime,hook_session,pid,peer,direction,source_length,raw,sha256,truncated,created,stream_id,stream_offset,function) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", id, binding, t.links.runtime, h.SessionID, h.PID, h.Peer, h.Dir, h.Len, raw, hex.EncodeToString(sum[:]), truncated, h.TS.UTC().Format(time.RFC3339Nano), streamID, h.StreamOffset, h.Func)
	if err != nil {
		t.reportUpstreamFailure(err)
	}
}
func (t *Traffic) CaptureHookRecords(binding string) ([]map[string]any, error) {
	rows, err := t.db.Query("SELECT id,hook_session,pid,peer,direction,source_length,length(raw),sha256,truncated,created,stream_id,stream_offset,function FROM capture_hooks WHERE binding_id=? ORDER BY rowid DESC LIMIT 100", binding)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, session, peer, dir, hash, created, streamID, function string
		var offset int64
		var pid uint32
		var length, stored int
		var truncated bool
		if err = rows.Scan(&id, &session, &pid, &peer, &dir, &length, &stored, &hash, &truncated, &created, &streamID, &offset, &function); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"event_id": id, "hook_session": session, "pid": pid, "peer": peer, "direction": dir, "source_length": length, "stored_length": stored, "sha256": hash, "truncated": truncated, "created": created, "kind": "raw_hook", "stream_id": streamID, "stream_offset": offset, "function": function})
	}
	return out, rows.Err()
}

type CaptureAction struct {
	ID         string `json:"id"`
	BindingID  string `json:"binding_id"`
	Kind       string `json:"kind"`
	ToolCallID string `json:"tool_call_id"`
	State      string `json:"state"`
	Started    string `json:"started"`
	Finished   string `json:"finished"`
	Error      string `json:"error"`
}

func (t *Traffic) BeginCaptureAction(bindingID, kind, callID string) (CaptureAction, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	b, err := t.CaptureBinding(bindingID)
	if err != nil {
		return CaptureAction{}, err
	}
	if b.State != "active" {
		return CaptureAction{}, errors.New("capture binding is not active")
	}
	if len(kind) > 128 || len(callID) > 128 {
		return CaptureAction{}, errors.New("action label too long")
	}
	a := CaptureAction{ID: freshCaptureID(), BindingID: bindingID, Kind: kind, ToolCallID: callID, State: "running", Started: time.Now().UTC().Format(time.RFC3339Nano)}
	_, err = t.db.Exec("INSERT INTO capture_actions VALUES(?,?,?,?,?,?,?,?)", a.ID, a.BindingID, a.Kind, a.ToolCallID, a.State, a.Started, "", "")
	return a, err
}
func (t *Traffic) CaptureAction(id string) (CaptureAction, error) {
	var a CaptureAction
	err := t.db.QueryRow("SELECT * FROM capture_actions WHERE id=?", id).Scan(&a.ID, &a.BindingID, &a.Kind, &a.ToolCallID, &a.State, &a.Started, &a.Finished, &a.Error)
	return a, err
}
func (t *Traffic) FinishCaptureAction(id, errorText string) (CaptureAction, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	a, err := t.CaptureAction(id)
	if err != nil {
		return a, err
	}
	if len(errorText) > 1000 {
		errorText = errorText[:1000]
	}
	a.Finished = time.Now().UTC().Format(time.RFC3339Nano)
	a.State = "completed"
	if errorText != "" {
		a.State = "failed"
	}
	a.Error = errorText
	tx, err := t.db.Begin()
	if err != nil {
		return a, err
	}
	defer tx.Rollback()
	result, err := tx.Exec("UPDATE capture_actions SET state=?,finished=?,error=? WHERE id=? AND state='running'", a.State, a.Finished, a.Error, id)
	if err != nil {
		return a, err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return a, errors.New("action already finished")
	}
	// A temporal window only provides candidates, never proof of causality.
	_, err = tx.Exec("INSERT OR IGNORE INTO capture_action_traffic SELECT ?,l.traffic_id,'candidate' FROM capture_lineage l JOIN exchanges e ON e.id=l.traffic_id WHERE l.binding_id=? AND l.observed_at>=? AND l.observed_at<=?", id, a.BindingID, mustTime(a.Started).UnixNano(), mustTime(a.Finished).UnixNano())
	if err != nil {
		return a, err
	}
	return a, tx.Commit()
}
func mustTime(raw string) time.Time { value, _ := time.Parse(time.RFC3339Nano, raw); return value }
func (t *Traffic) ConfirmCaptureAction(id string, ids []string) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if len(ids) == 0 || len(ids) > 64 {
		return errors.New("select 1..64 records")
	}
	a, err := t.CaptureAction(id)
	if err != nil {
		return err
	}
	if b, err := t.CaptureBinding(a.BindingID); err != nil {
		return err
	} else if b.State == "frozen" {
		return errors.New("capture binding is frozen for archive")
	}
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, record := range ids {
		var valid int
		if err = tx.QueryRow("SELECT count(*) FROM capture_lineage l JOIN exchanges e ON e.id=l.traffic_id WHERE l.traffic_id=? AND l.binding_id=? AND e.body_truncated=0", record, a.BindingID).Scan(&valid); err != nil {
			return err
		}
		if valid != 1 {
			return errors.New("record is not complete or does not belong to this capture channel")
		}
		if _, err = tx.Exec("INSERT INTO capture_action_traffic VALUES(?,?,'operator_confirmed') ON CONFLICT(action_id,traffic_id) DO UPDATE SET relation='operator_confirmed'", id, record); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (t *Traffic) CaptureActions(binding string) ([]map[string]any, error) {
	rows, err := t.db.Query("SELECT id FROM capture_actions WHERE binding_id=? ORDER BY started DESC LIMIT 100", binding)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil {
		return nil, rowErr
	}
	out := []map[string]any{}
	for _, id := range ids {
		a, err := t.CaptureAction(id)
		if err != nil {
			return nil, err
		}
		entry := map[string]any{"id": a.ID, "binding_id": a.BindingID, "kind": a.Kind, "tool_call_id": a.ToolCallID, "state": a.State, "started": a.Started, "finished": a.Finished, "error": a.Error}
		links, err := t.db.Query("SELECT traffic_id,relation FROM capture_action_traffic WHERE action_id=?", id)
		if err != nil {
			return nil, err
		}
		list := []map[string]string{}
		for links.Next() {
			var record, relation string
			if err := links.Scan(&record, &relation); err != nil {
				links.Close()
				return nil, err
			}
			list = append(list, map[string]string{"traffic_id": record, "relation": relation})
		}
		linkErr := links.Err()
		links.Close()
		if linkErr != nil {
			return nil, linkErr
		}
		entry["traffic"] = list
		out = append(out, entry)
	}
	return out, nil
}

func (t *Traffic) AssignCaptureRecords(binding string, ids []string) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if len(ids) == 0 || len(ids) > 64 {
		return errors.New("select 1..64 records")
	}
	b, err := t.CaptureBinding(binding)
	if err != nil {
		return err
	}
	if b.State == "frozen" {
		return errors.New("capture binding is frozen for archive")
	}
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		var exists int
		if err = tx.QueryRow("SELECT count(*) FROM exchanges WHERE id=?", id).Scan(&exists); err != nil {
			return err
		}
		if exists != 1 {
			return errors.New("captured record not found")
		}
		var owner string
		err = tx.QueryRow("SELECT binding_id FROM capture_lineage WHERE traffic_id=?", id).Scan(&owner)
		if err == nil && owner != "" && owner != binding {
			return errors.New("record already belongs to another capture binding")
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.Exec("INSERT INTO capture_lineage(traffic_id,binding_id,task_id,mode,peer,client_addr,flow_id,relation) VALUES(?,?,?,'legacy','','','','operator_assigned') ON CONFLICT(traffic_id) DO UPDATE SET binding_id=excluded.binding_id,task_id=excluded.task_id,relation='operator_assigned'", id, binding, b.TaskID)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (t *Traffic) UnassignedCaptureRecords() ([]map[string]any, error) {
	rows, err := t.db.Query("SELECT e.id,e.method,e.url,e.status,l.mode,l.peer FROM exchanges e JOIN capture_lineage l ON e.id=l.traffic_id WHERE l.binding_id='' ORDER BY e.rowid DESC LIMIT 100")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, method, url, mode, peer string
		var status int
		if err = rows.Scan(&id, &method, &url, &status, &mode, &peer); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"traffic_id": id, "method": method, "url": url, "status": status, "mode": mode, "peer": peer})
	}
	return out, rows.Err()
}

func (t *Traffic) CaptureSource(id string) (*CaptureProvenance, error) {
	var p CaptureProvenance
	err := t.db.QueryRow("SELECT binding_id,task_id,mode,peer,client_addr,flow_id,relation,observed_at FROM capture_lineage WHERE traffic_id=?", id).Scan(&p.BindingID, &p.TaskID, &p.Mode, &p.Peer, &p.ClientAddr, &p.FlowID, &p.Relation, &p.ObservedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

func (t *Traffic) StartCaptureAndroid(binding string, installCA bool) (any, error) {
	t.links.Lock()
	defer t.links.Unlock()
	b, err := t.CaptureBinding(binding)
	if err != nil {
		return nil, err
	}
	ingress := t.links.ingress[binding]
	if b.State != "active" || b.Platform != "android" || ingress == nil {
		return nil, errors.New("需要活动的 Android 采集通道")
	}
	_, raw, err := net.SplitHostPort(ingress.Address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(raw)
	if err != nil {
		return nil, err
	}
	t.coreMu.Lock()
	core := t.core
	t.coreMu.Unlock()
	if core == nil {
		return nil, errors.New("capture core unavailable")
	}
	return core.StartLinkedAndroid(b.Device, port, installCA)
}
