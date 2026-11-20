package traffic

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"lansu/capture"
	"time"
)

type DeviceCaptureOptions struct {
	WDAEndpoint string             `json:"wda_endpoint"`
	WDASession  string             `json:"wda_session"`
	InstallCA   bool               `json:"install_ca"`
	PIDs        []uint32           `json:"pids"`
	AttachTLS   bool               `json:"attach_tls"`
	VPN         capture.VPNOptions `json:"vpn"`
}

func (t *Traffic) ResumeCaptureBinding(id string) (CaptureBinding, error) {
	core, err := t.CaptureService()
	if err != nil {
		return CaptureBinding{}, err
	}
	t.links.Lock()
	defer t.links.Unlock()
	b, err := t.CaptureBinding(id)
	if err != nil {
		return b, err
	}
	if b.State == "active" {
		return b, nil
	}
	if t.stopping() {
		return b, errors.New("capture is closing")
	}
	if len(t.links.ingress) >= 16 {
		return b, errors.New("too many active capture bindings")
	}
	ingress, err := core.OpenLinkedIngress(id)
	if err != nil {
		return b, err
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	b.Address = "http://" + ingress.Address
	b.State = "active"
	b.Runtime = t.links.runtime
	b.HookSession = ""
	if _, err = t.db.Exec("UPDATE capture_bindings SET runtime=?,state='active',address=?,hook_session='' WHERE id=?", b.Runtime, b.Address, id); err != nil {
		ingress.Close()
		return b, err
	}
	t.links.ingress[id] = ingress
	return b, nil
}
func (t *Traffic) StartCaptureDevice(id string, options DeviceCaptureOptions) (any, error) {
	b, err := t.CaptureBinding(id)
	if err != nil {
		return nil, err
	}
	if b.State != "active" {
		return nil, errors.New("resume capture channel first")
	}
	if !options.InstallCA && !options.AttachTLS && len(options.PIDs) == 0 && options.VPN.ListenAddr == "" {
		var raw string
		if err := t.db.QueryRow("SELECT options FROM capture_device_configs WHERE binding_id=?", id).Scan(&raw); err == nil {
			if err = json.Unmarshal([]byte(raw), &options); err != nil {
				return nil, err
			}
		}
	}
	encoded, err := json.Marshal(options)
	if err != nil {
		return nil, err
	}
	t.wmu.Lock()
	_, err = t.db.Exec("INSERT INTO capture_device_configs VALUES(?,?) ON CONFLICT(binding_id) DO UPDATE SET options=excluded.options", id, string(encoded))
	t.wmu.Unlock()
	if err != nil {
		return nil, err
	}
	if b.Platform == "android" {
		if options.AttachTLS {
			return nil, errors.New("此入口的 TLS Hook 面向主机进程；Android App 请使用已授权设备代理或设备端 Hook 运行时")
		}
		return t.StartCaptureAndroid(id, options.InstallCA)
	}
	t.links.Lock()
	defer t.links.Unlock()
	core, err := t.CaptureService()
	if err != nil {
		return nil, err
	}
	var result any
	switch b.Platform {
	case "wechat":
		if len(options.PIDs) == 0 && b.PID != 0 {
			options.PIDs = []uint32{b.PID}
		}
		result, err = core.StartLinkedWechat(id, options.PIDs)
	case "ios":
		result, err = core.StartLinkedVPN(id, options.VPN)
	case "browser", "generic":
		result = map[string]any{"proxy": b.Address, "routing": "operator_configured"}
	default:
		err = errors.New("unsupported device capture platform")
	}
	if err != nil {
		return nil, err
	}
	if b.Platform == "ios" && options.WDAEndpoint != "" {
		wda, err := core.ConnectLinkedIOS(id, options.WDAEndpoint, options.WDASession)
		if err != nil {
			return nil, err
		}
		result = map[string]any{"vpn": result, "wda": wda}
	}
	if options.AttachTLS {
		pid := b.PID
		if pid == 0 && len(options.PIDs) == 1 {
			pid = options.PIDs[0]
		}
		sid, attachErr := core.AttachLinkedTLS(id, pid)
		if attachErr != nil {
			return nil, attachErr
		}
		t.wmu.Lock()
		_, err = t.db.Exec("UPDATE capture_bindings SET hook_session=?,pid=? WHERE id=?", sid, pid, id)
		if err == nil {
			_, err = t.db.Exec("UPDATE capture_hooks SET binding_id=? WHERE binding_id='' AND runtime=? AND hook_session=? AND pid=?", id, t.links.runtime, sid, pid)
		}
		t.wmu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

type DeviceStepResult struct {
	Action     CaptureAction         `json:"action"`
	ToolResult any                   `json:"tool_result"`
	Traffic    []map[string]any      `json:"traffic"`
	Streams    []CaptureStreamResult `json:"streams"`
}

// DeviceStep binds one real device operation to a server-side task context.
// Only explicit operator confirmation can promote temporal candidates to proof.
func (t *Traffic) RunCaptureDeviceStep(ctx context.Context, id, name string, args json.RawMessage, callID string, settle time.Duration) (DeviceStepResult, error) {
	var out DeviceStepResult
	b, err := t.CaptureBinding(id)
	if err != nil {
		return out, err
	}
	if b.State != "active" {
		return out, errors.New("capture binding is not active")
	}
	core, err := t.CaptureService()
	if err != nil {
		return out, err
	}
	action, err := t.BeginCaptureAction(id, name, callID)
	if err != nil {
		return out, err
	}
	out.Action = action
	result, operationErr := core.CallLinkedAction(ctx, id, b.Platform, b.Device, name, args)
	out.ToolResult = result
	if settle < 0 {
		settle = 0
	}
	if settle > 5*time.Second {
		settle = 5 * time.Second
	}
	if settle > 0 && operationErr == nil {
		timer := time.NewTimer(settle)
		select {
		case <-ctx.Done():
			operationErr = ctx.Err()
		case <-timer.C:
		}
		timer.Stop()
	}
	// Captured native streams can contain asynchronous or multiplexed responses.
	streams, readErr := t.ReassembleCaptureStreams(id, "https")
	if readErr == nil {
		out.Streams = streams
	}
	errorText := ""
	if operationErr != nil {
		errorText = operationErr.Error()
	}
	if out.Action, err = t.FinishCaptureAction(action.ID, errorText); err != nil {
		return out, err
	}
	out.Traffic, err = t.CaptureActionLinks(action.ID)
	if err != nil {
		return out, err
	}
	return out, operationErr
}
func (t *Traffic) ReassembleCaptureStreams(binding, scheme string) ([]CaptureStreamResult, error) {
	rows, err := t.db.Query("SELECT DISTINCT stream_id FROM capture_hooks WHERE binding_id=? AND stream_id<>'' LIMIT 256", binding)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	out := []CaptureStreamResult{}
	for _, id := range ids {
		result, err := t.ReassembleCaptureStream(binding, id, scheme)
		if err != nil {
			result.Pending = fmt.Sprintf("raw stream retained: %v", err)
		}
		out = append(out, result)
	}
	return out, nil
}
func (t *Traffic) SuspendTaskCapture(task int64) error {
	bindings, err := t.CaptureBindings(task)
	if err != nil {
		return err
	}
	for _, binding := range bindings {
		if binding.State == "active" {
			if err = t.StopCaptureBinding(binding.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *Traffic) HasActiveChannels() bool {
	t.links.Lock()
	defer t.links.Unlock()
	return len(t.links.ingress) > 0
}

func (t *Traffic) CaptureDeviceOptions(binding string) (*DeviceCaptureOptions, error) {
	var raw string
	err := t.db.QueryRow("SELECT options FROM capture_device_configs WHERE binding_id=?", binding).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var options DeviceCaptureOptions
	err = json.Unmarshal([]byte(raw), &options)
	return &options, err
}

func (t *Traffic) FreezeTaskCapture(task int64) error {
	if err := t.SuspendTaskCapture(task); err != nil {
		return err
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE capture_bindings SET state='frozen',address='' WHERE task_id=?", task); err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE capture_actions SET state='interrupted' WHERE binding_id IN (SELECT id FROM capture_bindings WHERE task_id=?) AND state='running'", task); err != nil {
		return err
	}
	return tx.Commit()
}

func (t *Traffic) CaptureActionLinks(actionID string) ([]map[string]any, error) {
	action, err := t.CaptureAction(actionID)
	if err != nil {
		return nil, err
	}
	rows, err := t.db.Query("SELECT traffic_id,relation FROM capture_action_traffic WHERE action_id=?", actionID)
	if err != nil {
		return nil, err
	}
	selected := map[string]string{}
	for rows.Next() {
		var id, relation string
		if err = rows.Scan(&id, &relation); err != nil {
			rows.Close()
			return nil, err
		}
		selected[id] = relation
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	records, err := t.CaptureLinks(action.BindingID)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, record := range records {
		id, _ := record["traffic_id"].(string)
		if relation := selected[id]; relation != "" {
			record["action_relation"] = relation
			out = append(out, record)
		}
	}
	return out, nil
}
