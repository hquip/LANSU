package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/agent"
	"lansu/db"
	"lansu/intercept"
	"lansu/traffic"
	"os"
	"strings"
	"testing"
	"time"
	"xbai/permission"
	"xbai/scope"
	"xbai/tool"
)

func TestWxQAWriteNeedsManualApproval(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL DSN required")
	}
	s, finding, _ := trafficEvidenceServer(t)
	task, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	id := *task.TaskID
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = agent.WithRunInfo(ctx, agent.RunInfo{TaskID: id})
	asked := make(chan int64, 1)
	ctx = intercept.WithTaskContext(ctx, fmt.Sprint(id), "qa-worker", func(activity db.Activity) {
		var a struct {
			ID int64 `json:"pending_id"`
		}
		if err := json.Unmarshal([]byte(activity.Detail), &a); err == nil {
			asked <- a.ID
		}
	})
	b, err := s.m.traffic.CreateCaptureBinding(traffic.CaptureBinding{TaskID: id, Platform: "wechat"})
	if err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf(`{"binding_id":%q,"name":"capx_wxdesk_tap","args":{"window_id":"qa","x":1,"y":1,"width":2,"height":2}}`, b.ID)
	var step tool.Tool
	for _, candidate := range s.captureWorkflowTools() {
		if candidate.Spec().Name == "capture_device_step" {
			step = candidate
		}
	}
	inspector := step.(interface {
		Inspect(context.Context, string, permission.PolicyContext) permission.CheckResult
	})
	if inspector.Inspect(ctx, raw, permission.PolicyContext{Mode: permission.ModeTrusted}).Action != permission.CheckConfirm {
		t.Fatal("QA write lost its confirmation policy")
	}
	if inspector.Inspect(ctx, `{"name":"capx_wxdesk_snapshot"}`, permission.PolicyContext{}).Action != permission.CheckPermit {
		t.Fatal("snapshot is not permitted as read-only")
	}
	done := make(chan error, 1)
	go func() {
		_, err := step.Call(ctx, raw, scope.Scope{})
		done <- err
	}()
	select {
	case pending := <-asked:
		if err := s.m.interceptor.Decide(pending, false); err != nil {
			t.Fatal(err)
		}
	case err := <-done:
		t.Fatalf("write returned before manual approval: %v", err)
	case <-ctx.Done():
		t.Fatal("no approval requested:", ctx.Err())
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "未获人工批准") {
		t.Fatalf("denied write result: %v", err)
	}
}

func TestCaptureWorkflowUsesCurrentTaskAndRefusesManagerEscapes(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL DSN required")
	}
	s, finding, do := trafficEvidenceServer(t)
	previous := s.m.TrafficEnabled()
	t.Cleanup(func() { s.m.SetTrafficEnabled(previous) })
	f, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	taskID := *f.TaskID
	// Real workers carry native RunInfo, independently of LLM recording.
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID, IntentID: 229})
	tools := map[string]tool.Tool{}
	for _, definition := range s.captureLinkageTools() {
		tools[definition.Spec().Name] = definition
	}
	call := func(ctx context.Context, name, args string) (string, error) {
		return tools[name].Call(ctx, args, scope.Scope{})
	}
	if _, err = call(context.Background(), "capture_prepare", "{\"platform\":\"browser\"}"); err == nil {
		t.Fatal("platform chat created a task capture")
	}
	body, err := call(ctx, "capture_prepare", "{\"platform\":\"browser\",\"device\":\"fixture\",\"task_id\":999999}")
	if err != nil {
		t.Fatal(err)
	}
	var b traffic.CaptureBinding
	if err = json.Unmarshal([]byte(body), &b); err != nil || b.TaskID != taskID || b.ID == "" {
		t.Fatal("model-supplied task ID affected capture ownership", err)
	}
	bindings, err := call(ctx, "capture_task_bindings", "{}")
	if err != nil || !strings.Contains(bindings, b.ID) {
		t.Fatalf("native worker could not read its capture channel: %s, %v", bindings, err)
	}
	again, err := call(ctx, "capture_prepare", "{\"platform\":\"browser\",\"device\":\"fixture\"}")
	if err != nil {
		t.Fatal(err)
	}
	var same traffic.CaptureBinding
	json.Unmarshal([]byte(again), &same)
	if same.ID != b.ID {
		t.Fatal("prepare was not idempotent")
	}
	args := fmt.Sprintf("{\"binding_id\":%q}", b.ID)
	other := agent.WithRunInfo(ctx, agent.RunInfo{TaskID: taskID + 100000})
	for _, name := range []string{"capture_task_exchange", "capture_task_hook", "capture_device_start", "capture_device_stop", "capture_device_step", "capture_stream_reassemble"} {
		if _, err = call(other, name, args); err == nil {
			t.Fatalf("%s escaped current task scope", name)
		}
	}
	if _, err = call(ctx, "capture_device_start", args); err != nil {
		t.Fatal("browser channel setup failed", err)
	}
	invalid := fmt.Sprintf("{\"binding_id\":%q,\"name\":\"capx_api\",\"args\":{},\"settle_ms\":0}", b.ID)
	if _, err = call(ctx, "capture_device_step", invalid); err == nil {
		t.Fatal("generic API executed through a device step")
	}
	if _, err = call(ctx, "capture_device_stop", args); err != nil {
		t.Fatal(err)
	}
	if _, err = call(ctx, "capture_prepare", "{\"platform\":\"browser\",\"device\":\"fixture\"}"); err != nil {
		t.Fatal("interrupted channel could not resume", err)
	}
	response := do("GET", "/api/capture/catalog", "")
	if response.Code != 200 {
		t.Fatal("native workbench catalog unavailable", response.Code)
	}
	var catalog []map[string]any
	json.Unmarshal(response.Body.Bytes(), &catalog)
	if len(catalog) < 100 {
		t.Fatal("native workbench lost capture capabilities")
	}
	for _, feature := range catalog {
		if feature["name"] == "capx_api" || feature["name"] == "capx_runtime_shutdown" {
			t.Fatal("runtime-manager escape advertised in workbench")
		}
	}
	for _, name := range []string{"capx_api", "capx_runtime_shutdown"} {
		denied := do("POST", "/api/capture/tools/run", fmt.Sprintf("{\"name\":%q,\"args\":{}}", name))
		if denied.Code != 403 {
			t.Fatal("runtime-manager escape accepted", name, denied.Code)
		}
	}
	runtime := do("GET", "/api/capture/runtime", "")
	if runtime.Code != 200 {
		t.Fatal("capture runtime diagnostics unavailable", runtime.Code)
	}
}

func TestWxQATaskConversationApprovalVisibleAndDecidable(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL DSN required")
	}
	s, finding, request := trafficEvidenceServer(t)
	f, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	id := *f.TaskID
	conv, err := s.m.pg.CreateConversation("pentest", "Local mini-program QA fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteConversation(conv.ID) })
	ctx, cancel := context.WithTimeout(intercept.WithConvID(t.Context(), conv.ID), 5*time.Second)
	defer cancel()
	finished := make(chan bool, 1)
	go func() {
		finished <- s.approveWXQAStep(ctx, id, json.RawMessage(`{"name":"capx_wxdesk_tap","task_id":1,"agent":"spoofed"}`))
	}()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	path := fmt.Sprintf("/api/intercept/task/%d?status=pending&decision_source=rule", id)
	for {
		resp := request("GET", path, "")
		var body struct{ Items []db.InterceptApprovalRow }
		if resp.Code != 200 || json.Unmarshal(resp.Body.Bytes(), &body) != nil {
			t.Fatalf("task approval listing: %d %s", resp.Code, resp.Body.String())
		}
		if len(body.Items) > 0 {
			row := body.Items[0]
			if row.TaskID == nil || *row.TaskID != fmt.Sprint(id) || row.ConversationID == nil || *row.ConversationID != conv.ID ||
				row.AgentName != "pentest" || row.ConvAgentKey != "pentest" || row.DecisionSource != "rule" || row.ToolName != "capture_device_step" {
				t.Fatalf("task approval metadata: %+v", row)
			}
			resp = request("POST", fmt.Sprintf("/api/intercept/pending/%d/decide", row.ID), `{"decision":"allowed"}`)
			if resp.Code != 200 || !<-finished {
				t.Fatalf("task approval decision: %d %s", resp.Code, resp.Body.String())
			}
			decided, err := s.m.pg.GetInterceptPending(row.ID)
			if err != nil || decided == nil || decided.DecisionSource != "manual" || decided.Status != "allowed" {
				t.Fatalf("human decision: %+v, %v", decided, err)
			}
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("task approval never became visible")
		case <-tick.C:
		}
	}
}
