package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/agent"
	"lansu/traffic"
	"os"
	"strings"
	"testing"
	"xbai/scope"
	"xbai/tool"
)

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
