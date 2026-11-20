package agentcore

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	agentloop "xbai/harness"
	models "xbai/scope"
)

func TestCapabilityStatusToolRegisteredAndReportsCoreMatrix(t *testing.T) {
	root := t.TempDir()
	reg := agentloop.NewRegistry()
	RegisterRuntimeTools(reg, root, "thread-a")
	if _, ok := reg.Get("xbai_capability_status"); !ok {
		t.Fatalf("xbai_capability_status not registered; names=%#v", reg.Names())
	}

	tool := &CapabilityStatusTool{runtimeTool: runtimeTool{Root: root, CurrentThreadID: "thread-a"}}
	out, err := tool.Call(context.Background(), `{"include_tools":true}`, models.Scope{})
	if err != nil {
		t.Fatalf("capability status: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	summary, ok := got["summary"].(map[string]any)
	if !ok {
		t.Fatalf("summary missing: %#v", got)
	}
	if int(summary["implemented"].(float64)) < 7 || int(summary["partial"].(float64)) < 1 {
		t.Fatalf("unexpected summary counts: %#v", summary)
	}
	groups, ok := got["groups"].([]any)
	if !ok || len(groups) == 0 {
		t.Fatalf("groups missing: %#v", got["groups"])
	}
	var sawEvidence, sawReview, sawStreaming, sawMCP bool
	for _, raw := range groups {
		group, _ := raw.(map[string]any)
		switch group["id"] {
		case "command_sessions":
			tools, _ := group["tools"].([]any)
			found := false
			for _, tool := range tools {
				if tool == "shell_session_probe" {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("command_sessions missing shell_session_probe: %#v", group)
			}
		case "evidence_chain":
			sawEvidence = true
			tools, _ := group["tools"].([]any)
			if len(tools) == 0 {
				t.Fatalf("expected evidence tools in %#v", group)
			}
		case "self_review":
			sawReview = true
			if group["status"] != "implemented" {
				t.Fatalf("expected self-review implemented status, got %#v", group)
			}
		case "model_streaming":
			sawStreaming = true
		case "mcp_transport":
			sawMCP = true
			if group["status"] != "partial" {
				t.Fatalf("expected MCP partial status, got %#v", group)
			}
		}
	}
	if !sawEvidence || !sawReview || !sawStreaming || !sawMCP {
		t.Fatalf("expected evidence/review/streaming/MCP groups in %#v", groups)
	}
	remaining, ok := got["remaining"].([]any)
	if !ok || len(remaining) == 0 {
		t.Fatalf("expected remaining gaps: %#v", got["remaining"])
	}
}

func TestCapabilityStatusCanHideToolNames(t *testing.T) {
	tool := &CapabilityStatusTool{}
	out, err := tool.Call(context.Background(), `{"include_tools":false}`, models.Scope{})
	if err != nil {
		t.Fatalf("capability status: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	groups, ok := got["groups"].([]any)
	if !ok || len(groups) == 0 {
		t.Fatalf("groups missing: %#v", got["groups"])
	}
	first, _ := groups[0].(map[string]any)
	if _, exists := first["tools"]; exists {
		t.Fatalf("tools should be omitted when include_tools=false: %#v", first)
	}
}

func TestCapabilityStatusReportsCurrentTaskAuthorization(t *testing.T) {
	for _, active := range []bool{false, true} {
		scope := models.Scope{ActiveAllowed: active, AllowedURLs: []string{"https://fixture.test/api/"}, ExcludedTargets: []string{"https://fixture.test/api/private"}}
		out, err := (&CapabilityStatusTool{}).Call(context.Background(), `{}`, scope)
		if err != nil {
			t.Fatal(err)
		}
		var report struct {
			TaskScope models.Scope `json:"task_scope"`
		}
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatal(err)
		}
		if report.TaskScope.ActiveAllowed != active || len(report.TaskScope.AllowedURLs) != 1 || report.TaskScope.AllowedURLs[0] != scope.AllowedURLs[0] || len(report.TaskScope.ExcludedTargets) != 1 || report.TaskScope.ExcludedTargets[0] != scope.ExcludedTargets[0] {
			t.Fatalf("capability matrix misreported current authorization: %+v", report.TaskScope)
		}
	}
}

func TestCapabilityReportNamesOnlyImplementedMemoryTools(t *testing.T) {
	report := xbaiCapabilityReport(true)
	body, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, want := range []string{"query_memory", "save_memory"} {
		if !strings.Contains(text, want) {
			t.Fatalf("capability report omitted %s: %s", want, text)
		}
	}
	if strings.Contains(text, "agent_memory_") {
		t.Fatalf("capability report advertises nonexistent legacy memory tools: %s", text)
	}
}
