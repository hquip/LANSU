package report

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentloop "xbai/harness"
	policy "xbai/permission"
	models "xbai/scope"
)

func TestSecurityReportToolsAppendReadAndFinalize(t *testing.T) {
	root := t.TempDir()
	reg := agentloop.NewRegistry()
	RegisterTools(reg, root, "thread-1", AssessmentBlackBox, true)
	for _, name := range []string{"security_finding_add", "security_report_read", "security_report_finalize"} {
		if _, ok := reg.Get(name); !ok {
			t.Fatalf("missing tool %q", name)
		}
	}
	add, _ := reg.Get("security_finding_add")
	if effects := add.(interface{ Effects() policy.Effects }).Effects(); !effects.Contains(policy.EffectWrite) {
		t.Fatalf("add effects=%v", effects)
	}
	finding := baseFinding()
	finding.Evidence.IDs = []string{"response:e2", "request:e1", "request:e1"}
	body, _ := json.Marshal(map[string]any{"finding": finding})
	if _, err := add.Call(context.Background(), string(body), models.Scope{}); err != nil {
		t.Fatalf("add finding: %v", err)
	}
	read, _ := reg.Get("security_report_read")
	output, err := read.Call(context.Background(), `{}`, models.Scope{})
	if err != nil {
		t.Fatalf("read findings: %v", err)
	}
	if !strings.Contains(output, `"count":1`) || !strings.Contains(output, "request:e1") {
		t.Fatalf("unexpected read output: %s", output)
	}
	finalize, _ := reg.Get("security_report_finalize")
	output, err = finalize.Call(context.Background(), `{"report_id":"run-1","title":"Authorized test","target":"lab.example","summary":"done"}`, models.Scope{})
	if err != nil {
		t.Fatalf("finalize report: %v", err)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"json_path", "markdown_path"} {
		path, _ := result[key].(string)
		if _, err := os.Stat(filepath.FromSlash(path)); err != nil {
			t.Fatalf("%s missing: %v", key, err)
		}
	}
}

func TestSecurityFindingToolRejectsUnprovenConfirmedAndUnsafeThread(t *testing.T) {
	reg := agentloop.NewRegistry()
	RegisterTools(reg, t.TempDir(), "", "", false)
	add, _ := reg.Get("security_finding_add")
	finding := baseFinding()
	finding.Evidence = Evidence{}
	body, _ := json.Marshal(map[string]any{"thread_id": "thread-1", "finding": finding})
	if _, err := add.Call(context.Background(), string(body), models.Scope{}); err == nil {
		t.Fatal("confirmed finding without evidence was accepted")
	}
	finding = baseFinding()
	body, _ = json.Marshal(map[string]any{"thread_id": "../escape", "finding": finding})
	if _, err := add.Call(context.Background(), string(body), models.Scope{}); err == nil {
		t.Fatal("unsafe thread id was accepted")
	}
}

func TestSecurityToolsCannotCrossCurrentTaskBoundary(t *testing.T) {
	reg := agentloop.NewRegistry()
	RegisterTools(reg, t.TempDir(), "current-thread", "", false)
	read, _ := reg.Get("security_report_read")
	if _, err := read.Call(context.Background(), `{"thread_id":"other-thread"}`, models.Scope{}); err == nil || !strings.Contains(err.Error(), "current task") {
		t.Fatalf("cross-task report read was accepted: %v", err)
	}
}

func TestSecurityFindingToolEnforcesHostAssessmentType(t *testing.T) {
	reg := agentloop.NewRegistry()
	RegisterTools(reg, t.TempDir(), "code-audit", AssessmentWhiteBox, false)
	add, _ := reg.Get("security_finding_add")
	finding := baseFinding()
	body, _ := json.Marshal(map[string]any{"finding": finding})
	if _, err := add.Call(context.Background(), string(body), models.Scope{}); err == nil || !strings.Contains(err.Error(), "must be white_box") {
		t.Fatalf("black-box finding was accepted in code audit: %v", err)
	}
	finding.AssessmentType = ""
	body, _ = json.Marshal(map[string]any{"finding": finding})
	if _, err := add.Call(context.Background(), string(body), models.Scope{}); err == nil || !strings.Contains(err.Error(), "source") {
		t.Fatalf("white-box confirmed finding without trace was accepted: %v", err)
	}
}

func TestDraftRejectsSymlink(t *testing.T) {
	if os.Getenv("CI") == "windows" {
		t.Skip("symlink creation may require privileges")
	}
	root := t.TempDir()
	drafts := filepath.Join(root, "drafts")
	if err := os.MkdirAll(drafts, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(drafts, "thread-1.jsonl")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := appendDraft(root, "thread-1", baseFinding()); err == nil {
		t.Fatal("symlink draft was accepted")
	}
}
