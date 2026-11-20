package agentcore

import (
	"strings"
	"testing"
)

func TestPlanReadMissingStateReturnsEmptyPlan(t *testing.T) {
	root := t.TempDir()
	rec, err := NewPlanStore(root).Read("fresh-thread")
	if err != nil {
		t.Fatalf("missing plan should be an empty state: %v", err)
	}
	if rec.ThreadID != "fresh-thread" || rec.Items == nil || len(rec.Items) != 0 {
		t.Fatalf("unexpected empty plan: %#v", rec)
	}
}

func TestContextAutoCompactBuildsStateAndFileCache(t *testing.T) {
	root := t.TempDir()
	threadID := "thread-a"
	if _, err := NewPlanStore(root).Save(threadID, []PlanItem{
		{ID: "p1", Step: "补上下文压缩", Status: "in_progress", Note: "正在实现"},
	}); err != nil {
		t.Fatalf("save plan: %v", err)
	}
	store := NewEventStore(root)
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-1", Type: EventModelThought, StepNo: 1, Text: "Need better continuation state."}); err != nil {
		t.Fatalf("append thought: %v", err)
	}
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-2", Type: EventToolResult, StepNo: 2, Tool: "workspace_read_file", Files: []string{"agent/internal/xbai/context_store.go"}, Text: "read ok"}); err != nil {
		t.Fatalf("append read result: %v", err)
	}
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-3", Type: EventTaskError, StepNo: 3, Text: "compile failed"}); err != nil {
		t.Fatalf("append error: %v", err)
	}

	rec, err := NewContextStore(root).AutoCompact(threadID, 20)
	if err != nil {
		t.Fatalf("auto compact: %v", err)
	}
	if rec.State == nil {
		t.Fatalf("state missing: %#v", rec)
	}
	if rec.State.LastEventID != "ev-3" || rec.State.LastStepNo != 3 || rec.State.CompactedEvents != 3 {
		t.Fatalf("unexpected state: %#v", rec.State)
	}
	if rec.State.LastError != "compile failed" {
		t.Fatalf("last error missing: %#v", rec.State)
	}
	if len(rec.State.CurrentPlan) != 1 || rec.State.CurrentPlan[0].Status != "in_progress" {
		t.Fatalf("plan state missing: %#v", rec.State.CurrentPlan)
	}
	file := rec.FileCache["agent/internal/xbai/context_store.go"]
	if file.Path == "" || file.Source != "event" || file.LastSeenStep != 2 {
		t.Fatalf("file cache missing event summary: %#v", rec.FileCache)
	}

	ctx := runtimeResumeContext(root, threadID)
	for _, want := range []string{"Task continuation state", "last_error: compile failed", "plan [in_progress] 补上下文压缩", "source=event step=2"} {
		if !strings.Contains(ctx, want) {
			t.Fatalf("resume context missing %q:\n%s", want, ctx)
		}
	}
}

func TestContextAutoCompactCapturesCommandsIssuesAndNextActions(t *testing.T) {
	root := t.TempDir()
	threadID := "thread-cmd"
	if _, err := NewPlanStore(root).Save(threadID, []PlanItem{
		{ID: "p1", Step: "finish backend build", Status: "in_progress", Note: "rerun tests first"},
	}); err != nil {
		t.Fatalf("save plan: %v", err)
	}
	store := NewEventStore(root)
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-1", Type: EventToolCall, StepNo: 1, Tool: "workspace_run_command", Args: map[string]any{"command": "go test ./agent/internal/xbai", "working_dir": root}}); err != nil {
		t.Fatalf("append command: %v", err)
	}
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-2", Type: EventToolResult, StepNo: 2, Tool: "workspace_run_command", Text: `{"exit_code":1,"stderr":"compile failed"}`}); err != nil {
		t.Fatalf("append command result: %v", err)
	}
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-3", Type: EventTaskError, StepNo: 3, Text: "compile failed"}); err != nil {
		t.Fatalf("append error: %v", err)
	}

	rec, err := NewContextStore(root).AutoCompact(threadID, 20)
	if err != nil {
		t.Fatalf("auto compact: %v", err)
	}
	if len(rec.State.RecentCommands) != 1 || rec.State.RecentCommands[0].Command != "go test ./agent/internal/xbai" {
		t.Fatalf("recent commands missing: %#v", rec.State.RecentCommands)
	}
	if len(rec.State.Verifications) != 1 || rec.State.Verifications[0].Status != "failed" || rec.State.Verifications[0].Command != "go test ./agent/internal/xbai" {
		t.Fatalf("verification status missing: %#v", rec.State.Verifications)
	}
	if len(rec.State.ToolIssues) < 2 || !strings.Contains(rec.State.ToolIssues[0].Summary, "compile failed") {
		t.Fatalf("tool issues missing: %#v", rec.State.ToolIssues)
	}
	if len(rec.State.NextActions) == 0 || !strings.Contains(strings.Join(rec.State.NextActions, "\n"), "finish backend build") {
		t.Fatalf("next actions missing plan context: %#v", rec.State.NextActions)
	}

	ctx := runtimeResumeContext(root, threadID)
	for _, want := range []string{"command step=1 go test ./agent/internal/xbai", "verification step=2 [failed] go test ./agent/internal/xbai", "issue step=2 tool=workspace_run_command", "next:"} {
		if !strings.Contains(ctx, want) {
			t.Fatalf("resume context missing %q:\n%s", want, ctx)
		}
	}
}

func TestContextAutoCompactCapturesPassedVerification(t *testing.T) {
	root := t.TempDir()
	threadID := "thread-pass"
	store := NewEventStore(root)
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-1", Type: EventToolCall, StepNo: 1, Tool: "workspace_run_command", Args: map[string]any{"command": "go build -o x-bai/x-bai-server.exe ./x-bai/cmd/x-bai-server", "working_dir": root}}); err != nil {
		t.Fatalf("append command: %v", err)
	}
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-2", Type: EventToolResult, StepNo: 2, Tool: "workspace_run_command", Text: `{"exit_code":0,"stdout":"built ok"}`}); err != nil {
		t.Fatalf("append result: %v", err)
	}

	rec, err := NewContextStore(root).AutoCompact(threadID, 20)
	if err != nil {
		t.Fatalf("auto compact: %v", err)
	}
	if len(rec.State.Verifications) != 1 {
		t.Fatalf("expected one verification: %#v", rec.State.Verifications)
	}
	got := rec.State.Verifications[0]
	if got.Status != "passed" || got.Summary != "built ok" || !strings.Contains(got.Command, "go build") {
		t.Fatalf("unexpected verification: %#v", got)
	}
}

func TestContextAutoCompactCapturesShellSessionProbe(t *testing.T) {
	root := t.TempDir()
	threadID := "thread-probe"
	store := NewEventStore(root)
	if _, err := store.Append(Event{
		ThreadID: threadID,
		ID:       "ev-probe",
		Type:     EventToolResult,
		StepNo:   5,
		Tool:     "shell_session_probe",
		Args:     map[string]any{"id": "shell-1"},
		Text: `{
			"id": "shell-1",
			"status": {"id":"shell-1","command":"go run ./cmd/server","done":false},
			"ports_ready": true,
			"ports": [{"name":"api","host":"127.0.0.1","port":8080,"open":true}],
			"output": {"text":"server ready on :8080"}
		}`,
	}); err != nil {
		t.Fatalf("append probe: %v", err)
	}

	rec, err := NewContextStore(root).AutoCompact(threadID, 20)
	if err != nil {
		t.Fatalf("auto compact: %v", err)
	}
	if rec.State == nil || len(rec.State.ServiceProbes) != 1 {
		t.Fatalf("service probe state missing: %#v", rec.State)
	}
	probe := rec.State.ServiceProbes[0]
	if probe.SessionID != "shell-1" || probe.Command != "go run ./cmd/server" || probe.Done || !probe.PortsReady {
		t.Fatalf("unexpected service probe: %#v", probe)
	}
	if len(probe.Ports) != 1 || !strings.Contains(probe.Ports[0], "api=127.0.0.1:8080 open") {
		t.Fatalf("unexpected ports: %#v", probe.Ports)
	}
	if !strings.Contains(probe.Output, "server ready") {
		t.Fatalf("unexpected output: %#v", probe.Output)
	}
	if !strings.Contains(strings.Join(rec.State.NextActions, "\n"), "Reuse running service session shell-1") {
		t.Fatalf("expected reuse next action: %#v", rec.State.NextActions)
	}

	ctx := runtimeResumeContext(root, threadID)
	for _, want := range []string{"service_probe step=5 session=shell-1", "ports_ready=true", "api=127.0.0.1:8080 open", "server ready on :8080"} {
		if !strings.Contains(ctx, want) {
			t.Fatalf("resume context missing %q:\n%s", want, ctx)
		}
	}
}

func TestContextAutoCompactTracksReadEditedFilesAndVerificationGap(t *testing.T) {
	root := t.TempDir()
	threadID := "thread-files"
	store := NewEventStore(root)
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-1", Type: EventToolResult, StepNo: 1, Tool: "workspace_read_file", Files: []string{"main.go"}, Text: "read ok"}); err != nil {
		t.Fatalf("append read: %v", err)
	}
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-2", Type: EventToolCall, StepNo: 2, Tool: "workspace_run_command", Args: map[string]any{"command": "go test ./...", "working_dir": root}}); err != nil {
		t.Fatalf("append verify command: %v", err)
	}
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-3", Type: EventToolResult, StepNo: 3, Tool: "workspace_run_command", Text: `{"exit_code":0,"stdout":"ok"}`}); err != nil {
		t.Fatalf("append verify result: %v", err)
	}
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-4", Type: EventToolCall, StepNo: 4, Tool: "workspace_apply_patch", Args: map[string]any{"path": "main.go"}}); err != nil {
		t.Fatalf("append edit: %v", err)
	}

	rec, err := NewContextStore(root).AutoCompact(threadID, 20)
	if err != nil {
		t.Fatalf("auto compact: %v", err)
	}
	if len(rec.State.ReadFiles) != 1 || rec.State.ReadFiles[0] != "main.go" {
		t.Fatalf("read files missing: %#v", rec.State.ReadFiles)
	}
	if len(rec.State.EditedFiles) != 1 || rec.State.EditedFiles[0] != "main.go" {
		t.Fatalf("edited files missing: %#v", rec.State.EditedFiles)
	}
	if !rec.State.NeedsVerify || rec.State.LastEditStep != 4 || rec.State.LastVerifyStep != 3 {
		t.Fatalf("expected verification gap: %#v", rec.State)
	}
	ctx := runtimeResumeContext(root, threadID)
	for _, want := range []string{"read_files: main.go", "edited_files: main.go", "needs_verification: latest edit step 4"} {
		if !strings.Contains(ctx, want) {
			t.Fatalf("resume context missing %q:\n%s", want, ctx)
		}
	}
}

func TestContextAutoCompactSummarizesReadFileResults(t *testing.T) {
	root := t.TempDir()
	threadID := "thread-read-summary"
	store := NewEventStore(root)
	src := "package main\n\nfunc main() {\n\tprintln(\"ok\")\n}\n\ntype Runner struct{}\n"
	if _, err := store.Append(Event{ThreadID: threadID, ID: "ev-read", Type: EventToolResult, StepNo: 2, Tool: "workspace_read_file", Files: []string{"main.go"}, Text: src}); err != nil {
		t.Fatalf("append read: %v", err)
	}

	rec, err := NewContextStore(root).AutoCompact(threadID, 20)
	if err != nil {
		t.Fatalf("auto compact: %v", err)
	}
	file := rec.FileCache["main.go"]
	if file.Source != "read_file" || file.LastSeenStep != 2 {
		t.Fatalf("expected read_file cache metadata: %#v", file)
	}
	if !strings.Contains(file.Summary, "func main") || !strings.Contains(file.Summary, "type Runner") {
		t.Fatalf("expected declaration summary, got %q", file.Summary)
	}
	ctx := runtimeResumeContext(root, threadID)
	for _, want := range []string{"file main.go source=read_file step=2", "func main", "type Runner"} {
		if !strings.Contains(ctx, want) {
			t.Fatalf("resume context missing %q:\n%s", want, ctx)
		}
	}
}

func TestContextAutoCompactCapturesExternalAgentResults(t *testing.T) {
	root := t.TempDir()
	threadID := "thread-external"
	store := NewEventStore(root)
	if _, err := store.Append(Event{
		ThreadID: threadID,
		ID:       "ev-ext",
		Type:     EventToolResult,
		StepNo:   7,
		Tool:     "external_agent_protocol",
		Args:     map[string]any{"id": "scanner-a", "action": "result"},
		Text: `{
			"status": 200,
			"body": "{\"status\":\"completed\",\"summary\":\"scan found one issue\",\"findings\":[{\"title\":\"Reflected XSS\",\"severity\":\"high\"}],\"artifacts\":[{\"path\":\"reports/scan.json\",\"kind\":\"report\"}]}",
			"archived_result": true
		}`,
	}); err != nil {
		t.Fatalf("append external result: %v", err)
	}

	rec, err := NewContextStore(root).AutoCompact(threadID, 20)
	if err != nil {
		t.Fatalf("auto compact: %v", err)
	}
	if rec.State == nil || len(rec.State.ExternalAgents) != 1 {
		t.Fatalf("external agent state missing: %#v", rec.State)
	}
	ext := rec.State.ExternalAgents[0]
	if ext.ID != "scanner-a" || ext.Action != "result" || ext.Status != "completed" || ext.FindingCount != 1 || ext.ArtifactCount != 1 || !ext.ArchivedResult {
		t.Fatalf("unexpected external agent summary: %#v", ext)
	}
	if !strings.Contains(strings.Join(rec.State.NextActions, "\n"), "external Agent result") {
		t.Fatalf("expected next action to mention external result: %#v", rec.State.NextActions)
	}
	ctx := runtimeResumeContext(root, threadID)
	for _, want := range []string{"external_agent step=7 id=scanner-a action=result status=completed artifacts=1 findings=1", "scan found one issue"} {
		if !strings.Contains(ctx, want) {
			t.Fatalf("resume context missing %q:\n%s", want, ctx)
		}
	}
}
