package agentcore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	models "xbai/scope"
)

func TestForkThreadTruncatesEventsAndGraphAtEvent(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	thread := &ThreadRecord{
		ID:        "source",
		Title:     "source thread",
		Goal:      "test fork",
		Status:    "running",
		CreatedAt: now,
		UpdatedAt: now,
		Messages: []Message{
			{Role: "user", Content: "start", EventID: "e1", CreatedAt: now},
			{Role: "assistant", Content: "future", EventID: "e2", CreatedAt: now},
		},
	}
	if err := NewThreadStore(root).writeThread(thread); err != nil {
		t.Fatalf("write source thread: %v", err)
	}
	store := NewEventStore(root)
	if _, err := store.Append(Event{ID: "e1", ThreadID: "source", Type: EventToolResult, Tool: "http_request", Text: "HTTP 200 https://example.test/a?id=1", StepNo: 1, Files: []string{"before.txt"}}); err != nil {
		t.Fatalf("append e1: %v", err)
	}
	if _, err := store.Append(Event{ID: "e2", ThreadID: "source", Type: EventToolResult, Tool: "http_request", Text: "HTTP 500 https://example.test/future?secret=1", StepNo: 2, Files: []string{"future.txt"}}); err != nil {
		t.Fatalf("append e2: %v", err)
	}
	graph := &GraphRecord{
		ThreadID: "source",
		Nodes: []GraphNode{
			{ID: "thread:source", Type: "thread", Label: "source"},
			{ID: "event:e1", Type: "tool.result", Label: "e1"},
			{ID: "request:e1", Type: "request", Label: "before"},
			{ID: "event:e2", Type: "tool.result", Label: "e2"},
			{ID: "request:e2", Type: "request", Label: "future"},
		},
		Edges: []GraphEdge{
			{From: "thread:source", To: "event:e1", Label: "contains"},
			{From: "event:e1", To: "request:e1", Label: "evidence"},
			{From: "thread:source", To: "event:e2", Label: "contains"},
			{From: "event:e2", To: "request:e2", Label: "evidence"},
		},
		UpdatedAt: now,
	}
	if err := NewGraphStore(root).write(graph); err != nil {
		t.Fatalf("write graph: %v", err)
	}
	if err := NewRolloutStore(root).Save("source", "task-a", []Event{
		{ID: "e1", ThreadID: "source", Type: EventToolCall, Tool: "http_request", Text: "before", StepNo: 1},
		{ID: "e2", ThreadID: "source", Type: EventToolCall, Tool: "http_request", Text: "future", StepNo: 2},
	}); err != nil {
		t.Fatalf("write rollout: %v", err)
	}
	if err := NewDebugStore(root).write(&DebugContext{
		ThreadID: "source",
		TaskID:   "task-a",
		Goal:     "test fork",
		Scope:    models.Scope{},
		ModelCalls: []DebugModelCall{
			{StepNo: 1, Content: "before"},
			{StepNo: 2, Content: "future"},
		},
		ToolTrace: []DebugOutput{
			{Type: string(EventToolResult), StepNo: 1, Tool: "http_request", Text: "before"},
			{Type: string(EventToolResult), StepNo: 2, Tool: "http_request", Text: "future"},
		},
		Evidence: []string{"before.txt", "future.txt"},
	}); err != nil {
		t.Fatalf("write debug: %v", err)
	}

	fork, err := ForkThread(root, "source", "forked", "e1", "forked thread")
	if err != nil {
		t.Fatalf("fork: %v", err)
	}
	if fork.ParentID != "source" || fork.ForkedFromEventID != "e1" {
		t.Fatalf("fork metadata wrong: %#v", fork)
	}
	if len(fork.Messages) != 2 || fork.Messages[0].EventID != "e1" || fork.Messages[1].Role != "system" {
		t.Fatalf("messages not truncated with fork marker: %#v", fork.Messages)
	}
	events, err := NewEventStore(root).List("forked", 10)
	if err != nil {
		t.Fatalf("list fork events: %v", err)
	}
	if len(events) != 1 || events[0].ID != "e1" {
		t.Fatalf("fork events should preserve only e1, got %#v", events)
	}
	forkGraph, err := NewGraphStore(root).Read("forked")
	if err != nil {
		t.Fatalf("read fork graph: %v", err)
	}
	nodes := map[string]bool{}
	for _, n := range forkGraph.Nodes {
		nodes[n.ID] = true
	}
	for _, want := range []string{"thread:forked", "event:e1", "request:e1"} {
		if !nodes[want] {
			t.Fatalf("missing fork graph node %s in %#v", want, forkGraph.Nodes)
		}
	}
	for _, forbidden := range []string{"thread:source", "event:e2", "request:e2"} {
		if nodes[forbidden] {
			t.Fatalf("future/source node %s leaked into fork graph: %#v", forbidden, forkGraph.Nodes)
		}
	}
	rollout, err := NewRolloutStore(root).Read("forked")
	if err != nil {
		t.Fatalf("read fork rollout: %v", err)
	}
	if rollout.ThreadID != "forked" || rollout.TaskID != "task-a" {
		t.Fatalf("fork rollout metadata wrong: %#v", rollout)
	}
	if len(rollout.Events) != 1 || rollout.Events[0].ID != "e1" || rollout.Events[0].ThreadID != "forked" {
		t.Fatalf("fork rollout should preserve only e1 under fork id, got %#v", rollout.Events)
	}
	debug, err := NewDebugStore(root).Read("forked")
	if err != nil {
		t.Fatalf("read fork debug: %v", err)
	}
	if debug.ThreadID != "forked" || len(debug.ModelCalls) != 1 || debug.ModelCalls[0].Content != "before" {
		t.Fatalf("fork debug model calls should be truncated, got %#v", debug)
	}
	if len(debug.ToolTrace) != 1 || debug.ToolTrace[0].Text != "before" {
		t.Fatalf("fork debug tool trace should be truncated, got %#v", debug.ToolTrace)
	}
	if len(debug.Evidence) != 1 || debug.Evidence[0] != "before.txt" {
		t.Fatalf("fork debug evidence should keep copied event files only, got %#v", debug.Evidence)
	}
}

func TestThreadHandoffCanStartExternalAgentTask(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	thread := &ThreadRecord{
		ID:        "thread-a",
		Title:     "thread a",
		Goal:      "handoff goal",
		Status:    "running",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := NewThreadStore(root).writeThread(thread); err != nil {
		t.Fatalf("write thread: %v", err)
	}

	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/start_task" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"queued","task_id":"ext-1","message":"accepted"}`))
	}))
	defer srv.Close()

	if _, err := NewExternalSessionStore(root).Upsert(ExternalSession{ID: "scanner", Endpoint: srv.URL, Status: "registered"}); err != nil {
		t.Fatalf("upsert external session: %v", err)
	}
	tool := &ThreadHandoffTool{runtimeTool: runtimeTool{Root: root, CurrentThreadID: "thread-a"}}
	out, err := tool.Call(context.Background(), `{"external_id":"scanner","note":"send to scanner","start_task":true,"task":{"kind":"scan"}}`, models.Scope{ActiveAllowed: true, AllowedDomains: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("handoff start: %v", err)
	}
	if !strings.Contains(out, `"task_id": "ext-1"`) {
		t.Fatalf("handoff output missing task id: %s", out)
	}
	task, _ := got["task"].(map[string]any)
	if task["thread_id"] != "thread-a" || task["kind"] != "scan" {
		t.Fatalf("unexpected handed off task: %#v", got)
	}
	sess, err := NewExternalSessionStore(root).Read("scanner")
	if err != nil {
		t.Fatalf("read external session: %v", err)
	}
	if sess.Status != "queued" {
		t.Fatalf("expected queued external status, got %q", sess.Status)
	}
	found := false
	for _, ev := range sess.Events {
		if ev.Type == "handoff_start_task" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("missing handoff_start_task event: %#v", sess.Events)
	}
}

func TestCompareThreadsShowsBranchDeltas(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	ts := NewThreadStore(root)
	if err := ts.writeThread(&ThreadRecord{ID: "left", Status: "running", CreatedAt: now, UpdatedAt: now, Messages: []Message{{Role: "user", Content: "left"}}}); err != nil {
		t.Fatalf("write left: %v", err)
	}
	if err := ts.writeThread(&ThreadRecord{ID: "right", Status: "running", CreatedAt: now, UpdatedAt: now, Messages: []Message{{Role: "user", Content: "right"}, {Role: "assistant", Content: "progress"}}}); err != nil {
		t.Fatalf("write right: %v", err)
	}
	evs := NewEventStore(root)
	if _, err := evs.Append(Event{ThreadID: "left", Type: EventToolResult, Tool: "http_request", StepNo: 1, Text: "left request"}); err != nil {
		t.Fatalf("left event: %v", err)
	}
	if _, err := evs.Append(Event{ThreadID: "right", Type: EventToolResult, Tool: "http_request", StepNo: 1, Text: "right request"}); err != nil {
		t.Fatalf("right event 1: %v", err)
	}
	if _, err := evs.Append(Event{ThreadID: "right", Type: EventToolResult, Tool: "agent_browser_action", StepNo: 2, Text: "right browser"}); err != nil {
		t.Fatalf("right event 2: %v", err)
	}
	if err := NewGraphStore(root).write(&GraphRecord{ThreadID: "left", Nodes: []GraphNode{{ID: "thread:left", Type: "thread", Label: "left"}}}); err != nil {
		t.Fatalf("left graph: %v", err)
	}
	if err := NewGraphStore(root).write(&GraphRecord{ThreadID: "right", Nodes: []GraphNode{
		{ID: "thread:right", Type: "thread", Label: "right"},
		{ID: "feature:right", Type: "feature", Label: "feature"},
		{ID: "request:right", Type: "request", Label: "request"},
	}}); err != nil {
		t.Fatalf("right graph: %v", err)
	}

	out, err := CompareThreads(root, "left", "right")
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	diff, ok := out["diff"].(map[string]any)
	if !ok {
		t.Fatalf("diff missing: %#v", out)
	}
	if diff["event_delta"] != 1 || diff["message_delta"] != 1 || diff["graph_node_delta"] != 2 {
		t.Fatalf("unexpected structural deltas: %#v", diff)
	}
	toolDelta, ok := diff["tool_delta"].(map[string]int)
	if !ok || toolDelta["agent_browser_action"] != 1 {
		t.Fatalf("tool delta missing browser action: %#v", diff["tool_delta"])
	}
	typeDelta, ok := diff["graph_type_delta"].(map[string]int)
	if !ok || typeDelta["feature"] != 1 || typeDelta["request"] != 1 {
		t.Fatalf("graph type delta missing evidence nodes: %#v", diff["graph_type_delta"])
	}
	if rec := diff["recommendation"]; rec == "" {
		t.Fatalf("recommendation missing: %#v", diff)
	}
	right, ok := out["right"].(map[string]any)
	if !ok {
		t.Fatalf("right summary missing: %#v", out)
	}
	latest, ok := right["latest_events"].([]map[string]any)
	if !ok || len(latest) != 2 {
		t.Fatalf("latest event summaries missing: %#v", right["latest_events"])
	}
}
