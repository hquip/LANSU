package agentcore

import (
	"context"
	"strings"
	"testing"

	models "xbai/scope"
)

func TestContextFragmentsStoreAndResumeInjection(t *testing.T) {
	root := t.TempDir()
	store := NewContextFragmentStore(root)
	if _, err := store.Upsert(ContextFragmentRecord{
		ID:       "global-rule",
		Title:    "Global Rule",
		Scope:    "global",
		Kind:     "rule",
		Content:  "Always run focused tests after code edits.",
		Priority: 10,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("upsert global: %v", err)
	}
	if _, err := store.Upsert(ContextFragmentRecord{
		ID:       "thread-rule",
		Title:    "Thread Rule",
		Scope:    "thread",
		ThreadID: "thread-a",
		Content:  "This thread is working on browser evidence.",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("upsert thread: %v", err)
	}
	if _, err := store.Upsert(ContextFragmentRecord{
		ID:       "other-thread",
		Scope:    "thread",
		ThreadID: "thread-b",
		Content:  "Do not inject this into thread-a.",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("upsert other thread: %v", err)
	}

	rows, err := store.List("focused tests", "", "", true, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != "global-rule" {
		t.Fatalf("unexpected list rows: %#v", rows)
	}

	ctx := runtimeResumeContext(root, "thread-a")
	if !strings.Contains(ctx, "Always run focused tests") {
		t.Fatalf("resume context missing global fragment: %s", ctx)
	}
	if !strings.Contains(ctx, "browser evidence") {
		t.Fatalf("resume context missing thread fragment: %s", ctx)
	}
	if strings.Contains(ctx, "Do not inject") {
		t.Fatalf("resume context injected wrong thread fragment: %s", ctx)
	}

	if err := store.Remove("global-rule"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	rows, err = store.List("", "", "", false, 10)
	if err != nil {
		t.Fatalf("list after remove: %v", err)
	}
	for _, row := range rows {
		if row.ID == "global-rule" {
			t.Fatalf("removed fragment still present")
		}
	}
}

func TestStrictContextFragmentListCannotEnumerateOtherThreads(t *testing.T) {
	root := t.TempDir()
	store := NewContextFragmentStore(root)
	for _, record := range []ContextFragmentRecord{
		{ID: "global", Scope: "global", Content: "global-safe", Enabled: true},
		{ID: "current", Scope: "thread", ThreadID: "thread-a", Content: "current-safe", Enabled: true},
		{ID: "other", Scope: "thread", ThreadID: "thread-b", Content: "other-secret", Enabled: true},
	} {
		if _, err := store.Upsert(record); err != nil {
			t.Fatal(err)
		}
	}
	tool := &ContextFragmentListTool{runtimeTool{Root: root, CurrentThreadID: "thread-a", StrictThread: true}}
	out, err := tool.Call(context.Background(), `{}`, models.Scope{})
	if err != nil || !strings.Contains(out, "global-safe") || !strings.Contains(out, "current-safe") || strings.Contains(out, "other-secret") {
		t.Fatalf("strict fragment list crossed thread boundary: out=%s err=%v", out, err)
	}
	if _, err := tool.Call(context.Background(), `{"thread_id":"thread-b"}`, models.Scope{}); err == nil || !strings.Contains(err.Error(), "current task") {
		t.Fatalf("explicit cross-thread fragment list was accepted: %v", err)
	}
}
