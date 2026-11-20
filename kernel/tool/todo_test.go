package tool

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	models "xbai/scope"
)

func TestTodoStoreReplaceNormalizes(t *testing.T) {
	s := NewTodoStore()
	got := s.Replace([]TodoItem{
		{Content: "  build  ", Status: "running"},
		{Content: "", Status: "pending"}, // dropped: empty content
		{Content: "ship", Status: "done"},
	})
	if len(got) != 2 {
		t.Fatalf("want 2 items, got %d", len(got))
	}
	if got[0].Content != "build" || got[0].Status != "in_progress" {
		t.Fatalf("unexpected first item: %+v", got[0])
	}
	if got[1].Status != "completed" {
		t.Fatalf("want completed, got %s", got[1].Status)
	}
}

func TestTodoWriteToolCall(t *testing.T) {
	store := NewTodoStore()
	tool := NewTodoWriteTool(store)
	args, _ := json.Marshal(map[string]any{"items": []map[string]any{
		{"content": "step one", "status": "in_progress", "active_form": "Doing step one"},
		{"content": "step two", "status": "pending"},
	}})
	out, err := tool.Call(context.Background(), string(args), models.Scope{})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(out, "Doing step one") {
		t.Fatalf("active_form not rendered: %s", out)
	}
	if len(store.List()) != 2 {
		t.Fatalf("store not updated")
	}
}

func TestTodoReadToolCall(t *testing.T) {
	store := NewTodoStore()
	store.Replace([]TodoItem{{Content: "a", Status: "completed"}})
	out, err := NewTodoReadTool(store).Call(context.Background(), "{}", models.Scope{})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(out, "[x]") || !strings.Contains(out, "completed=1") {
		t.Fatalf("unexpected read output: %s", out)
	}
}
