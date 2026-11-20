package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

// TodoItem is a single tracked unit of work for a run. Status is one of
// pending, in_progress, or completed. ActiveForm is the present-continuous
// label shown while the item is in progress.
type TodoItem struct {
	Content    string `json:"content"`
	Status     string `json:"status"`
	ActiveForm string `json:"active_form,omitempty"`
}

// TodoStore is an in-memory, concurrency-safe task list scoped to one run. The
// list is replaced wholesale by todo_write, mirroring the semantics used by
// Claude Code and pi so the model always sends its full intended state.
type TodoStore struct {
	mu    sync.Mutex
	items []TodoItem
}

// NewTodoStore returns an empty task list.
func NewTodoStore() *TodoStore { return &TodoStore{} }

// Replace stores a normalized copy of items and returns the stored list.
func (s *TodoStore) Replace(items []TodoItem) []TodoItem {
	normalized := make([]TodoItem, 0, len(items))
	for _, it := range items {
		it.Content = strings.TrimSpace(it.Content)
		if it.Content == "" {
			continue
		}
		it.Status = normalizeTodoStatus(it.Status)
		it.ActiveForm = strings.TrimSpace(it.ActiveForm)
		normalized = append(normalized, it)
	}
	s.mu.Lock()
	s.items = normalized
	s.mu.Unlock()
	return s.List()
}

// List returns a defensive copy of the current items.
func (s *TodoStore) List() []TodoItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]TodoItem(nil), s.items...)
}

func normalizeTodoStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "in_progress", "in-progress", "running", "active":
		return "in_progress"
	case "completed", "complete", "done":
		return "completed"
	default:
		return "pending"
	}
}

func renderTodoList(items []TodoItem) string {
	if len(items) == 0 {
		return "todo list is empty"
	}
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Status]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "todo (%d): pending=%d in_progress=%d completed=%d\n",
		len(items), counts["pending"], counts["in_progress"], counts["completed"])
	mark := map[string]string{"pending": "[ ]", "in_progress": "[~]", "completed": "[x]"}
	for i, it := range items {
		label := it.Content
		if it.Status == "in_progress" && it.ActiveForm != "" {
			label = it.ActiveForm
		}
		fmt.Fprintf(&b, "%d. %s %s\n", i+1, mark[it.Status], label)
	}
	return strings.TrimRight(b.String(), "\n")
}

// TodoWriteTool replaces the entire task list in one call.
type TodoWriteTool struct{ Store *TodoStore }

// NewTodoWriteTool constructs the todo_write tool over the given store.
func NewTodoWriteTool(store *TodoStore) *TodoWriteTool { return &TodoWriteTool{Store: store} }

func (t *TodoWriteTool) Active() bool { return false }

// Effects marks todo bookkeeping as read-equivalent and local-only so it is
// never gated by task scope or approval; it has no external side effect.
func (t *TodoWriteTool) Effects() policy.Effects { return policy.Effects{policy.EffectRead} }

func (t *TodoWriteTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "todo_write",
		Description: "Replace the run's task list. Send the full intended list every time. Keep exactly one item in_progress while working on it.",
		Parameters: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"items": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type":                 "object",
						"additionalProperties": false,
						"properties": map[string]any{
							"content":     map[string]any{"type": "string"},
							"status":      map[string]any{"type": "string", "enum": []string{"pending", "in_progress", "completed"}},
							"active_form": map[string]any{"type": "string"},
						},
						"required": []string{"content", "status"},
					},
				},
			},
			"required": []string{"items"},
		},
	}
}

func (t *TodoWriteTool) Call(ctx context.Context, args string, scope models.Scope) (string, error) {
	if t.Store == nil {
		return "", fmt.Errorf("todo store is not configured")
	}
	var input struct {
		Items []TodoItem `json:"items"`
	}
	if err := json.Unmarshal([]byte(args), &input); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	return renderTodoList(t.Store.Replace(input.Items)), nil
}

// TodoReadTool returns the current task list.
type TodoReadTool struct{ Store *TodoStore }

// NewTodoReadTool constructs the todo_read tool over the given store.
func NewTodoReadTool(store *TodoStore) *TodoReadTool { return &TodoReadTool{Store: store} }

func (t *TodoReadTool) Active() bool            { return false }
func (t *TodoReadTool) Effects() policy.Effects { return policy.Effects{policy.EffectRead} }

func (t *TodoReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "todo_read",
		Description: "Return the current run task list with per-item status.",
		Parameters:  map[string]any{"type": "object", "properties": map[string]any{}},
	}
}

func (t *TodoReadTool) Call(ctx context.Context, args string, scope models.Scope) (string, error) {
	if t.Store == nil {
		return "", fmt.Errorf("todo store is not configured")
	}
	return renderTodoList(t.Store.List()), nil
}

// Render returns the todo list formatted for prompt injection, or "" when the
// list is empty.
func (s *TodoStore) Render() string {
	if s == nil {
		return ""
	}
	items := s.List()
	if len(items) == 0 {
		return ""
	}
	return renderTodoList(items)
}

// FindTodoStore returns the store shared by the registered todo tools, if any,
// so the runner can restate the plan in its task-state reminders.
func FindTodoStore(reg *Registry) *TodoStore {
	if reg == nil {
		return nil
	}
	for _, name := range []string{"todo_read", "todo_write"} {
		tool, ok := reg.Get(name)
		if !ok {
			continue
		}
		switch typed := tool.(type) {
		case *TodoReadTool:
			if typed.Store != nil {
				return typed.Store
			}
		case *TodoWriteTool:
			if typed.Store != nil {
				return typed.Store
			}
		}
	}
	return nil
}
