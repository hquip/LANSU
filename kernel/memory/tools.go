package memory

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	agentloop "xbai/harness"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

// Tools returns memory tools bound to a default project. A non-empty project
// prevents a model from accidentally querying another workspace.
func Tools(store *Store, project string) []agentloop.Tool {
	return []agentloop.Tool{
		&queryMemoryTool{store: store, project: strings.TrimSpace(project)},
		&saveMemoryTool{store: store, project: strings.TrimSpace(project)},
	}
}

func NewTools(store *Store, project string) []agentloop.Tool { return Tools(store, project) }

type queryMemoryTool struct {
	store   *Store
	project string
}

func (t *queryMemoryTool) Active() bool { return false }
func (t *queryMemoryTool) Effects() policy.Effects {
	return policy.Effects{policy.EffectRead}
}
func (t *queryMemoryTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "query_memory",
		Description: "Query project-scoped agent memory by keyword, category, or tags.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"keyword":  map[string]any{"type": "string"},
				"category": map[string]any{"type": "string"},
				"tags":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"project":  map[string]any{"type": "string", "description": "Optional only when this tool is not project-bound."},
				"limit":    map[string]any{"type": "integer"},
			},
		},
	}
}

func (t *queryMemoryTool) Call(_ context.Context, args string, _ models.Scope) (string, error) {
	var input struct {
		Keyword  string   `json:"keyword"`
		Category string   `json:"category"`
		Tags     []string `json:"tags"`
		Project  string   `json:"project"`
		Limit    int      `json:"limit"`
	}
	if strings.TrimSpace(args) != "" {
		if err := json.Unmarshal([]byte(args), &input); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
	}
	project, err := t.resolveProject(input.Project)
	if err != nil {
		return "", err
	}
	if t.store == nil {
		return "[]", nil
	}
	rows, err := t.store.QueryWithError(QueryOptions{
		Project: project, Category: input.Category, Keyword: input.Keyword,
		Tags: input.Tags, Limit: input.Limit, StrictProject: project != "",
	})
	if err != nil {
		return "", err
	}
	return marshalJSON(rows, 24000)
}

type saveMemoryTool struct {
	store   *Store
	project string
}

func (t *saveMemoryTool) Active() bool { return false }
func (t *saveMemoryTool) Effects() policy.Effects {
	return policy.Effects{policy.EffectWrite}
}
func (t *saveMemoryTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "save_memory",
		Description: "Save a concise reusable lesson to project-scoped agent memory.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"title":    map[string]any{"type": "string"},
				"content":  map[string]any{"type": "string"},
				"lesson":   map[string]any{"type": "string", "description": "Alias for content."},
				"category": map[string]any{"type": "string"},
				"tags":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"project":  map[string]any{"type": "string", "description": "Optional only when this tool is not project-bound."},
				"source":   map[string]any{"type": "string"},
				"trust":    map[string]any{"type": "number"},
			},
		},
	}
}

func (t *saveMemoryTool) Call(_ context.Context, args string, _ models.Scope) (string, error) {
	var input struct {
		Title    string   `json:"title"`
		Content  string   `json:"content"`
		Lesson   string   `json:"lesson"`
		Category string   `json:"category"`
		Tags     []string `json:"tags"`
		Project  string   `json:"project"`
		Source   string   `json:"source"`
		Trust    float64  `json:"trust"`
	}
	if err := json.Unmarshal([]byte(args), &input); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	project, err := t.resolveProject(input.Project)
	if err != nil {
		return "", err
	}
	content := strings.TrimSpace(input.Content)
	if content == "" {
		content = strings.TrimSpace(input.Lesson)
	}
	entry := Entry{
		Project: project, Category: input.Category, Title: input.Title,
		Content: content, Tags: input.Tags, Source: input.Source, Trust: input.Trust,
	}
	if t.store == nil {
		return "", fmt.Errorf("memory store unavailable")
	}
	if err := t.store.Append(entry); err != nil {
		return "", err
	}
	entry.normalize()
	return marshalJSON(map[string]any{"saved": true, "id": entry.ID, "project": entry.Project, "category": entry.Category}, 8000)
}

func (t *queryMemoryTool) resolveProject(requested string) (string, error) {
	return resolveToolProject(t.project, requested)
}

func (t *saveMemoryTool) resolveProject(requested string) (string, error) {
	return resolveToolProject(t.project, requested)
}

func resolveToolProject(bound, requested string) (string, error) {
	bound = strings.TrimSpace(bound)
	requested = strings.TrimSpace(requested)
	if bound != "" && requested != "" && bound != requested {
		return "", fmt.Errorf("tool is bound to project %q; cross-project access denied", bound)
	}
	if bound != "" {
		return bound, nil
	}
	return requested, nil
}

func marshalJSON(value any, max int) (string, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	if max > 0 && len(body) > max {
		return string(body[:max]) + "...[truncated]", nil
	}
	return string(body), nil
}
