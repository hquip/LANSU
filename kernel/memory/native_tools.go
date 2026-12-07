package memory

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"xbai/permission"
	"xbai/tool"
)

// NativeToolOptions configures native xbai/tool.Tool adapters backed by Store.
// By default only read-only query_memory is exposed so live execution agents
// cannot mutate active memory directly.
type NativeToolOptions struct {
	Project            string
	CoerceBoundProject bool
	IncludeGlobal      bool
	AllowPropose       bool
	AllowDirectSave    bool
	AllowFeedback      bool
	QueryStatuses      []string
	DefaultSource      string
	OnQueryIDs         func([]string)
	SanitizeEntry      func(*Entry) error
}

// NativeTools builds xbai/tool.Tool instances compatible with xbai/session.
func NativeTools(store *Store, opts NativeToolOptions) []tool.Tool {
	boundProject := strings.TrimSpace(opts.Project)
	coerceBound := opts.CoerceBoundProject
	defaultSource := strings.TrimSpace(opts.DefaultSource)
	if defaultSource == "" {
		defaultSource = "agent"
	}
	queryStatuses := append([]string(nil), opts.QueryStatuses...)
	var out []tool.Tool

	queryProps := map[string]any{
		"keyword":  map[string]any{"type": "string"},
		"category": map[string]any{"type": "string"},
		"tags":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": 50},
	}
	if boundProject == "" {
		queryProps["project"] = map[string]any{"type": "string", "description": "Optional only when this tool is not project-bound."}
	}

	out = append(out, tool.Define(tool.Definition{
		Name:        "query_memory",
		Description: "Query reusable lessons from agent memory by keyword, category, or tags.",
		Schema: map[string]any{
			"type":       "object",
			"properties": queryProps,
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Inspect: func(context.Context, json.RawMessage, permission.PolicyContext) permission.CheckResult {
			return permission.Permit()
		},
		Execute: func(_ context.Context, args json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			var input struct {
				Keyword  string   `json:"keyword"`
				Category string   `json:"category"`
				Tags     []string `json:"tags"`
				Project  string   `json:"project"`
				Limit    int      `json:"limit"`
			}
			if len(strings.TrimSpace(string(args))) > 0 {
				if err := json.Unmarshal(args, &input); err != nil {
					return tool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
				}
			}
			if coerceBound && boundProject != "" && strings.TrimSpace(input.Project) != "" && strings.TrimSpace(input.Project) != boundProject {
				input.Project = boundProject
			}
			project, err := resolveToolProject(boundProject, input.Project)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			if store == nil {
				return tool.Text("[]"), nil
			}
			rows, err := store.QueryWithError(QueryOptions{
				Project:       project,
				Category:      input.Category,
				Keyword:       input.Keyword,
				Tags:          input.Tags,
				Statuses:      queryStatuses,
				Limit:         input.Limit,
				IncludeGlobal: opts.IncludeGlobal,
				StrictProject: project != "",
			})
			if err != nil {
				return tool.Result{}, err
			}
			if opts.OnQueryIDs != nil && len(rows) > 0 {
				ids := make([]string, 0, len(rows))
				for _, row := range rows {
					if row.ID != "" {
						ids = append(ids, row.ID)
					}
				}
				if len(ids) > 0 {
					opts.OnQueryIDs(ids)
				}
			}
			body, err := marshalJSON(rows, 24000)
			if err != nil {
				return tool.Result{}, err
			}
			return tool.Text(body), nil
		},
	}))

	if opts.AllowPropose {
		out = append(out, buildWriteTool(store, boundProject, coerceBound, defaultSource, "propose_memory",
			"Propose a concise reusable lesson as a draft candidate awaiting verification/promotion.",
			StatusDraft, opts.SanitizeEntry,
		))
	}
	if opts.AllowDirectSave {
		out = append(out, buildWriteTool(store, boundProject, coerceBound, defaultSource, "save_memory",
			"Save a verified reusable lesson directly as active memory.",
			StatusActive, opts.SanitizeEntry,
		))
	}
	if opts.AllowFeedback {
		fbProps := map[string]any{
			"ids":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"outcome":     map[string]any{"type": "string", "enum": []string{"success", "failure", "neutral"}},
			"trust_delta": map[string]any{"type": "number"},
			"tags":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		}
		if boundProject == "" {
			fbProps["project"] = map[string]any{"type": "string", "description": "Optional only when this tool is not project-bound."}
		}
		out = append(out, tool.Define(tool.Definition{
			Name:        "feedback_memory",
			Description: "Record outcome feedback (success, failure, or neutral) for memory entries consulted during a run.",
			Schema: map[string]any{
				"type":       "object",
				"required":   []string{"ids", "outcome"},
				"properties": fbProps,
			},
			ReadOnly: func(json.RawMessage) bool { return false },
			Execute: func(_ context.Context, args json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
				var input struct {
					IDs        []string `json:"ids"`
					Outcome    string   `json:"outcome"`
					TrustDelta float64  `json:"trust_delta"`
					Tags       []string `json:"tags"`
					Project    string   `json:"project"`
				}
				if err := json.Unmarshal(args, &input); err != nil {
					return tool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
				}
				if coerceBound && boundProject != "" && strings.TrimSpace(input.Project) != "" && strings.TrimSpace(input.Project) != boundProject {
					input.Project = boundProject
				}
				project, err := resolveToolProject(boundProject, input.Project)
				if err != nil {
					return tool.Errorf(err.Error()), nil
				}
				if store == nil {
					return tool.Errorf("memory store unavailable"), nil
				}
				stats, err := store.FeedbackWithOptions(FeedbackOptions{
					IDs:        input.IDs,
					Project:    project,
					Outcome:    input.Outcome,
					TrustDelta: input.TrustDelta,
					Tags:       input.Tags,
				})
				if err != nil {
					return tool.Result{}, err
				}
				body, err := marshalJSON(stats, 8000)
				if err != nil {
					return tool.Result{}, err
				}
				return tool.Text(body), nil
			},
		}))
	}

	return out
}

func buildWriteTool(store *Store, boundProject string, coerceBound bool, defaultSource, name, description, status string, sanitize func(*Entry) error) tool.Tool {
	props := map[string]any{
		"title":    map[string]any{"type": "string"},
		"content":  map[string]any{"type": "string"},
		"lesson":   map[string]any{"type": "string", "description": "Alias for content."},
		"category": map[string]any{"type": "string"},
		"tags":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"source":   map[string]any{"type": "string"},
		"trust":    map[string]any{"type": "number"},
	}
	if boundProject == "" {
		props["project"] = map[string]any{"type": "string", "description": "Optional only when this tool is not project-bound."}
	}
	return tool.Define(tool.Definition{
		Name:        name,
		Description: description,
		Schema: map[string]any{
			"type":       "object",
			"properties": props,
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Execute: func(_ context.Context, args json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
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
			if err := json.Unmarshal(args, &input); err != nil {
				return tool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			if coerceBound && boundProject != "" && strings.TrimSpace(input.Project) != "" && strings.TrimSpace(input.Project) != boundProject {
				input.Tags = append(input.Tags, "scope:"+strings.TrimSpace(input.Project))
				input.Project = boundProject
			}
			project, err := resolveToolProject(boundProject, input.Project)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			if store == nil {
				return tool.Errorf("memory store unavailable"), nil
			}
			content := strings.TrimSpace(input.Content)
			if content == "" {
				content = strings.TrimSpace(input.Lesson)
			}
			source := strings.TrimSpace(input.Source)
			if source == "" {
				source = defaultSource
			}
			entry := Entry{
				Project:  project,
				Category: input.Category,
				Status:   status,
				Title:    input.Title,
				Content:  content,
				Tags:     input.Tags,
				Source:   source,
				Trust:    input.Trust,
			}
			if sanitize != nil {
				if err := sanitize(&entry); err != nil {
					return tool.Errorf(err.Error()), nil
				}
			}
			entry.normalize()
			added, err := store.AppendUnique(entry)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			body, err := marshalJSON(map[string]any{
				"saved":    added,
				"deduped":  !added,
				"id":       entry.ID,
				"status":   entry.Status,
				"project":  entry.Project,
				"category": entry.Category,
			}, 8000)
			if err != nil {
				return tool.Result{}, err
			}
			return tool.Text(body), nil
		},
	})
}
