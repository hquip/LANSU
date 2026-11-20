package skill

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"xbai/llm"
	"xbai/permission"
	"xbai/tool"
)

func (r *Registry) SelectDirectories(names []string) *Registry {
	allowed := map[string]bool{}
	for _, name := range names {
		allowed[name] = true
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	selected := &Registry{roots: append([]string(nil), r.roots...), maxBodyBytes: r.maxBodyBytes}
	for _, s := range r.all {
		if allowed[filepath.Base(filepath.Dir(s.Path))] {
			selected.all = append(selected.all, s)
		}
	}
	return selected
}
func (r *Registry) Lookup(name string) (Skill, bool) {
	if r == nil {
		return Skill{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	selected, err := findSkill(r.all, name)
	return selected, err == nil
}
func MCPNames(s Skill) []string {
	value := s.Meta["mcps"]
	if values, ok := value.([]string); ok {
		return append([]string(nil), values...)
	}
	out := []string{}
	if values, ok := value.([]any); ok {
		for _, value := range values {
			if name, ok := value.(string); ok {
				out = append(out, name)
			}
		}
	}
	return out
}
func InvocationTool(registry *Registry, loaded func(Skill) string) tool.Tool {
	return tool.Define(tool.Definition{Name: "Skill", Description: "Load a permitted local skill and follow its instructions for the current task. Skills do not expand scope or bypass approvals.", Schema: map[string]any{"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}, "args": map[string]any{"type": "string"}, "reference": map[string]any{"type": "string", "description": "Optional local Markdown reference within this permitted skill"}, "offset": map[string]any{"type": "integer", "minimum": 0}, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 32768}}, "required": []string{"name"}}, ReadOnly: func(json.RawMessage) bool { return true }, Inspect: func(context.Context, json.RawMessage, permission.PolicyContext) permission.CheckResult {
		return permission.Permit()
	}, Execute: func(ctx context.Context, args json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
		var request struct {
			Name, Skill, Args, Reference string
			Offset, Limit                int
		}
		if err := json.Unmarshal(args, &request); err != nil {
			return tool.Errorf("invalid skill request"), nil
		}
		selected, ok := registry.Lookup(firstSkillName(request.Name, request.Skill))
		if !ok {
			return tool.Errorf("unknown or inaccessible skill"), nil
		}
		body, err := registry.LoadBody(selected.ID)
		if err != nil {
			return tool.Result{}, err
		}
		if request.Reference != "" {
			reference, err := registry.loadReference(selected, request.Reference, request.Offset, request.Limit)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			body += "\n\n" + reference
		}
		extra := ""
		if loaded != nil {
			extra = loaded(selected)
		}
		message := llm.SkillInvocationMessage(selected.Name, fmt.Sprintf("[skill %s]\nSkill base directory: %s\nReference paths are relative to this directory; task outputs remain in the task workspace.\n%s\n%s\n%s", selected.Name, filepath.Dir(selected.Path), body, strings.TrimSpace(request.Args), extra))
		result := tool.Text("Loaded skill " + selected.Name)
		result.Messages = []llm.ChatMessage{message}
		return result, nil
	}})
}

func firstSkillName(name, fallback string) string {
	if name != "" {
		return name
	}
	return fallback
}
