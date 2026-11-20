package skill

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

// Tools returns the model-facing skill discovery tools.
func Tools(reg *Registry) []agentloop.Tool {
	return []agentloop.Tool{&listSkillsTool{registry: reg}, &loadSkillTool{registry: reg}}
}

// NewTools is an explicit alias useful to callers that prefer constructor
// naming. It returns the same list as Tools.
func NewTools(reg *Registry) []agentloop.Tool { return Tools(reg) }

type listSkillsTool struct{ registry *Registry }

func (t *listSkillsTool) Active() bool { return false }
func (t *listSkillsTool) Effects() policy.Effects {
	return policy.Effects{policy.EffectRead}
}
func (t *listSkillsTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "list_skills",
		Description: "List local skills available to this agent. Filter by keyword or tags before loading a skill body.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{"type": "string"},
				"tags":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"limit": map[string]any{"type": "integer"},
			},
		},
	}
}

func (t *listSkillsTool) Call(_ context.Context, args string, _ models.Scope) (string, error) {
	var input struct {
		Query string   `json:"query"`
		Tags  []string `json:"tags"`
		Limit int      `json:"limit"`
	}
	if strings.TrimSpace(args) != "" {
		if err := json.Unmarshal([]byte(args), &input); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
	}
	if t.registry == nil {
		return jsonTool([]Skill{}, 12000)
	}
	rows := t.registry.SearchWithOptions(SearchOptions{Query: input.Query, Tags: input.Tags, Limit: input.Limit})
	return jsonTool(rows, 24000)
}

type loadSkillTool struct{ registry *Registry }

// The runtime pins only successfully loaded procedures from this trusted tool
// contract; arbitrary network/tool output cannot promote itself to instructions.
func (t *loadSkillTool) StandingInstruction(args, body string) (string, string) {
	var in struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if json.Unmarshal([]byte(args), &in) != nil {
		return "", ""
	}
	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = strings.TrimSpace(in.Name)
	}
	return id, body
}

func (t *loadSkillTool) Active() bool { return false }
func (t *loadSkillTool) Effects() policy.Effects {
	return policy.Effects{policy.EffectRead}
}
func (t *loadSkillTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "load_skill",
		Description: "Load the full Markdown body of an indexed local skill by id, name, or relative path.",
		Parameters: map[string]any{
			"type":       "object",
			"properties": map[string]any{"id": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"}},
		},
	}
}

func (t *loadSkillTool) Call(_ context.Context, args string, _ models.Scope) (string, error) {
	var input struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(args), &input); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	identifier := strings.TrimSpace(input.ID)
	if identifier == "" {
		identifier = strings.TrimSpace(input.Name)
	}
	if identifier == "" {
		return "", fmt.Errorf("id or name is required")
	}
	if t.registry == nil {
		return "", fmt.Errorf("skill registry unavailable")
	}
	body, err := t.registry.LoadBody(identifier)
	if err != nil {
		return "", err
	}
	return body, nil
}

func jsonTool(value any, max int) (string, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	if max > 0 && len(body) > max {
		return string(body[:max]) + "...[truncated]", nil
	}
	return string(body), nil
}
