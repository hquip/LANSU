package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

type QuestionOption struct {
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
}
type Question struct {
	Header      string           `json:"header,omitempty"`
	Text        string           `json:"question"`
	Options     []QuestionOption `json:"options,omitempty"`
	MultiSelect bool             `json:"multi_select,omitempty"`
}
type Answer struct {
	Selected []string `json:"selected,omitempty"`
	Text     string   `json:"text,omitempty"`
}
type AskUserFunc func(context.Context, Question) (Answer, error)
type AskUserTool struct{ Ask AskUserFunc }

func (*AskUserTool) Active() bool                { return false }
func (*AskUserTool) Effects() permission.Effects { return permission.Effects{permission.EffectRead} }
func (*AskUserTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "ask_user", Description: "Ask the user for missing task information or a decision, then continue. This does not grant execution permission or change scope.", Parameters: map[string]any{"type": "object", "required": []string{"questions"}, "properties": map[string]any{"questions": map[string]any{"type": "array", "items": map[string]any{"type": "object", "required": []string{"question"}, "properties": map[string]any{"header": map[string]any{"type": "string"}, "question": map[string]any{"type": "string"}, "multi_select": map[string]any{"type": "boolean"}, "options": map[string]any{"type": "array", "items": map[string]any{"type": "object", "required": []string{"label"}, "properties": map[string]any{"label": map[string]any{"type": "string"}, "description": map[string]any{"type": "string"}}}}}}}}}}
}
func (t *AskUserTool) Call(ctx context.Context, args string, _ scope.Scope) (string, error) {
	if t.Ask == nil {
		return "", fmt.Errorf("user question handler is unavailable")
	}
	var in struct {
		Questions []Question `json:"questions"`
	}
	decoder := json.NewDecoder(strings.NewReader(args))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&in); err != nil {
		return "", err
	}
	if len(in.Questions) < 1 || len(in.Questions) > 4 {
		return "", fmt.Errorf("provide 1 to 4 questions")
	}
	// Validate the whole set before presenting any question.
	for _, q := range in.Questions {
		if strings.TrimSpace(q.Text) == "" || len(q.Text) > 4000 || len(q.Header) > 100 || len(q.Options) > 5 || len(q.Options) == 1 {
			return "", fmt.Errorf("invalid question or options")
		}
		seen := map[string]bool{}
		for _, o := range q.Options {
			if strings.TrimSpace(o.Label) == "" || len(o.Label) > 200 || len(o.Description) > 1000 || seen[o.Label] {
				return "", fmt.Errorf("invalid or duplicate option")
			}
			seen[o.Label] = true
		}
	}
	answers := make([]Answer, 0, len(in.Questions))
	for _, q := range in.Questions {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		a, err := t.Ask(ctx, q)
		if err != nil {
			return "", err
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if len(a.Text) > 8000 || (!q.MultiSelect && len(a.Selected) > 1) {
			return "", fmt.Errorf("invalid answer")
		}
		valid := map[string]bool{}
		for _, o := range q.Options {
			valid[o.Label] = true
		}
		for _, label := range a.Selected {
			if !valid[label] {
				return "", fmt.Errorf("answer selected an unknown option")
			}
		}
		answers = append(answers, a)
	}
	b, err := json.Marshal(answers)
	return string(b), err
}
