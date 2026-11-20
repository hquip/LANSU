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

type PlanModeTool struct {
	Planning *permission.Planning
	Exit     bool
}

func (*PlanModeTool) Active() bool                { return false }
func (*PlanModeTool) Effects() permission.Effects { return permission.Effects{permission.EffectRead} }
func (t *PlanModeTool) Spec() llm.ToolSpec {
	name, description := "enter_plan_mode", "Enter passive read-only planning. Scope and authorization are unchanged."
	schema := map[string]any{"type": "object"}
	if t.Exit {
		name = "exit_plan_mode"
		description = "Present a concrete plan for explicit user approval before leaving read-only planning."
		schema["required"] = []string{"plan"}
		schema["properties"] = map[string]any{"plan": map[string]any{"type": "string"}}
	}
	return llm.ToolSpec{Name: name, Description: description, Parameters: schema}
}
func (t *PlanModeTool) Call(ctx context.Context, args string, _ scope.Scope) (string, error) {
	if t.Planning == nil {
		return "", fmt.Errorf("planning controller is not bound")
	}
	if !t.Exit {
		if err := t.Planning.Enter(); err != nil {
			return "", err
		}
		return "Planning mode entered: passive reads only.", nil
	}
	var in struct {
		Plan string `json:"plan"`
	}
	if err := json.Unmarshal([]byte(args), &in); err != nil {
		return "", err
	}
	if strings.TrimSpace(in.Plan) == "" || len(in.Plan) > 32000 {
		return "", fmt.Errorf("provide a bounded concrete execution plan")
	}
	if err := t.Planning.Exit(ctx, in.Plan); err != nil {
		return "", err
	}
	return "Plan explicitly approved. Existing scope, active authorization and tool approvals still apply.", nil
}
