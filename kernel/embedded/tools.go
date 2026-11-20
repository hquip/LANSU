package embedded

import (
	"context"
	agentloop "xbai/harness"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

// HostTool is scoped to one run. Only host-approved read tools belong here.
type HostTool struct {
	ConcurrencySafe   bool
	Name, Description string
	Write             bool
	Effects           []string
	Schema            map[string]any
	Call              func(context.Context, string) (string, error)
}
type hostTool struct{ HostTool }

func (t hostTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: t.Name, Description: t.Description, Parameters: t.Schema}
}
func (t hostTool) Active() bool                  { return false }
func (t hostTool) IsConcurrencySafe(string) bool { return t.HostTool.ConcurrencySafe }
func (t hostTool) Effects() policy.Effects {
	if len(t.HostTool.Effects) > 0 {
		effects := make(policy.Effects, len(t.HostTool.Effects))
		for i, effect := range t.HostTool.Effects {
			effects[i] = policy.Effect(effect)
		}
		return effects.Normalize()
	}
	if t.Write {
		return policy.Effects{policy.EffectWrite}
	}
	return policy.Effects{policy.EffectRead}
}
func (t hostTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
	return t.HostTool.Call(ctx, args)
}
func adaptTools(tools []HostTool) []agentloop.Tool {
	out := make([]agentloop.Tool, 0, len(tools))
	for _, t := range tools {
		out = append(out, hostTool{t})
	}
	return out
}
