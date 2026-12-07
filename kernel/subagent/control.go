package subagent

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
	"xbai/acceptance"
	"xbai/dispatch"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
	"xbai/transcript"
)

type ControlTool struct {
	// Trusted lifecycle reservations let hosts drain asynchronous child admission.
	AsyncStart func()
	AsyncEnd   func()
	Kind       string
	Spawn      func(context.Context, SubagentRequest) (string, error)
	MaxDepth   int
}

func (t *ControlTool) Active() bool         { return false }
func (t *ControlTool) DelegatesTools() bool { return true }
func (t *ControlTool) Effects() permission.Effects {
	if t.Kind == "subagent_status" || t.Kind == "subagent_wait" {
		return permission.Effects{permission.EffectRead}
	}
	return permission.Effects{permission.EffectWrite}
}
func (t *ControlTool) Spec() llm.ToolSpec {
	p := map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "goal": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"}, "role": map[string]any{"type": "string"}, "max_steps": map[string]any{"type": "integer"}, "acceptance": AcceptanceSchema(), "output_schema": map[string]any{"type": "object"}}}
	if t.Kind == "subagent_start" {
		p["required"] = []string{"goal"}
	} else if t.Kind != "subagent_status" {
		p["required"] = []string{"id"}
	}
	return llm.ToolSpec{Name: t.Kind, Description: "Start, inspect, wait for or cancel a child of the current agent. Started children must be awaited before finalizing. Cancellation does not roll back side effects.", Parameters: p}
}
func (t *ControlTool) Call(ctx context.Context, args string, sc scope.Scope) (string, error) {
	r := dispatch.FromContext(ctx)
	caller := dispatch.Current(ctx)
	if r == nil || caller == nil {
		return "", fmt.Errorf("agent runtime unavailable")
	}
	var in struct {
		ID           string          `json:"id"`
		Goal         string          `json:"goal"`
		Name         string          `json:"name"`
		Role         string          `json:"role"`
		MaxSteps     int             `json:"max_steps"`
		Acceptance   acceptance.Spec `json:"acceptance"`
		OutputSchema map[string]any  `json:"output_schema"`
	}
	if e := json.Unmarshal([]byte(args), &in); e != nil {
		return "", e
	}
	if t.Kind == "subagent_start" {
		depth := t.MaxDepth
		if depth <= 0 {
			depth = defaultSubagentMaxDepth
		}
		if subagentDepth(ctx) >= depth {
			return "", fmt.Errorf("subagent recursion limit reached")
		}
		if t.Spawn == nil || in.Goal == "" {
			return "", fmt.Errorf("spawn and goal are required")
		}
		if e := in.Acceptance.Validate(); e != nil {
			return "", e
		}
		id := transcript.NewID()
		done := make(chan error, 1)
		if t.AsyncStart != nil {
			t.AsyncStart()
		}
		r.Async(func() {
			if t.AsyncEnd != nil {
				defer t.AsyncEnd()
			}
			_, e := safeSpawn(t.Spawn, withSubagentDepth(ctx, subagentDepth(ctx)+1), SubagentRequest{ID: id, Name: in.Name, Role: in.Role, Goal: in.Goal, MaxSteps: in.MaxSteps, Scope: sc, Acceptance: in.Acceptance, OutputSchema: in.OutputSchema})
			done <- e
		})
		for {
			if _, e := r.Registry.Get(id); e == nil {
				b, _ := json.Marshal(map[string]any{"id": id, "state": "started"})
				return string(b), nil
			}
			select {
			case e := <-done:
				if e == nil {
					e = fmt.Errorf("spawner did not publish agent state")
				}
				return "", e
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	if in.ID != "" && in.ID != caller.ID && !r.Registry.Descendant(in.ID, caller.ID) {
		return "", fmt.Errorf("only the current agent and its descendants are visible")
	}
	switch t.Kind {
	case "subagent_status":
		if in.ID != "" {
			v, e := r.Registry.Get(in.ID)
			if e != nil {
				return "", e
			}
			b, e := json.Marshal(v)
			return string(b), e
		}
		rows, e := r.Registry.List(r.RootID())
		if e != nil {
			return "", e
		}
		var visible []dispatch.Record
		for _, v := range rows {
			if v.ID == caller.ID || r.Registry.Descendant(v.ID, caller.ID) {
				visible = append(visible, v)
			}
		}
		b, e := json.Marshal(map[string]any{"agents": visible, "resources": dispatch.Snapshot(ctx)})
		return string(b), e
	case "subagent_cancel":
		if in.ID == caller.ID {
			return "", fmt.Errorf("use parent or CLI cancellation for the current agent")
		}
		if e := r.Registry.Cancel(in.ID); e != nil {
			return "", e
		}
		return `{"cancel_requested":true}`, nil
	case "subagent_wait":
		if in.ID == caller.ID {
			return "", fmt.Errorf("cannot wait for self")
		}
		var record dispatch.Record
		err := dispatch.Suspend(ctx, func() error {
			for {
				v, e := r.Registry.Get(in.ID)
				if e != nil {
					return e
				}
				record = v
				if v.State != "queued" && v.State != "running" && v.State != "cancelling" {
					return nil
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(25 * time.Millisecond):
				}
			}
		})
		if err != nil {
			return "", err
		}
		b, e := json.Marshal(record)
		return string(b), e
	}
	return "", fmt.Errorf("unknown agent control operation")
}

func (t *ControlTool) ReadOnlyDelegation() bool {
	return t.Kind == "subagent_status" || t.Kind == "subagent_wait"
}
