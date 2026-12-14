package server

import (
	"context"
	"encoding/json"
	"log"

	nativeModel "xbai/llm"
	nativePolicy "xbai/permission"
	nativeScope "xbai/scope"
	actool "xbai/tool"

	"lansu/agent"
	"lansu/db"
)

type toolUsageRecorder interface {
	InsertToolUsage(*db.ToolUsage) error
}

type toolAgentKey struct{}

// meteredTool records one row immediately before a catalog tool is invoked. It
// embeds the resolved tool so schema overrides, defaults and permission behavior
// remain unchanged.
type meteredTool struct {
	actool.Tool
	recorder toolUsageRecorder
	toolKey  string
	agentKey string
	ri       agent.RunInfo
}

func (m *meteredTool) Unwrap() actool.Tool { return m.Tool }

func meterTool(t actool.Tool, recorder toolUsageRecorder, toolKey, agentKey string, ri agent.RunInfo) actool.Tool {
	if recorder == nil {
		return t
	}
	return &meteredTool{Tool: t, recorder: recorder, toolKey: toolKey, agentKey: agentKey, ri: ri}
}

func (m *meteredTool) ExecuteApplication(ctx context.Context, input json.RawMessage, tc *actool.ExecutionContext) (actool.Result, error) {
	if err := m.recorder.InsertToolUsage(&db.ToolUsage{
		ToolKey:       m.toolKey,
		AgentKey:      m.agentKey,
		TaskID:        m.ri.TaskID,
		ExplorationID: m.ri.ExplorationID,
		IntentID:      m.ri.IntentID,
		SessionID:     m.ri.SessionID,
	}); err != nil {
		log.Printf("[toolusage] insert %s: %v", m.toolKey, err)
	}
	return actool.CallResult(context.WithValue(ctx, toolAgentKey{}, m.agentKey), m.Tool, input, tc)
}
func (m *meteredTool) Call(ctx context.Context, args string, sc nativeScope.Scope) (string, error) {
	return actool.ExecuteHandler(ctx, args, sc, m.ExecuteApplication)
}
func (t *meteredTool) Spec() nativeModel.ToolSpec { spec := t.Tool.Spec(); return spec }
func (t *meteredTool) ResolveSpec(ctx context.Context) (nativeModel.ToolSpec, error) {
	return actool.ResolveSpec(ctx, t.Tool)
}
func (t *meteredTool) PrepareArguments(args string) (string, error) {
	return actool.PrepareArguments(t.Tool, args)
}
func (t *meteredTool) PreflightArguments(args string) (string, error) {
	if preflight, ok := t.Tool.(interface{ PreflightArguments(string) (string, error) }); ok {
		return preflight.PreflightArguments(args)
	}
	return args, nil
}
func (t *meteredTool) AcceptsRawInput() bool { return actool.AcceptsRawInput(t.Tool) }
func (t *meteredTool) EffectsFor(args string) nativePolicy.Effects {
	return actool.ToolEffects(t.Tool, args)
}
func (t *meteredTool) IsConcurrencySafe(args string) bool {
	return actool.ConcurrencySafe(t.Tool, args)
}
func (t *meteredTool) Inspect(ctx context.Context, args string, pc nativePolicy.PolicyContext) nativePolicy.CheckResult {
	return actool.Inspect(ctx, t.Tool, args, pc)
}
