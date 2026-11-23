package hook

import (
	"context"
	"strings"
	"xbai/llm"
)

// Compose combines multiple Hooks into one composite lifecycle handler so
// telemetry/evolution observers can attach alongside safety and audit hooks
// without replacing them.
func Compose(hooks ...*Hooks) *Hooks {
	list := make([]*Hooks, 0, len(hooks))
	for _, h := range hooks {
		if h != nil {
			list = append(list, h)
		}
	}
	if len(list) == 0 {
		return nil
	}
	if len(list) == 1 {
		return list[0]
	}

	out := &Hooks{}
	hasBeforeModel := false
	hasAfterModel := false
	hasBeforeTool := false
	hasAfterTool := false
	hasSessionStart := false
	hasSessionEnd := false
	hasSubagentStart := false
	hasSubagentEnd := false
	hasStop := false
	hasUserPrompt := false
	hasToolFailure := false
	for _, h := range list {
		hasBeforeModel = hasBeforeModel || h.BeforeModel != nil
		hasAfterModel = hasAfterModel || h.AfterModel != nil
		hasBeforeTool = hasBeforeTool || h.BeforeToolCall != nil
		hasAfterTool = hasAfterTool || h.AfterToolCall != nil
		hasSessionStart = hasSessionStart || h.SessionStart != nil
		hasSessionEnd = hasSessionEnd || h.SessionEnd != nil
		hasSubagentStart = hasSubagentStart || h.SubagentStart != nil
		hasSubagentEnd = hasSubagentEnd || h.SubagentEnd != nil
		hasStop = hasStop || h.Stop != nil
		hasUserPrompt = hasUserPrompt || h.UserPromptSubmit != nil
		hasToolFailure = hasToolFailure || h.ToolFailure != nil
	}

	if hasBeforeModel {
		out.BeforeModel = func(ctx context.Context, step int) {
			for _, h := range list {
				if h.BeforeModel != nil {
					h.BeforeModel(ctx, step)
				}
			}
		}
	}
	if hasAfterModel {
		out.AfterModel = func(ctx context.Context, step int, turn *llm.Turn, err error) {
			for _, h := range list {
				if h.AfterModel != nil {
					h.AfterModel(ctx, step, turn, err)
				}
			}
		}
	}
	if hasBeforeTool {
		out.BeforeToolCall = func(ctx context.Context, call llm.ToolCall) (bool, string) {
			for _, h := range list {
				if h.BeforeToolCall != nil {
					if blocked, reason := h.BeforeToolCall(ctx, call); blocked {
						return true, reason
					}
				}
			}
			return false, ""
		}
	}
	if hasAfterTool {
		out.AfterToolCall = func(ctx context.Context, call llm.ToolCall, result string) {
			for _, h := range list {
				if h.AfterToolCall != nil {
					h.AfterToolCall(ctx, call, result)
				}
			}
		}
	}
	if hasToolFailure {
		out.ToolFailure = func(ctx context.Context, call llm.ToolCall, result string) {
			for _, h := range list {
				if h.ToolFailure != nil {
					h.ToolFailure(ctx, call, result)
				}
			}
		}
	}
	if hasSessionStart {
		out.SessionStart = func(ctx context.Context, ev SessionEvent) {
			for _, h := range list {
				if h.SessionStart != nil {
					h.SessionStart(ctx, ev)
				}
			}
		}
	}
	if hasSessionEnd {
		out.SessionEnd = func(ctx context.Context, ev SessionEvent) {
			for _, h := range list {
				if h.SessionEnd != nil {
					h.SessionEnd(ctx, ev)
				}
			}
		}
	}
	if hasSubagentStart {
		out.SubagentStart = func(ctx context.Context, ev SessionEvent) {
			for _, h := range list {
				if h.SubagentStart != nil {
					h.SubagentStart(ctx, ev)
				}
			}
		}
	}
	if hasSubagentEnd {
		out.SubagentEnd = func(ctx context.Context, ev SessionEvent) {
			for _, h := range list {
				if h.SubagentEnd != nil {
					h.SubagentEnd(ctx, ev)
				}
			}
		}
	}
	if hasStop {
		out.Stop = func(ctx context.Context, req StopRequest) StopDecision {
			for _, h := range list {
				if h.Stop != nil {
					dec := h.Stop(ctx, req)
					if dec.Continue || dec.Err != nil || strings.TrimSpace(dec.Context) != "" {
						return dec
					}
				}
			}
			return StopDecision{}
		}
	}
	if hasUserPrompt {
		out.UserPromptSubmit = func(ctx context.Context, goal string) (string, error) {
			var parts []string
			for _, h := range list {
				if h.UserPromptSubmit != nil {
					extra, err := h.UserPromptSubmit(ctx, goal)
					if err != nil {
						return "", err
					}
					if trimmed := strings.TrimSpace(extra); trimmed != "" {
						parts = append(parts, trimmed)
					}
				}
			}
			return strings.Join(parts, "\n"), nil
		}
	}
	return out
}
