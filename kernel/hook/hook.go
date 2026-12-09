// Package hook defines the lifecycle shared by runtimes and host integrations.
package hook

import (
	"context"
	"strings"
	"xbai/llm"
)

type Hooks struct {
	BeforeModel          func(context.Context, int)
	RewriteModelMessages func(context.Context, int, []llm.ChatMessage) []llm.ChatMessage
	AfterModel           func(context.Context, int, *llm.Turn, error)
	BeforeToolCall       func(context.Context, llm.ToolCall) (bool, string)
	RewriteToolResult    func(context.Context, llm.ToolCall, string) string
	AfterToolCall        func(context.Context, llm.ToolCall, string)
	SessionStart         func(context.Context, SessionEvent)
	SessionEnd           func(context.Context, SessionEvent)
	SubagentStart        func(context.Context, SessionEvent)
	SubagentEnd          func(context.Context, SessionEvent)
	Stop                 func(context.Context, StopRequest) StopDecision
	BeforeSettle         func(context.Context, SettleRequest) SettleDecision
	UserPromptSubmit     func(context.Context, string) (string, error)
	ToolFailure          func(context.Context, llm.ToolCall, string)
}

type SessionEvent struct {
	SessionID string
	ParentID  string
	Name      string
	Goal      string
	Error     string
}
type StopRequest struct {
	SessionID string
	Final     string
	Messages  []llm.ChatMessage
}
type StopDecision struct {
	Continue bool
	Context  string
	Err      error
}

// SettleRequest is delivered to BeforeSettle hooks right before the runner
// accepts a final answer or enters settlement wrap-up, enabling unified
// evidence/verification gating.
type SettleRequest struct {
	SessionID string
	Final     string
	Messages  []llm.ChatMessage
	StepNo    int
	ToolCalls int
	VetoCount int
	Settling  bool
}

// SettleDecision controls whether a run may finish cleanly or must execute
// another corrective turn with InjectPrompt.
type SettleDecision struct {
	Continue     bool
	InjectPrompt string
	Reason       string
	Err          error
}

func (h *Hooks) RunSessionStart(ctx context.Context, ev SessionEvent) {
	if h != nil && h.SessionStart != nil {
		h.SessionStart(ctx, ev)
	}
}
func (h *Hooks) RunSessionEnd(ctx context.Context, ev SessionEvent) {
	if h != nil && h.SessionEnd != nil {
		h.SessionEnd(ctx, ev)
	}
}
func (h *Hooks) RunSubagentStart(ctx context.Context, ev SessionEvent) {
	if h != nil && h.SubagentStart != nil {
		h.SubagentStart(ctx, ev)
	}
}
func (h *Hooks) RunSubagentEnd(ctx context.Context, ev SessionEvent) {
	if h != nil && h.SubagentEnd != nil {
		h.SubagentEnd(ctx, ev)
	}
}
func (h *Hooks) RunStop(ctx context.Context, req StopRequest) StopDecision {
	if h != nil && h.Stop != nil {
		return h.Stop(ctx, req)
	}
	return StopDecision{}
}
func (h *Hooks) RunBeforeSettle(ctx context.Context, req SettleRequest) SettleDecision {
	if h != nil && h.BeforeSettle != nil {
		return h.BeforeSettle(ctx, req)
	}
	return SettleDecision{}
}

func (h *Hooks) RunBeforeModel(ctx context.Context, step int) {
	if h != nil && h.BeforeModel != nil {
		h.BeforeModel(ctx, step)
	}
}
func (h *Hooks) RunRewriteModelMessages(ctx context.Context, step int, messages []llm.ChatMessage) []llm.ChatMessage {
	if h != nil && h.RewriteModelMessages != nil {
		if rewritten := h.RewriteModelMessages(ctx, step, llm.CloneMessages(messages)); len(rewritten) > 0 {
			return rewritten
		}
	}
	return messages
}
func (h *Hooks) RunAfterModel(ctx context.Context, step int, turn *llm.Turn, err error) {
	if h != nil && h.AfterModel != nil {
		h.AfterModel(ctx, step, turn, err)
	}
}
func (h *Hooks) RunBeforeTool(ctx context.Context, call llm.ToolCall) (bool, string) {
	if h != nil && h.BeforeToolCall != nil {
		return h.BeforeToolCall(ctx, call)
	}
	return false, ""
}
func (h *Hooks) RunRewriteToolResult(ctx context.Context, call llm.ToolCall, result string) string {
	if h != nil && h.RewriteToolResult != nil {
		return h.RewriteToolResult(ctx, call, result)
	}
	return result
}
func (h *Hooks) RunAfterTool(ctx context.Context, call llm.ToolCall, result string) {
	if h != nil && h.AfterToolCall != nil {
		h.AfterToolCall(ctx, call, result)
	}
	if h != nil && h.ToolFailure != nil && strings.HasPrefix(strings.TrimSpace(result), "error:") {
		h.ToolFailure(ctx, call, result)
	}
}

func (h *Hooks) RunUserPromptSubmit(ctx context.Context, goal string) (string, error) {
	if h != nil && h.UserPromptSubmit != nil {
		return h.UserPromptSubmit(ctx, goal)
	}
	return "", nil
}
