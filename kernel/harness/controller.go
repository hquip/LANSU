package harness

import (
	"context"
	"fmt"
	"xbai/hook"
	"xbai/llm"
	"xbai/permission"
)

func SnapshotRead(ctx context.Context, read func() error) error {
	_, shared := executionContext(ctx)
	gate := shared.contextGate(ctx)
	gate.RLock()
	defer gate.RUnlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	return read()
}

// ControllerWrite serializes synthetic merge approval with ordinary tool
// policy and applies the same hooks and planning boundary to the actual write.
func ControllerWrite(ctx context.Context, hooks *hook.Hooks, planning *permission.Planning, approver permission.Approver, before func(context.Context, string, string) (context.Context, error), call llm.ToolCall, run func() (string, error)) (string, error) {
	return ControllerOperation(ctx, hooks, planning, approver, before, call, permission.Effects{permission.EffectWrite}, run)
}
func ControllerOperation(ctx context.Context, hooks *hook.Hooks, planning *permission.Planning, approver permission.Approver, before func(context.Context, string, string) (context.Context, error), call llm.ToolCall, effects permission.Effects, run func() (string, error)) (string, error) {
	_, shared := executionContext(ctx)
	shared.policy.Lock()
	shared.hooks.Lock()
	block, reason := hooks.RunBeforeTool(ctx, call)
	shared.hooks.Unlock()
	if block {
		shared.policy.Unlock()
		return "", fmt.Errorf("controller operation blocked: %s", reason)
	}
	if e := planning.Check(effects, false); e != nil {
		shared.policy.Unlock()
		return "", e
	}
	// Release shared.policy before invoking hooks or interactive approval so
	// concurrent tool evaluations are never blocked waiting on approval I/O.
	shared.policy.Unlock()
	if before != nil {
		if _, e := before(ctx, call.Name, call.Arguments); e != nil {
			return "", e
		}
	}
	if approver == nil {
		approver = permission.DefaultApprover()
	}
	decision, e := approver.Approve(ctx, permission.ApprovalRequest{Tool: call.Name, Args: call.Arguments, Effects: effects, Risk: permission.RiskMedium})
	if e != nil {
		return "", e
	}
	if !decision.Allowed {
		return "", permission.ErrDenied
	}
	if decision.Arguments != nil && *decision.Arguments != call.Arguments {
		return "", fmt.Errorf("merge plan changed during approval; inspect and approve a fresh diff")
	}
	gate := shared.contextGate(ctx)
	gate.Lock()
	defer gate.Unlock()
	if e := ctx.Err(); e != nil {
		return "", e
	}
	if e := planning.Check(effects, false); e != nil {
		return "", e
	}
	out, e := run()
	shared.hooks.Lock()
	hooks.RunAfterTool(ctx, call, out)
	shared.hooks.Unlock()
	return out, e
}
