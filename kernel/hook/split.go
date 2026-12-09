package hook

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"xbai/llm"
)

// Capability declares one explicit mutating or gating privilege an Interceptor
// is allowed to exercise. Interceptors fail closed if they attach a callback
// without declaring the matching capability.
type Capability string

const (
	CapPromptMutate      Capability = "prompt_mutate"
	CapContextRewrite    Capability = "context_rewrite"
	CapToolGate          Capability = "tool_gate"
	CapToolRewrite       Capability = "tool_rewrite"
	CapToolResultRewrite Capability = "tool_result_rewrite"
	CapStopGate          Capability = "stop_gate"
	CapSettleGate        Capability = "settle_gate"
)

// Observer is a strictly read-only lifecycle extension. Every callback returns
// no control values, receives defensive copies of mutable structs/slices, and
// runs inside panic isolation so an observer can never block, mutate, or crash
// a session run.
type Observer struct {
	Name             string
	BeforeModel      func(context.Context, int)
	AfterModel       func(context.Context, int, *llm.Turn, error)
	BeforeToolCall   func(context.Context, llm.ToolCall)
	AfterToolCall    func(context.Context, llm.ToolCall, string)
	ToolFailure      func(context.Context, llm.ToolCall, string)
	SessionStart     func(context.Context, SessionEvent)
	SessionEnd       func(context.Context, SessionEvent)
	SubagentStart    func(context.Context, SessionEvent)
	SubagentEnd      func(context.Context, SessionEvent)
	Stop             func(context.Context, StopRequest)
	UserPromptSubmit func(context.Context, string)
}

// ToolDecision is returned by a writable Interceptor.BeforeToolCall hook.
type ToolDecision struct {
	Block       bool
	Reason      string
	RewriteArgs string
}

// Interceptor is a capability-gated writable lifecycle extension that may
// rewrite prompts, mutate model context messages, gate/rewrite tool calls,
// trim/rewrite tool results, or require additional turns on stop / settle.
type Interceptor struct {
	Name                 string
	Capabilities         []Capability
	UserPromptSubmit     func(context.Context, string) (string, error)
	RewriteModelMessages func(context.Context, int, []llm.ChatMessage) []llm.ChatMessage
	BeforeToolCall       func(context.Context, llm.ToolCall) ToolDecision
	RewriteToolResult    func(context.Context, llm.ToolCall, string) string
	Stop                 func(context.Context, StopRequest) StopDecision
	BeforeSettle         func(context.Context, SettleRequest) SettleDecision
}

// ExtensionSummary describes one registered read-only or writable extension.
type ExtensionSummary struct {
	Name         string       `json:"name"`
	Kind         string       `json:"kind"` // "observer" | "interceptor"
	Capabilities []Capability `json:"capabilities,omitempty"`
}

// ExtensionRegistry separates read-only Observers from capability-gated
// writable Interceptors and compiles both into a single standard *Hooks.
type ExtensionRegistry struct {
	mu           sync.RWMutex
	observers    []Observer
	interceptors []Interceptor
	onPanic      func(extensionName, hookPoint string, recovered any)
}

// NewExtensionRegistry creates an empty split-hook registry.
func NewExtensionRegistry() *ExtensionRegistry {
	return &ExtensionRegistry{}
}

// OnPanic registers an optional callback notified when an observer panic is isolated.
func (r *ExtensionRegistry) OnPanic(fn func(extensionName, hookPoint string, recovered any)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.onPanic = fn
	r.mu.Unlock()
}

// AddObserver registers a read-only lifecycle observer.
func (r *ExtensionRegistry) AddObserver(obs Observer) error {
	if r == nil {
		return errors.New("extension registry is nil")
	}
	if strings.TrimSpace(obs.Name) == "" {
		obs.Name = fmt.Sprintf("observer-%d", len(r.observers)+1)
	}
	r.mu.Lock()
	r.observers = append(r.observers, obs)
	r.mu.Unlock()
	return nil
}

// AddInterceptor registers a writable interceptor after verifying that every
// attached callback has a matching declared capability (fail-closed).
func (r *ExtensionRegistry) AddInterceptor(ic Interceptor) error {
	if r == nil {
		return errors.New("extension registry is nil")
	}
	caps := make(map[Capability]struct{}, len(ic.Capabilities))
	for _, c := range ic.Capabilities {
		switch c {
		case CapPromptMutate, CapContextRewrite, CapToolGate, CapToolRewrite, CapToolResultRewrite, CapStopGate, CapSettleGate:
			caps[c] = struct{}{}
		default:
			return fmt.Errorf("interceptor %q declares unknown capability %q", ic.Name, c)
		}
	}
	if ic.UserPromptSubmit != nil {
		if _, ok := caps[CapPromptMutate]; !ok {
			return fmt.Errorf("interceptor %q attaches UserPromptSubmit without %q capability", ic.Name, CapPromptMutate)
		}
	}
	if ic.RewriteModelMessages != nil {
		if _, ok := caps[CapContextRewrite]; !ok {
			return fmt.Errorf("interceptor %q attaches RewriteModelMessages without %q capability", ic.Name, CapContextRewrite)
		}
	}
	if ic.BeforeToolCall != nil {
		_, canGate := caps[CapToolGate]
		_, canRewrite := caps[CapToolRewrite]
		if !canGate && !canRewrite {
			return fmt.Errorf("interceptor %q attaches BeforeToolCall without %q or %q capability", ic.Name, CapToolGate, CapToolRewrite)
		}
	}
	if ic.RewriteToolResult != nil {
		if _, ok := caps[CapToolResultRewrite]; !ok {
			return fmt.Errorf("interceptor %q attaches RewriteToolResult without %q capability", ic.Name, CapToolResultRewrite)
		}
	}
	if ic.Stop != nil {
		if _, ok := caps[CapStopGate]; !ok {
			return fmt.Errorf("interceptor %q attaches Stop without %q capability", ic.Name, CapStopGate)
		}
	}
	if ic.BeforeSettle != nil {
		if _, ok := caps[CapSettleGate]; !ok {
			return fmt.Errorf("interceptor %q attaches BeforeSettle without %q capability", ic.Name, CapSettleGate)
		}
	}
	if strings.TrimSpace(ic.Name) == "" {
		ic.Name = fmt.Sprintf("interceptor-%d", len(r.interceptors)+1)
	}
	ic.Capabilities = append([]Capability(nil), ic.Capabilities...)
	r.mu.Lock()
	r.interceptors = append(r.interceptors, ic)
	r.mu.Unlock()
	return nil
}

// Summary returns metadata for all registered observers and interceptors.
func (r *ExtensionRegistry) Summary() []ExtensionSummary {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ExtensionSummary, 0, len(r.observers)+len(r.interceptors))
	for _, o := range r.observers {
		out = append(out, ExtensionSummary{Name: o.Name, Kind: "observer"})
	}
	for _, ic := range r.interceptors {
		out = append(out, ExtensionSummary{
			Name:         ic.Name,
			Kind:         "interceptor",
			Capabilities: append([]Capability(nil), ic.Capabilities...),
		})
	}
	return out
}

// BuildHooks compiles registered read-only observers and writable interceptors
// into a single *Hooks compatible with harness.Runner and session.Options.
func (r *ExtensionRegistry) BuildHooks() *Hooks {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	observers := append([]Observer(nil), r.observers...)
	interceptors := append([]Interceptor(nil), r.interceptors...)
	onPanic := r.onPanic
	r.mu.RUnlock()

	if len(observers) == 0 && len(interceptors) == 0 {
		return nil
	}

	safeRun := func(name, point string, fn func()) {
		defer func() {
			if rec := recover(); rec != nil && onPanic != nil {
				onPanic(name, point, rec)
			}
		}()
		fn()
	}

	hasCap := func(ic Interceptor, cap Capability) bool {
		for _, c := range ic.Capabilities {
			if c == cap {
				return true
			}
		}
		return false
	}

	return &Hooks{
		BeforeModel: func(ctx context.Context, step int) {
			for _, o := range observers {
				if o.BeforeModel != nil {
					obs := o
					safeRun(obs.Name, "BeforeModel", func() { obs.BeforeModel(ctx, step) })
				}
			}
		},
		RewriteModelMessages: func(ctx context.Context, step int, messages []llm.ChatMessage) []llm.ChatMessage {
			cur := llm.CloneMessages(messages)
			for _, ic := range interceptors {
				if ic.RewriteModelMessages == nil || !hasCap(ic, CapContextRewrite) {
					continue
				}
				if next := ic.RewriteModelMessages(ctx, step, llm.CloneMessages(cur)); len(next) > 0 {
					cur = next
				}
			}
			return cur
		},
		AfterModel: func(ctx context.Context, step int, turn *llm.Turn, err error) {
			for _, o := range observers {
				if o.AfterModel != nil {
					obs := o
					cloned := cloneTurnReadOnly(turn)
					safeRun(obs.Name, "AfterModel", func() { obs.AfterModel(ctx, step, cloned, err) })
				}
			}
		},
		BeforeToolCall: func(ctx context.Context, call llm.ToolCall) (bool, string) {
			// Observers always see an immutable snapshot first.
			for _, o := range observers {
				if o.BeforeToolCall != nil {
					obs := o
					copyCall := call
					safeRun(obs.Name, "BeforeToolCall", func() { obs.BeforeToolCall(ctx, copyCall) })
				}
			}
			// Interceptors run in order; first block wins.
			for _, ic := range interceptors {
				if ic.BeforeToolCall == nil {
					continue
				}
				dec := ic.BeforeToolCall(ctx, call)
				if dec.Block && hasCap(ic, CapToolGate) {
					return true, strings.TrimSpace(dec.Reason)
				}
				if dec.RewriteArgs != "" && hasCap(ic, CapToolRewrite) {
					call.Arguments = dec.RewriteArgs
				}
			}
			return false, ""
		},
		RewriteToolResult: func(ctx context.Context, call llm.ToolCall, result string) string {
			cur := result
			for _, ic := range interceptors {
				if ic.RewriteToolResult == nil || !hasCap(ic, CapToolResultRewrite) {
					continue
				}
				cur = ic.RewriteToolResult(ctx, call, cur)
			}
			return cur
		},
		AfterToolCall: func(ctx context.Context, call llm.ToolCall, result string) {
			for _, o := range observers {
				if o.AfterToolCall != nil {
					obs := o
					copyCall := call
					safeRun(obs.Name, "AfterToolCall", func() { obs.AfterToolCall(ctx, copyCall, result) })
				}
			}
		},
		ToolFailure: func(ctx context.Context, call llm.ToolCall, result string) {
			for _, o := range observers {
				if o.ToolFailure != nil {
					obs := o
					copyCall := call
					safeRun(obs.Name, "ToolFailure", func() { obs.ToolFailure(ctx, copyCall, result) })
				}
			}
		},
		SessionStart: func(ctx context.Context, ev SessionEvent) {
			for _, o := range observers {
				if o.SessionStart != nil {
					obs := o
					safeRun(obs.Name, "SessionStart", func() { obs.SessionStart(ctx, ev) })
				}
			}
		},
		SessionEnd: func(ctx context.Context, ev SessionEvent) {
			for _, o := range observers {
				if o.SessionEnd != nil {
					obs := o
					safeRun(obs.Name, "SessionEnd", func() { obs.SessionEnd(ctx, ev) })
				}
			}
		},
		SubagentStart: func(ctx context.Context, ev SessionEvent) {
			for _, o := range observers {
				if o.SubagentStart != nil {
					obs := o
					safeRun(obs.Name, "SubagentStart", func() { obs.SubagentStart(ctx, ev) })
				}
			}
		},
		SubagentEnd: func(ctx context.Context, ev SessionEvent) {
			for _, o := range observers {
				if o.SubagentEnd != nil {
					obs := o
					safeRun(obs.Name, "SubagentEnd", func() { obs.SubagentEnd(ctx, ev) })
				}
			}
		},
		Stop: func(ctx context.Context, req StopRequest) StopDecision {
			for _, o := range observers {
				if o.Stop != nil {
					obs := o
					copyReq := StopRequest{
						SessionID: req.SessionID,
						Final:     req.Final,
						Messages:  llm.CloneMessages(req.Messages),
					}
					safeRun(obs.Name, "Stop", func() { obs.Stop(ctx, copyReq) })
				}
			}
			var combined []string
			for _, ic := range interceptors {
				if ic.Stop == nil || !hasCap(ic, CapStopGate) {
					continue
				}
				dec := ic.Stop(ctx, StopRequest{
					SessionID: req.SessionID,
					Final:     req.Final,
					Messages:  llm.CloneMessages(req.Messages),
				})
				if dec.Err != nil {
					return dec
				}
				if dec.Continue {
					if strings.TrimSpace(dec.Context) != "" {
						combined = append(combined, strings.TrimSpace(dec.Context))
					} else {
						combined = append(combined, "continue requested by interceptor "+ic.Name)
					}
				}
			}
			if len(combined) > 0 {
				return StopDecision{Continue: true, Context: strings.Join(combined, "\n")}
			}
			return StopDecision{}
		},
		BeforeSettle: func(ctx context.Context, req SettleRequest) SettleDecision {
			for _, ic := range interceptors {
				if ic.BeforeSettle == nil || !hasCap(ic, CapSettleGate) {
					continue
				}
				dec := ic.BeforeSettle(ctx, SettleRequest{
					SessionID: req.SessionID,
					Final:     req.Final,
					Messages:  llm.CloneMessages(req.Messages),
					StepNo:    req.StepNo,
					ToolCalls: req.ToolCalls,
					VetoCount: req.VetoCount,
					Settling:  req.Settling,
				})
				if dec.Err != nil || dec.Continue || strings.TrimSpace(dec.InjectPrompt) != "" {
					return dec
				}
			}
			return SettleDecision{}
		},
		UserPromptSubmit: func(ctx context.Context, goal string) (string, error) {
			for _, o := range observers {
				if o.UserPromptSubmit != nil {
					obs := o
					safeRun(obs.Name, "UserPromptSubmit", func() { obs.UserPromptSubmit(ctx, goal) })
				}
			}
			var notes []string
			for _, ic := range interceptors {
				if ic.UserPromptSubmit == nil || !hasCap(ic, CapPromptMutate) {
					continue
				}
				note, err := ic.UserPromptSubmit(ctx, goal)
				if err != nil {
					return "", err
				}
				if strings.TrimSpace(note) != "" {
					notes = append(notes, strings.TrimSpace(note))
				}
			}
			return strings.Join(notes, "\n"), nil
		},
	}
}

// BuildToolRewriteInterceptor runs registered CapToolRewrite interceptors on
// a tool call and returns the final decision (including rewritten arguments).
func (r *ExtensionRegistry) EvaluateToolCall(ctx context.Context, call llm.ToolCall) ToolDecision {
	if r == nil {
		return ToolDecision{}
	}
	r.mu.RLock()
	interceptors := append([]Interceptor(nil), r.interceptors...)
	r.mu.RUnlock()
	cur := call
	rewritten := false
	for _, ic := range interceptors {
		if ic.BeforeToolCall == nil {
			continue
		}
		canGate := false
		canRewrite := false
		for _, c := range ic.Capabilities {
			if c == CapToolGate {
				canGate = true
			}
			if c == CapToolRewrite {
				canRewrite = true
			}
		}
		dec := ic.BeforeToolCall(ctx, cur)
		if dec.Block && canGate {
			return ToolDecision{Block: true, Reason: strings.TrimSpace(dec.Reason)}
		}
		if dec.RewriteArgs != "" && canRewrite {
			cur.Arguments = dec.RewriteArgs
			rewritten = true
		}
	}
	if rewritten {
		return ToolDecision{RewriteArgs: cur.Arguments}
	}
	return ToolDecision{}
}

// Observer adapts RunObserver into the strictly read-only Observer contract so
// it can be registered directly via ExtensionRegistry.AddObserver.
func (o *RunObserver) Observer() Observer {
	if o == nil {
		return Observer{Name: "run-observer"}
	}
	h := o.Hooks()
	return Observer{
		Name:          "run-observer",
		SessionStart:  h.SessionStart,
		AfterModel:    h.AfterModel,
		AfterToolCall: h.AfterToolCall,
		ToolFailure:   h.ToolFailure,
		SessionEnd:    h.SessionEnd,
	}
}

func cloneTurnReadOnly(t *llm.Turn) *llm.Turn {
	if t == nil {
		return nil
	}
	cp := *t
	cp.ToolCalls = append([]llm.ToolCall(nil), t.ToolCalls...)
	if t.Usage != nil {
		u := make(map[string]any, len(t.Usage))
		for k, v := range t.Usage {
			u[k] = v
		}
		cp.Usage = u
	}
	return &cp
}
