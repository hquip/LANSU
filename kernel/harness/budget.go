package harness

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
	"xbai/hook"
	"xbai/llm"
)

var ErrBudgetExceeded = errors.New("shared task budget exhausted")

// Budget is shared by every parent/child call, including failed model attempts.
// Token limits use reported usage and stop subsequent work; concurrent in-flight
// requests may finish above the limit. Deadlines and call admission are hard.
type Budget struct {
	MaxCalls        int
	MaxTokens       int
	MaxDuration     time.Duration
	mu              sync.Mutex
	calls, tokens   int
	effectiveTokens int
	started         time.Time
	usage           llm.TokenUsage
	tools           map[string]ToolStat
}
type BudgetUsage struct {
	Usage     llm.TokenUsage      `json:"usage"`
	Tools     map[string]ToolStat `json:"tools,omitempty"`
	Calls     int                 `json:"calls"`
	Tokens    int                 `json:"tokens"`
	MaxCalls  int                 `json:"max_calls"`
	MaxTokens int                 `json:"max_tokens"`
}
type budgetKey struct{}

func WithBudget(ctx context.Context, b *Budget) context.Context {
	return context.WithValue(ctx, budgetKey{}, b)
}
func BudgetFromContext(ctx context.Context) *Budget {
	b, _ := ctx.Value(budgetKey{}).(*Budget)
	return b
}
func (b *Budget) Snapshot() BudgetUsage {
	if b == nil {
		return BudgetUsage{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	tools := map[string]ToolStat{}
	for name, stats := range b.tools {
		tools[name] = stats
	}
	return BudgetUsage{Calls: b.calls, Tokens: b.tokens, MaxCalls: b.MaxCalls, MaxTokens: b.MaxTokens, Usage: b.usage, Tools: tools}
}
func (b *Budget) Check() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.checkLocked()
}
func (b *Budget) checkLocked() error {
	if b.MaxTokens > 0 && b.effectiveTokens >= b.MaxTokens {
		return ErrBudgetExceeded
	}
	if b.MaxDuration > 0 && !b.started.IsZero() && time.Since(b.started) >= b.MaxDuration {
		return ErrBudgetExceeded
	}
	return nil
}
func (b *Budget) reserve() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.started.IsZero() {
		b.started = time.Now()
	}
	if err := b.checkLocked(); err != nil {
		return err
	}
	if b.MaxCalls > 0 && b.calls >= b.MaxCalls {
		return ErrBudgetExceeded
	}
	b.calls++
	return nil
}
func (b *Budget) record(u llm.TokenUsage) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	sat := func(a, v int) int {
		if v <= 0 {
			return a
		}
		max := int(^uint(0) >> 1)
		if v > max-a {
			return max
		}
		return a + v
	}
	known := sat(sat(sat(u.Input, u.Output), u.CacheRead), u.CacheWrite)
	if known > u.Total {
		u.Total = known
	}
	b.usage.Input = sat(b.usage.Input, u.Input)
	b.usage.Output = sat(b.usage.Output, u.Output)
	b.usage.CacheRead = sat(b.usage.CacheRead, u.CacheRead)
	b.usage.CacheWrite = sat(b.usage.CacheWrite, u.CacheWrite)
	if u.Total > 0 {
		maxInt := int(^uint(0) >> 1)
		if u.Total > maxInt-b.tokens {
			b.tokens = maxInt
		} else {
			b.tokens += u.Total
		}
	}
	// Weight CacheRead at 0.1x for MaxTokens budget enforcement so prompt-cached
	// sessions don't exhaust token caps on 10x-cheaper cached reads while raw
	// b.usage and b.tokens remain exact.
	eff := sat(sat(u.Input, u.Output), u.CacheWrite)
	if u.CacheRead > 0 {
		eff = sat(eff, (u.CacheRead+9)/10)
	}
	if eff == 0 && u.Total > 0 {
		eff = u.Total
	}
	b.effectiveTokens = sat(b.effectiveTokens, eff)
	b.usage.Total = b.tokens
}

func (b *Budget) recordTool(name, result string, d time.Duration, blocked bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tools == nil {
		b.tools = map[string]ToolStat{}
	}
	s := b.tools[name]
	if blocked {
		s.Blocked++
	} else {
		s.Calls++
		s.Millis += d.Milliseconds()
		v := strings.TrimSpace(result)
		if strings.HasPrefix(v, "error:") || strings.HasPrefix(v, "blocked:") {
			s.Errors++
		}
	}
	b.tools[name] = s
}

func (after BudgetUsage) Since(before BudgetUsage) BudgetUsage {
	positive := func(a, b int) int {
		if a > b {
			return a - b
		}
		return 0
	}
	u := after.Usage
	v := before.Usage
	after.Usage = llm.TokenUsage{Input: positive(u.Input, v.Input), Output: positive(u.Output, v.Output), CacheRead: positive(u.CacheRead, v.CacheRead), CacheWrite: positive(u.CacheWrite, v.CacheWrite), Total: positive(u.Total, v.Total)}
	after.Calls = positive(after.Calls, before.Calls)
	after.Tokens = positive(after.Tokens, before.Tokens)
	tools := map[string]ToolStat{}
	for name, s := range after.Tools {
		old := before.Tools[name]
		delta := ToolStat{Calls: positive(s.Calls, old.Calls), Errors: positive(s.Errors, old.Errors), Blocked: positive(s.Blocked, old.Blocked), Millis: s.Millis - old.Millis}
		if delta.Calls > 0 || delta.Blocked > 0 {
			tools[name] = delta
		}
	}
	after.Tools = tools
	return after
}
func (b *Budget) deadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if b == nil {
		return ctx, func() {}
	}
	b.mu.Lock()
	if b.started.IsZero() {
		b.started = time.Now()
	}
	end := b.started.Add(b.MaxDuration)
	duration := b.MaxDuration
	b.mu.Unlock()
	if duration <= 0 {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, end)
}

// BudgetedProvider covers auxiliary calls such as model-generated summaries.
func BudgetedProvider(p llm.Provider, b *Budget) llm.Provider {
	return llm.ProviderFunc(func(ctx context.Context, m []llm.ChatMessage, t []llm.ToolSpec) (*llm.Turn, error) {
		if err := b.reserve(); err != nil {
			return nil, err
		}
		turn, err := p.Complete(ctx, m, t)
		if turn != nil {
			b.record(llm.NormalizeUsage(turn.Usage))
		}
		return turn, err
	})
}

type executionState struct {
	workspaces sync.Map
	policy     sync.Mutex
	callbacks  sync.Mutex
	hooks      sync.Mutex
	gate       sync.RWMutex
}
type executionKey struct{}

// PauseEvents lets an interactive host own the display while waiting for input.
// Tool/model execution still observes cancellation and shared admission limits.
func PauseEvents(ctx context.Context) func() {
	if s, ok := ctx.Value(executionKey{}).(*executionState); ok {
		s.callbacks.Lock()
		return s.callbacks.Unlock
	}
	return func() {}
}

func PrepareExecutionContext(ctx context.Context) context.Context {
	ctx, _ = executionContext(ctx)
	return ctx
}
func FireSubagentStart(ctx context.Context, h *hook.Hooks, ev hook.SessionEvent) {
	_, s := executionContext(ctx)
	s.hooks.Lock()
	defer s.hooks.Unlock()
	h.RunSubagentStart(ctx, ev)
}
func FireSubagentEnd(ctx context.Context, h *hook.Hooks, ev hook.SessionEvent) {
	_, s := executionContext(ctx)
	s.hooks.Lock()
	defer s.hooks.Unlock()
	h.RunSubagentEnd(ctx, ev)
}

type sessionKey struct{}
type sessionIdentity struct{ ID, Parent string }

func WithSession(ctx context.Context, id, parent string) context.Context {
	return context.WithValue(ctx, sessionKey{}, sessionIdentity{id, parent})
}
func SessionID(ctx context.Context) string {
	id, _ := ctx.Value(sessionKey{}).(sessionIdentity)
	return id.ID
}

// DetachedExecutionContext returns a context bound to a fresh, isolated
// executionState so nested verification sub-sessions (e.g. Fresh-Eye verifier)
// never share or deadlock on the parent runner's non-reentrant RWMutex gate.
func DetachedExecutionContext(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, executionKey{}, &executionState{})
}

func executionContext(ctx context.Context) (context.Context, *executionState) {
	if state, ok := ctx.Value(executionKey{}).(*executionState); ok {
		return ctx, state
	}
	state := &executionState{}
	return context.WithValue(ctx, executionKey{}, state), state
}
