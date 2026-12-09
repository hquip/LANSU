package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"xbai/config"
	"xbai/modelcatalog"
)

var ErrCostLimit = errors.New("configured model cost budget exhausted")

type costLedgerKey struct{}

func WithCostBudget(ctx context.Context, limit float64) context.Context {
	if ctx.Value(costLedgerKey{}) != nil || limit <= 0 {
		return ctx
	}
	return context.WithValue(ctx, costLedgerKey{}, &CostLedger{Limit: limit})
}

type retryAdmissionKey struct{}

func WithRetryAdmission(ctx context.Context, admit func() error) context.Context {
	previous, _ := ctx.Value(retryAdmissionKey{}).(func() error)
	return context.WithValue(ctx, retryAdmissionKey{}, func() error {
		if previous != nil {
			if e := previous(); e != nil {
				return e
			}
		}
		return admit()
	})
}
func admitRetry(ctx context.Context) error {
	if f, ok := ctx.Value(retryAdmissionKey{}).(func() error); ok {
		return f()
	}
	return nil
}

type CostLedger struct {
	mu                     sync.Mutex
	Limit, Spent, Reserved float64
}

func (c *CostLedger) Snapshot() (float64, float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Spent, c.Reserved
}
func (c *CostLedger) reserve(value float64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Limit > 0 && c.Spent+c.Reserved+value > c.Limit+1e-12 {
		return ErrCostLimit
	}
	c.Reserved += value
	return nil
}
func (c *CostLedger) settle(reserved, actual float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Reserved -= reserved
	if c.Reserved < 0 {
		c.Reserved = 0
	}
	c.Spent += actual
}

type routeEntry struct {
	provider Provider
	cfg      config.LLMConfig
	price    config.Pricing
}
type RoutingProvider struct {
	routes   []routeEntry
	attempts int
	delay    time.Duration
	Cost     *CostLedger
}

func ResolveRoute(base config.LLMConfig, r config.ModelRoute) (config.LLMConfig, error) {
	base.APIKey, base.AuthToken = "", ""
	base.Provider, base.Model, base.BaseURL, base.WireAPI = r.Provider, r.Model, r.BaseURL, r.WireAPI
	base.Routing = r.Routing
	base.ReasoningEffort = r.ReasoningEffort
	base.ContextWindowTokens = r.ContextWindowTokens
	if base.Provider == "" || base.Model == "" {
		return base, fmt.Errorf("model route requires provider and model")
	}
	if r.APIKeyEnv != "" {
		base.APIKey = os.Getenv(r.APIKeyEnv)
		if base.APIKey == "" {
			return base, fmt.Errorf("model route credential %s is unset", r.APIKeyEnv)
		}
	}
	if r.MaxTokens > 0 {
		base.MaxTokens = r.MaxTokens
	} else if base.MaxTokens <= 0 || base.MaxTokens > 4096 {
		base.MaxTokens = 2048
	}
	config.ApplyProviderDefaults(&base)
	if base.ContextWindowTokens <= 0 {
		if m, ok := modelcatalog.Default().Lookup(base.Provider, base.Model); ok {
			base.ContextWindowTokens = m.ContextWindow
		} else if m, ok := modelcatalog.Resolve(base.Model); ok && m.ContextWindow > 0 {
			base.ContextWindowTokens = m.ContextWindow
		} else {
			base.ContextWindowTokens = 32768
		}
	}
	return base, nil
}
func NewRoutingProvider(cfg config.LLMConfig) (Provider, error) {
	r := cfg.Routing
	if r == nil {
		return newBaseProvider(cfg), nil
	}
	if r.MaxAttempts < 0 || r.MaxAttempts > 8 || r.BaseDelayMS < 0 || r.BaseDelayMS > 30000 || r.MaxCostUSD < 0 || math.IsNaN(r.MaxCostUSD) || math.IsInf(r.MaxCostUSD, 0) || len(r.Fallbacks) > 7 {
		return nil, fmt.Errorf("invalid model routing limits")
	}
	p := &RoutingProvider{attempts: r.MaxAttempts, delay: time.Duration(r.BaseDelayMS) * time.Millisecond, Cost: &CostLedger{Limit: r.MaxCostUSD}}
	if p.attempts == 0 {
		p.attempts = min(8, max(2, len(r.Fallbacks)+1))
	}
	if p.delay == 0 {
		p.delay = 250 * time.Millisecond
	}
	appendRoute := func(c config.LLMConfig, price config.Pricing) error {
		invalidPrice := func(v float64) bool { return v < 0 || math.IsNaN(v) || math.IsInf(v, 0) }
		if invalidPrice(price.InputPerMillion) || invalidPrice(price.OutputPerMillion) || invalidPrice(price.CacheReadPerMillion) || invalidPrice(price.CacheWritePerMillion) {
			return fmt.Errorf("invalid model pricing")
		}
		if r.MaxCostUSD > 0 && !price.Free && (price.InputPerMillion <= 0 || price.OutputPerMillion <= 0) {
			return fmt.Errorf("cost-limited routes require explicit input/output pricing or free=true")
		}
		c.Routing = nil
		c.NoTransportRetry = true
		if c.MaxTokens <= 0 {
			c.MaxTokens = 2048
		}
		if r.MaxCostUSD > 0 && c.ContextWindowTokens <= 0 {
			if m, ok := modelcatalog.Default().Lookup(c.Provider, c.Model); ok {
				c.ContextWindowTokens = m.ContextWindow
			} else {
				return fmt.Errorf("cost-limited custom route requires context_window_tokens")
			}
		}
		p.routes = append(p.routes, routeEntry{provider: newBaseProvider(c), cfg: c, price: price})
		return nil
	}
	if e := appendRoute(cfg, r.PrimaryPricing); e != nil {
		return nil, e
	}
	for _, route := range r.Fallbacks {
		if route.Routing != nil {
			return nil, fmt.Errorf("nested fallback routers are unsupported")
		}
		c, e := ResolveRoute(cfg, route)
		if e != nil {
			return nil, e
		}
		if e = appendRoute(c, route.Pricing); e != nil {
			return nil, e
		}
	}
	return p, nil
}

// RouteBudget is the context window and output reservation one route applies.
type RouteBudget struct {
	Model               string
	ContextWindowTokens int
	MaxTokens           int
}

// RouteBudgeter exposes the routes a request may be served by.
type RouteBudgeter interface {
	RouteBudgets() []RouteBudget
}

// RouteBudgeterContext is an optional extension of RouteBudgeter that accepts
// the request context so DB-backed routers respect cancellation and deadlines.
type RouteBudgeterContext interface {
	RouteBudgetsContext(ctx context.Context) []RouteBudget
}

// ResolveRouteBudgets queries p for its route budgets using ctx when supported.
func ResolveRouteBudgets(ctx context.Context, p any) []RouteBudget {
	if p == nil {
		return nil
	}
	if rc, ok := p.(RouteBudgeterContext); ok {
		if ctx == nil {
			ctx = context.Background()
		}
		return rc.RouteBudgetsContext(ctx)
	}
	if rb, ok := p.(RouteBudgeter); ok {
		return rb.RouteBudgets()
	}
	return nil
}

// RouteBudgets lists every route reachable within the attempt limit, with the
// window and max_tokens resolved for that route.
func (p *RoutingProvider) RouteBudgets() []RouteBudget {
	n := min(p.attempts, len(p.routes))
	out := make([]RouteBudget, 0, n)
	for _, r := range p.routes[:n] {
		out = append(out, RouteBudget{Model: r.cfg.Model, ContextWindowTokens: r.cfg.ContextWindowTokens, MaxTokens: r.cfg.MaxTokens})
	}
	return out
}
func (p *RoutingProvider) Complete(ctx context.Context, m []ChatMessage, t []ToolSpec) (*Turn, error) {
	return p.complete(ctx, m, t, nil, false)
}
func (p *RoutingProvider) CompleteStream(ctx context.Context, m []ChatMessage, t []ToolSpec, emit func(StreamDelta)) (*Turn, error) {
	return p.complete(ctx, m, t, emit, true)
}
func (p *RoutingProvider) complete(ctx context.Context, m []ChatMessage, t []ToolSpec, emit func(StreamDelta), stream bool) (*Turn, error) {
	var last error
	for i := 0; i < p.attempts; i++ {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		if i > 0 {
			if e := admitRetry(ctx); e != nil {
				return nil, FinalModelFailure(e)
			}
			delay := p.delay * time.Duration(1<<min(i-1, 5))
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}
		r := p.routes[min(i, len(p.routes)-1)]
		input := r.cfg.ContextWindowTokens
		if input <= 0 {
			input = EstimateMessagesTokens(m)
			raw, _ := json.Marshal(t)
			input += EstimateTokens(string(raw))
		}
		reserve := 0.0
		if !r.price.Free {
			reserve = (float64(input)*r.price.InputPerMillion + float64(r.cfg.MaxTokens)*r.price.OutputPerMillion) / 1e6
		}
		global, _ := ctx.Value(costLedgerKey{}).(*CostLedger)
		if global != nil && global.Limit > 0 && !r.price.Free && (r.price.InputPerMillion <= 0 || r.price.OutputPerMillion <= 0) {
			return nil, FinalModelFailure(fmt.Errorf("shared cost budget requires pricing for every role route"))
		}
		if global != nil && global != p.Cost {
			if e := global.reserve(reserve); e != nil {
				return nil, FinalModelFailure(e)
			}
		}
		if e := p.Cost.reserve(reserve); e != nil {
			if global != nil && global != p.Cost {
				global.settle(reserve, 0)
			}
			return nil, FinalModelFailure(e)
		}
		var started atomic.Bool
		attemptCtx := WithResponseObservation(ctx, func() { started.Store(true); markResponseStarted(ctx) })
		var turn *Turn
		var e error
		if sp, ok := r.provider.(StreamingProvider); ok && stream {
			turn, e = sp.CompleteStream(attemptCtx, CloneMessages(m), t, func(d StreamDelta) {
				started.Store(true)
				if emit != nil {
					emit(d)
				}
			})
		} else {
			turn, e = r.provider.Complete(attemptCtx, CloneMessages(m), t)
		}
		actual := reserve
		if turn != nil && len(turn.Usage) > 0 {
			u := NormalizeUsage(turn.Usage)
			actual = CalculateUsageCost(u, r.price).TotalUSD
		}
		p.Cost.settle(reserve, actual)
		if r.price.Free || r.price.InputPerMillion > 0 && r.price.OutputPerMillion > 0 {
			observeCost(ctx, actual, turn == nil || len(turn.Usage) == 0)
		}
		if global != nil && global != p.Cost {
			global.settle(reserve, actual)
		}
		if e == nil {
			return turn, nil
		}
		last = e
		var status *HTTPFailure
		eligible := FailoverableFailure(e)
		if errors.As(e, &status) && status.Status == 401 {
			eligible = false
		}
		if started.Load() || turn != nil || !eligible || ctx.Err() != nil {
			return turn, FinalModelFailure(e)
		}
	}
	return nil, FinalModelFailure(last)
}
func transportAttempts(c config.LLMConfig) int {
	if c.NoTransportRetry {
		return 1
	}
	return 3
}
