package subagent

import (
	"context"
	"fmt"
	"sync/atomic"
	"xbai/config"
	"xbai/harness"
	"xbai/llm"
	"xbai/permission"
	"xbai/tool"
)

func DefaultRoles() map[string]config.SubagentRole {
	return map[string]config.SubagentRole{
		"worker":     {Prompt: defaultSubagentSystemPrompt},
		"auditor":    {Prompt: "Audit the delegated code or evidence. Report findings with exact references. Do not modify targets or files.", ReadOnly: true, MaxSteps: 12},
		"researcher": {Prompt: "Research the delegated question using permitted read-only tools. Distinguish observed evidence from hypotheses.", ReadOnly: true, MaxSteps: 10},
		"reviewer":   {Prompt: "Independently review the delegated result for correctness, missing evidence and regressions. Do not perform repairs.", ReadOnly: true, MaxSteps: 10},
	}
}

type roleApprover struct {
	parent   permission.Approver
	readonly bool
}

func (a roleApprover) Approve(ctx context.Context, req permission.ApprovalRequest) (permission.Decision, error) {
	if a.readonly && (!permission.IsReadOnly(req.Effects) || req.Tool == "exit_plan_mode") {
		return permission.Decision{Reason: "child role is read-only"}, nil
	}
	if a.parent == nil {
		return permission.DefaultApprover().Approve(ctx, req)
	}
	return a.parent.Approve(ctx, req)
}
func roleTools(parent *tool.Registry, names []string) *tool.Registry {
	out := tool.NewRegistry()
	if parent == nil {
		return out
	}
	allowed := map[string]bool{}
	for _, name := range names {
		allowed[name] = true
	}
	for _, name := range parent.Names() {
		if len(names) == 0 || allowed[name] {
			t, _ := parent.Get(name)
			out.Register(t)
		}
	}
	return out
}
func (s *InProcessSpawner) role(name string) (config.SubagentRole, error) {
	if name == "" {
		name = "worker"
	}
	roles := DefaultRoles()
	for key, value := range s.Roles {
		if base, exists := roles[key]; exists {
			if value.ModelRoute != nil {
				base.ModelRoute = value.ModelRoute
			}
			if value.Prompt != "" {
				base.Prompt = value.Prompt
			}
			if value.Tools != nil {
				base.Tools = value.Tools
			}
			base.ReadOnly = base.ReadOnly || value.ReadOnly
			if value.MaxSteps > 0 {
				base.MaxSteps = value.MaxSteps
			}
			if value.MaxModelCalls > 0 {
				base.MaxModelCalls = value.MaxModelCalls
			}
			roles[key] = base
		} else {
			roles[key] = value
		}
	}
	role, ok := roles[name]
	if !ok {
		return config.SubagentRole{}, fmt.Errorf("unknown child role %q", name)
	}
	return role, nil
}

type roleKey struct{}
type inheritedRole struct {
	workspace string
	tools     *tool.Registry
	approver  permission.Approver
	provider  llm.Provider
	readonly  bool
	maxSteps  int
}
type roleProvider struct {
	base  llm.Provider
	prior llm.Provider // ancestor admissions survive routing to a different model
	max   int
	calls atomic.Int64
}

func (p *roleProvider) reserve() error {
	if p.prior != nil {
		if err := reserveRoleChain(p.prior); err != nil {
			return err
		}
	}
	if p.max > 0 && p.calls.Add(1) > int64(p.max) {
		return fmt.Errorf("%w: child role model-call budget exhausted", harness.ErrBudgetExceeded)
	}
	return nil
}

func reserveRoleChain(provider llm.Provider) error {
	if p, ok := provider.(*roleProvider); ok {
		if err := p.reserve(); err != nil {
			return err
		}
		return reserveRoleChain(p.base)
	}
	return nil
}

func routedProvider(base config.LLMConfig, route *config.ModelRoute) (llm.Provider, config.LLMConfig, error) {
	cfg, e := llm.ResolveRoute(base, *route)
	if e != nil {
		return nil, cfg, e
	}
	if base.Routing != nil && base.Routing.MaxCostUSD > 0 && cfg.Routing == nil {
		cfg.Routing = &config.RoutingConfig{MaxAttempts: 1, PrimaryPricing: route.Pricing}
	}
	return llm.NewProvider(cfg), cfg, nil
}

// RouteBudgets forwards the inherited router's per-route limits, dropping
// fallbacks the remaining model-call budget cannot reach: every route attempt
// is admitted as one call.
func (p *roleProvider) RouteBudgets() []llm.RouteBudget {
	return p.RouteBudgetsContext(context.Background())
}

func (p *roleProvider) RouteBudgetsContext(ctx context.Context) []llm.RouteBudget {
	budgets := llm.ResolveRouteBudgets(ctx, p.base)
	if p.max > 0 {
		budgets = budgets[:min(len(budgets), max(1, p.max-int(p.calls.Load())))]
	}
	return budgets
}
func (p *roleProvider) Complete(ctx context.Context, m []llm.ChatMessage, t []llm.ToolSpec) (*llm.Turn, error) {
	if err := p.reserve(); err != nil {
		return nil, err
	}
	return p.base.Complete(llm.WithRetryAdmission(ctx, p.reserve), m, t)
}
func (p *roleProvider) CompleteStream(ctx context.Context, m []llm.ChatMessage, t []llm.ToolSpec, emit func(llm.StreamDelta)) (*llm.Turn, error) {
	if err := p.reserve(); err != nil {
		return nil, err
	}
	if streaming, ok := p.base.(llm.StreamingProvider); ok {
		return streaming.CompleteStream(llm.WithRetryAdmission(ctx, p.reserve), m, t, emit)
	}
	return p.base.Complete(llm.WithRetryAdmission(ctx, p.reserve), m, t)
}
