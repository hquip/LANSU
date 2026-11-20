package subagent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"xbai/config"
	"xbai/harness"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
	"xbai/tool"
)

type roleWrite struct{ calls *atomic.Int32 }

func (*roleWrite) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "write_fixture", Parameters: map[string]any{"type": "object"}}
}
func (*roleWrite) Active() bool                { return false }
func (*roleWrite) Effects() permission.Effects { return permission.Effects{permission.EffectWrite} }
func (t *roleWrite) Call(context.Context, string, scope.Scope) (string, error) {
	t.calls.Add(1)
	return "written", nil
}
func TestReadonlyRoleCannotEscalateByDelegatingWithReplacedContext(t *testing.T) {
	var writes atomic.Int32
	reg := tool.NewRegistry()
	reg.Register(&roleWrite{calls: &writes})
	var mu sync.Mutex
	counts := map[string]int{}
	s := &InProcessSpawner{Tools: reg, MaxSteps: 5, Approver: permission.NewTerminalApprover(permission.ModeAuto, nil, nil), BeforeTool: func(context.Context, string, string) (context.Context, error) { return context.Background(), nil }}
	s.Provider = llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		goal := ""
		for _, message := range m {
			if message.Role == "user" {
				goal = message.Content
				break
			}
		}
		mu.Lock()
		counts[goal]++
		n := counts[goal]
		mu.Unlock()
		if n == 1 {
			if goal == "audit" {
				return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "nested", Name: "subagent_run", Arguments: `{"goal":"nested","role":"worker"}`}}}, nil
			}
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "write", Name: "write_fixture", Arguments: `{}`}}}, nil
		}
		return &llm.Turn{Content: "reported"}, nil
	})
	reg.Register(NewSubagentTool(s.Spawn, 3))
	if _, err := s.Spawn(context.Background(), SubagentRequest{Goal: "audit", Role: "auditor"}); err != nil {
		t.Fatal(err)
	}
	if writes.Load() != 0 {
		t.Fatal("readonly child widened its role through delegation")
	}
	if _, err := s.Spawn(context.Background(), SubagentRequest{Goal: "x", Role: "unknown"}); err == nil {
		t.Fatal("unknown role silently inherited privileges")
	}
}
func TestIndependentRoleCallLimitIsPermanent(t *testing.T) {
	var calls atomic.Int32
	s := &InProcessSpawner{MaxSteps: 4, Roles: map[string]config.SubagentRole{"limited": {MaxModelCalls: 1}}, Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		calls.Add(1)
		return &llm.Turn{Content: "partial", FinishReason: "length"}, nil
	}), OutputRecoveryTurns: 2}
	_, err := s.Spawn(context.Background(), SubagentRequest{Goal: "report", Role: "limited"})
	if !errors.Is(err, harness.ErrBudgetExceeded) || calls.Load() != 1 || !strings.Contains(err.Error(), "role") {
		t.Fatalf("role limit calls=%d err=%v", calls.Load(), err)
	}
}

func TestRoutedModelRetainsAncestorQuota(t *testing.T) {
	var calls atomic.Int32
	base := llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		calls.Add(1)
		return &llm.Turn{Content: "done"}, nil
	})
	ancestor := &roleProvider{base: base, max: 1}
	routed := &roleProvider{base: base, prior: ancestor}
	if _, e := routed.Complete(context.Background(), nil, nil); e != nil {
		t.Fatal(e)
	}
	if _, e := routed.Complete(context.Background(), nil, nil); !errors.Is(e, harness.ErrBudgetExceeded) {
		t.Fatalf("routing evaded ancestor quota: %v", e)
	}
	if calls.Load() != 1 {
		t.Fatal("provider called past limit")
	}
	t.Setenv("XBAI_ROUTE_TEST_KEY", "")
	if _, _, e := routedProvider(config.LLMConfig{APIKey: "parent-secret"}, &config.ModelRoute{Provider: "openai", Model: "m", APIKeyEnv: "XBAI_ROUTE_TEST_KEY"}); e == nil {
		t.Fatal("missing route credential silently reused parent key")
	}
}
