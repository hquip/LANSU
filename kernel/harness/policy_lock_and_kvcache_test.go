package harness

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xbai/hook"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
	sdktool "xbai/tool"
)

type concurrentReadTool struct {
	name string
}

func (c *concurrentReadTool) Spec() llm.ToolSpec { return llm.ToolSpec{Name: c.name} }
func (c *concurrentReadTool) Active() bool       { return false }
func (c *concurrentReadTool) Effects() policy.Effects {
	return policy.Effects{policy.EffectRead}
}
func (c *concurrentReadTool) IsConcurrencySafe(string) bool { return true }
func (c *concurrentReadTool) Call(context.Context, string, models.Scope) (string, error) {
	return "ok-" + c.name, nil
}

func TestPolicyLockReleasedDuringApprovalAllowsConcurrentTool(t *testing.T) {
	reg := NewRegistry()
	reg.Register(&concurrentReadTool{name: "slow_approval"})
	reg.Register(&concurrentReadTool{name: "fast_peer"})

	slowEntered := make(chan struct{})
	releaseSlow := make(chan struct{})
	fastDone := make(chan string, 1)

	runner := &Runner{
		Tools: reg,
		Approver: policy.ApproverFunc(func(_ context.Context, req policy.ApprovalRequest) (policy.Decision, error) {
			if req.Tool == "slow_approval" {
				close(slowEntered)
				<-releaseSlow
			}
			return policy.Decision{Allowed: true}, nil
		}),
		Emit: func(Step) {},
	}
	ctx, shared := executionContext(context.Background())
	runner.shared = shared

	slowDone := make(chan string, 1)
	go func() {
		slowDone <- runner.runTool(ctx, llm.ToolCall{ID: "c1", Name: "slow_approval", Arguments: "{}"}, models.Scope{}, 1)
	}()

	select {
	case <-slowEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("slow_approval never reached Approver.Approve")
	}

	go func() {
		fastDone <- runner.runTool(ctx, llm.ToolCall{ID: "c2", Name: "fast_peer", Arguments: "{}"}, models.Scope{}, 1)
	}()

	select {
	case got := <-fastDone:
		if got != "ok-fast_peer" {
			t.Fatalf("unexpected fast_peer output: %q", got)
		}
	case <-time.After(2 * time.Second):
		close(releaseSlow)
		t.Fatal("fast_peer was blocked by shared.policy lock held during slow_approval's Approver.Approve")
	}
	close(releaseSlow)
	if got := <-slowDone; got != "ok-slow_approval" {
		t.Fatalf("unexpected slow_approval output: %q", got)
	}
}

func TestTransientStateReminderPreservesKVCachePrefix(t *testing.T) {
	provider := &reminderProbeProvider{toolRounds: 4}
	reg := NewRegistry()
	reg.Register(&testTool{name: "probe", effects: policy.Effects{policy.EffectRead}})
	runner := &Runner{
		Provider:           provider,
		Tools:              reg,
		MaxSteps:           10,
		StateReminderEvery: 2,
		StateProvider:      func() string { return "todo (1): pending=1" },
		Emit:               func(Step) {},
	}
	final, err := runner.Run(context.Background(), "system", "check cache prefix", models.Scope{})
	if err != nil || final != "DONE" {
		t.Fatalf("run failed: final=%q err=%v", final, err)
	}
	// Call 2 (step 2) ends with a reminder, while Call 3 (step 3) and Call 4
	// (step 4) must keep the exact same prefix of canonical messages (0..N-1 of
	// call 1..N) without deleting any mid-transcript reminder.
	step2 := provider.calls[1]
	step3 := provider.calls[2]
	if !isStateReminder(step2[len(step2)-1]) {
		t.Fatalf("expected step 2 to end with transient state reminder")
	}
	for _, m := range step3 {
		if isStateReminder(m) {
			t.Fatalf("step 3 must not retain previous step 2 reminder in canonical history")
		}
	}
	// Prefix before step 2's transient reminder must match step 3 identically.
	prefixLen := len(step2) - 1
	if len(step3) < prefixLen {
		t.Fatalf("step 3 shorter than step 2 prefix: %d < %d", len(step3), prefixLen)
	}
	for i := 0; i < prefixLen; i++ {
		if step2[i].Role != step3[i].Role || step2[i].Content != step3[i].Content {
			t.Fatalf("KV prefix diverged at msg %d: %q vs %q", i, step2[i].Content, step3[i].Content)
		}
	}
}

func TestShrinkForRouteBudgetAvoidsLoopingRewriteModelMessages(t *testing.T) {
	var rewrites atomic.Int32
	reg := hook.NewExtensionRegistry()
	_ = reg.AddInterceptor(hook.Interceptor{
		Name:         "count-rewrites",
		Capabilities: []hook.Capability{hook.CapContextRewrite},
		RewriteModelMessages: func(_ context.Context, _ int, msgs []llm.ChatMessage) []llm.ChatMessage {
			rewrites.Add(1)
			return msgs
		},
	})
	runner := &Runner{
		Hooks:               reg.BuildHooks(),
		ContextWindowTokens: 1000,
		Emit:                func(Step) {},
	}
	ctx, shared := executionContext(context.Background())
	runner.shared = shared

	msgs := []llm.ChatMessage{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "goal"},
	}
	for i := 0; i < 12; i++ {
		msgs = append(msgs,
			llm.ChatMessage{Role: "assistant", ToolCalls: []llm.ToolCall{{ID: fmt.Sprintf("c%d", i), Name: "probe", Arguments: "{}"}}},
			llm.ChatMessage{Role: "tool", ToolCallID: fmt.Sprintf("c%d", i), Content: strings.Repeat("x", 1200)},
		)
	}
	_, changed, err := runner.shrinkForRouteBudget(ctx, msgs, nil, "small-model", staticRouteBudgets{{Model: "small-model", ContextWindowTokens: 1000}}, 4000, nil, 5)
	if err != nil || !changed {
		t.Fatalf("expected shrinkForRouteBudget to compact: changed=%v err=%v", changed, err)
	}
	if got := rewrites.Load(); got > 2 {
		t.Fatalf("shrinkForRouteBudget invoked RewriteModelMessages %d times, want <= 2", got)
	}
}

var _ sdktool.ConcurrencyTool = (*concurrentReadTool)(nil)
