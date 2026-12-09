package harness

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"xbai/config"
	"xbai/hook"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

type runtimeProbe struct {
	name        string
	safe        bool
	write       bool
	run         func(context.Context) (string, error)
	instruction string
}

func (t *runtimeProbe) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: t.name, Parameters: map[string]any{"type": "object"}}
}
func (*runtimeProbe) Active() bool { return false }
func (t *runtimeProbe) Effects() permission.Effects {
	if t.write {
		return permission.Effects{permission.EffectWrite}
	}
	return permission.Effects{permission.EffectRead}
}
func (t *runtimeProbe) IsConcurrencySafe(string) bool { return t.safe }
func (t *runtimeProbe) Call(ctx context.Context, _ string, _ scope.Scope) (string, error) {
	if t.run != nil {
		return t.run(ctx)
	}
	return t.instruction, nil
}
func (t *runtimeProbe) StandingInstruction(_ string, body string) (string, string) {
	if t.instruction == "" {
		return "", ""
	}
	return t.name, body
}

func TestRuntimeParallelReadsPreserveWriteBarrierAndTranscriptOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var active atomic.Int32
	var wrote atomic.Bool
	reg := NewRegistry()
	for _, name := range []string{"read_a", "read_b"} {
		reg.Register(&runtimeProbe{name: name, safe: true, run: func(ctx context.Context) (string, error) {
			active.Add(1)
			defer active.Add(-1)
			started <- struct{}{}
			select {
			case <-release:
				return "read", nil
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}})
	}
	reg.Register(&runtimeProbe{name: "write", write: true, run: func(context.Context) (string, error) {
		if active.Load() != 0 {
			t.Error("write overlapped reads")
		}
		wrote.Store(true)
		return "written", nil
	}})
	reg.Register(&runtimeProbe{name: "read_after", safe: true, run: func(context.Context) (string, error) {
		if !wrote.Load() {
			t.Error("read crossed write barrier")
		}
		return "after", nil
	}})
	go func() {
		select {
		case <-started:
		case <-ctx.Done():
			return
		}
		select {
		case <-started:
			close(release)
		case <-ctx.Done():
		}
	}()
	turn := 0
	r := &Runner{Tools: reg, MaxConcurrency: 2, Approver: permission.ApproverFunc(func(context.Context, permission.ApprovalRequest) (permission.Decision, error) {
		return permission.Decision{Allowed: true}, nil
	})}
	r.Provider = llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		turn++
		if turn == 1 {
			var calls []llm.ToolCall
			for _, name := range []string{"read_a", "read_b", "write", "read_after"} {
				calls = append(calls, llm.ToolCall{ID: name, Name: name, Arguments: `{}`})
			}
			return &llm.Turn{ToolCalls: calls}, nil
		}
		for i, name := range []string{"read_a", "read_b", "write", "read_after"} {
			if m[len(m)-4+i].ToolCallID != name {
				t.Error("results committed out of order")
			}
		}
		return &llm.Turn{Content: "done"}, nil
	})
	if _, err := r.Run(ctx, "system", "goal", scope.Scope{}); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeLoadedSkillSurvivesCompactionAndResume(t *testing.T) {
	body := "EXACT_SKILL_RULE_KEEP_THIS\n" + strings.Repeat("Follow the recorded procedure.\n", 30)
	reg := NewRegistry()
	reg.Register(&runtimeProbe{name: "load_procedure", instruction: body})
	seed := []llm.ChatMessage{{Role: "system", Content: "old system"}, {Role: "user", Content: "original goal"}}
	for i := 0; i < 55; i++ {
		seed = append(seed, llm.ChatMessage{Role: "assistant", Content: strings.Repeat("history ", 90)})
	}
	turn := 0
	var full []llm.ChatMessage
	r := &Runner{Tools: reg, SeedMessages: seed, MaxContextChars: 5000, FullCheckpoint: func(m []llm.ChatMessage) { full = m }}
	r.Provider = llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		turn++
		if turn == 1 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "skill", Name: "load_procedure", Arguments: `{}`}}}, nil
		}
		found := false
		for _, message := range m {
			if strings.HasPrefix(message.Content, standingMarker) && strings.Contains(message.Content, body) {
				found = true
			}
		}
		if !found {
			t.Error("loaded skill lost during compaction")
		}
		return &llm.Turn{Content: "done"}, nil
	})
	if _, err := r.Run(context.Background(), "system", "goal", scope.Scope{}); err != nil {
		t.Fatal(err)
	}
	resumed := &Runner{Tools: reg, SeedMessages: full, MaxContextChars: 5000, Provider: llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		found := false
		for _, message := range m {
			if strings.HasPrefix(message.Content, standingMarker) && strings.Contains(message.Content, body) {
				found = true
			}
		}
		if !found {
			t.Error("resumed skill body was summarized away")
		}
		return &llm.Turn{Content: "continued"}, nil
	})}
	if _, err := resumed.Run(context.Background(), "system", "continue", scope.Scope{}); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeStopHookContinuesWithinBudgetAndEndsSession(t *testing.T) {
	stops, starts, ends := 0, 0, 0
	h := &hook.Hooks{SessionStart: func(context.Context, hook.SessionEvent) { starts++ }, SessionEnd: func(context.Context, hook.SessionEvent) { ends++ }, Stop: func(context.Context, hook.StopRequest) hook.StopDecision {
		stops++
		return hook.StopDecision{Continue: stops == 1, Context: "verify the missing point"}
	}}
	r := &Runner{Hooks: h, MaxSteps: 2, Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		return &llm.Turn{Content: "candidate"}, nil
	})}
	if _, err := r.Run(context.Background(), "system", "goal", scope.Scope{}); err != nil {
		t.Fatal(err)
	}
	if starts != 1 || ends != 1 || stops != 2 {
		t.Fatalf("lifecycle starts=%d ends=%d stop=%d", starts, ends, stops)
	}
	h.Stop = func(context.Context, hook.StopRequest) hook.StopDecision { return hook.StopDecision{Continue: true} }
	if _, err := r.Run(context.Background(), "system", "goal", scope.Scope{}); !errors.Is(err, ErrMaxSteps) {
		t.Fatalf("stop hook escaped step budget: %v", err)
	}
}

func TestRuntimeTokenLimitAndSummaryCircuit(t *testing.T) {
	r := &Runner{MaxContextChars: 100000, ContextWindowTokens: 2048, Cfg: config.LLMConfig{MaxTokens: 128}, SeedMessages: []llm.ChatMessage{{Role: "system", Content: "system"}, {Role: "user", Content: "original goal"}}}
	for i := 0; i < 10; i++ {
		r.SeedMessages = append(r.SeedMessages, llm.ChatMessage{Role: "assistant", Content: strings.Repeat("old ", 500)})
	}
	r.Provider = llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, s []llm.ToolSpec) (*llm.Turn, error) {
		if llm.EstimateMessagesTokens(m)+schemaTokens(s) > r.tokenThreshold(context.Background()) {
			t.Error("request exceeded token-derived context limit")
		}
		return &llm.Turn{Content: "done"}, nil
	})
	if _, err := r.Run(context.Background(), "system", "new goal", scope.Scope{}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	r.Summarizer = func(context.Context, string, []llm.ChatMessage) (string, error) {
		calls++
		return "", errors.New("summary failure")
	}
	for i := 0; i < 5; i++ {
		if fn := r.summaryPolicy(); fn != nil {
			_, _ = fn(context.Background(), "", nil)
		}
	}
	if calls != 3 {
		t.Fatalf("summary circuit made %d calls", calls)
	}
}

func TestSharedTokenBudgetBlocksFurtherToolsAndDeadlineCancels(t *testing.T) {
	var executed atomic.Bool
	reg := NewRegistry()
	reg.Register(&runtimeProbe{name: "probe", run: func(context.Context) (string, error) { executed.Store(true); return "unexpected", nil }})
	r := &Runner{Budget: &Budget{MaxTokens: 6}, Tools: reg, Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		return &llm.Turn{Usage: map[string]any{"prompt_tokens": 5, "completion_tokens": 2}, ToolCalls: []llm.ToolCall{{ID: "one", Name: "probe", Arguments: `{}`}}}, nil
	})}
	if _, err := r.Run(context.Background(), "system", "goal", scope.Scope{}); !errors.Is(err, ErrBudgetExceeded) || executed.Load() {
		t.Fatalf("tokens did not stop work: %v executed=%v", err, executed.Load())
	}
	reg = NewRegistry()
	reg.Register(&runtimeProbe{name: "slow", run: func(ctx context.Context) (string, error) { <-ctx.Done(); return "", ctx.Err() }})
	r = &Runner{Budget: &Budget{MaxDuration: 20 * time.Millisecond}, Tools: reg, Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "slow", Name: "slow", Arguments: `{}`}}}, nil
	})}
	if _, err := r.Run(context.Background(), "system", "goal", scope.Scope{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline did not cancel active tool: %v", err)
	}
}

func TestPromptFailureAndAuxiliaryModelHooksAreAccounted(t *testing.T) {
	before, after, traces := 0, 0, 0
	r := &Runner{Budget: &Budget{MaxCalls: 2}, Hooks: &hook.Hooks{BeforeModel: func(context.Context, int) { before++ }, AfterModel: func(context.Context, int, *llm.Turn, error) { after++ }}, Trace: func(trace LLMTrace) {
		if trace.Purpose != "summary" {
			t.Error("auxiliary purpose missing")
		}
		traces++
	}}
	r.EnableModelSummary(llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		return &llm.Turn{Content: "memory", Usage: map[string]any{"prompt_tokens": 5, "completion_tokens": 2}}, nil
	}))
	if _, err := r.Summarizer(context.Background(), "", []llm.ChatMessage{{Role: "user", Content: "history"}}); err != nil {
		t.Fatal(err)
	}
	if before != 1 || after != 1 || traces != 1 || r.Budget.Snapshot().Tokens != 7 || r.Metrics().ModelCalls != 1 {
		t.Fatal("auxiliary request escaped accounting")
	}
	prompts, failures := 0, 0
	reg := NewRegistry()
	reg.Register(&runtimeProbe{name: "fails", run: func(context.Context) (string, error) { return "", errors.New("fixture") }})
	turn := 0
	r = &Runner{Tools: reg, Hooks: &hook.Hooks{UserPromptSubmit: func(context.Context, string) (string, error) { prompts++; return "HOST_CONTEXT", nil }, ToolFailure: func(context.Context, llm.ToolCall, string) { failures++ }}, Provider: llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		turn++
		if turn == 1 {
			if !strings.Contains(m[len(m)-1].Content, "HOST_CONTEXT") {
				t.Error("prompt context missing")
			}
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "fails", Name: "fails", Arguments: `{}`}}}, nil
		}
		return &llm.Turn{Content: "reported"}, nil
	})}
	if _, err := r.Run(context.Background(), "system", "goal", scope.Scope{}); err != nil {
		t.Fatal(err)
	}
	if prompts != 1 || failures != 1 {
		t.Fatalf("prompt=%d failure=%d", prompts, failures)
	}
}
