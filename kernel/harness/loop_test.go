package harness

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

type sequenceProvider struct {
	toolName string
	toolArgs string
	calls    int
	result   string
}

type streamingSequenceProvider struct{}

func (streamingSequenceProvider) Complete(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
	return &llm.Turn{Content: "fallback"}, nil
}

func (streamingSequenceProvider) CompleteStream(_ context.Context, _ []llm.ChatMessage, _ []llm.ToolSpec, emit func(llm.StreamDelta)) (*llm.Turn, error) {
	emit(llm.StreamDelta{Content: "stream"})
	emit(llm.StreamDelta{Content: "ed"})
	return &llm.Turn{Content: "streamed"}, nil
}

func TestRunnerEmitsStreamingDeltas(t *testing.T) {
	var deltas strings.Builder
	runner := &Runner{Provider: streamingSequenceProvider{}, LLMRetries: -1, Emit: func(step Step) {
		if step.Kind == StepDelta {
			deltas.WriteString(step.Text)
		}
	}}
	final, err := runner.Run(context.Background(), "system", "goal", models.Scope{})
	if err != nil || final != "streamed" || deltas.String() != "streamed" {
		t.Fatalf("final=%q deltas=%q err=%v", final, deltas.String(), err)
	}
}

func (p *sequenceProvider) Complete(_ context.Context, messages []llm.ChatMessage, tools []llm.ToolSpec) (*llm.Turn, error) {
	p.calls++
	if p.calls == 1 {
		if len(tools) == 0 {
			return nil, context.Canceled
		}
		return &llm.Turn{Content: "checking", ToolCalls: []llm.ToolCall{{ID: "call-1", Name: p.toolName, Arguments: p.toolArgs}}}, nil
	}
	for _, message := range messages {
		if message.Role == "tool" {
			p.result = message.Content
		}
	}
	return &llm.Turn{Content: "DONE"}, nil
}

type testTool struct {
	name    string
	effects policy.Effects
	active  bool
	called  bool
}

func (t *testTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: t.name, Parameters: map[string]any{"type": "object"}}
}
func (t *testTool) Active() bool            { return t.active }
func (t *testTool) Effects() policy.Effects { return t.effects }
func (t *testTool) Call(context.Context, string, models.Scope) (string, error) {
	t.called = true
	return "TOOL_OK", nil
}

func TestRunnerUsesInjectedProviderAndApprovesBeforeExecution(t *testing.T) {
	provider := &sequenceProvider{toolName: "writer", toolArgs: `{"path":"a.txt"}`}
	tool := &testTool{name: "writer", effects: policy.Effects{policy.EffectWrite}}
	registry := NewRegistry()
	registry.Register(tool)
	var got policy.ApprovalRequest
	runner := &Runner{
		Provider: provider,
		Tools:    registry,
		Approver: policy.ApproverFunc(func(_ context.Context, req policy.ApprovalRequest) (policy.Decision, error) {
			got = req
			if tool.called {
				t.Fatal("tool executed before approval")
			}
			return policy.Decision{Allowed: true, Reason: "test"}, nil
		}),
	}
	final, err := runner.Run(context.Background(), "system", "goal", models.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if final != "DONE" || !tool.called || provider.result != "TOOL_OK" {
		t.Fatalf("final=%q called=%v result=%q", final, tool.called, provider.result)
	}
	if got.Tool != "writer" || got.Args != provider.toolArgs || !got.Effects.Contains(policy.EffectWrite) || got.Risk != policy.RiskMedium {
		t.Fatalf("approval request = %#v", got)
	}
}

func TestRunnerDefaultPolicyBlocksWrite(t *testing.T) {
	provider := &sequenceProvider{toolName: "writer", toolArgs: `{}`}
	tool := &testTool{name: "writer", effects: policy.Effects{policy.EffectWrite}}
	registry := NewRegistry()
	registry.Register(tool)
	var blocked Step
	runner := &Runner{Provider: provider, Tools: registry, Emit: func(step Step) {
		if step.Kind == StepBlocked {
			blocked = step
		}
	}}
	if _, err := runner.Run(context.Background(), "system", "goal", models.Scope{}); err != nil {
		t.Fatal(err)
	}
	if tool.called {
		t.Fatal("write tool executed without an approver")
	}
	if blocked.Kind != StepBlocked || !blocked.Effects.Contains(policy.EffectWrite) || !strings.Contains(blocked.Text, "readonly mode") {
		t.Fatalf("blocked step = %#v", blocked)
	}
	if !strings.Contains(provider.result, "blocked:") {
		t.Fatalf("model did not receive denial: %q", provider.result)
	}
}

func TestRunnerDefaultPolicyAllowsClassifiedLocalRead(t *testing.T) {
	provider := &sequenceProvider{toolName: "reader", toolArgs: `{}`}
	tool := &testTool{name: "reader", effects: policy.Effects{policy.EffectRead}}
	registry := NewRegistry()
	registry.Register(tool)
	runner := &Runner{Provider: provider, Tools: registry}
	if _, err := runner.Run(context.Background(), "system", "goal", models.Scope{}); err != nil {
		t.Fatal(err)
	}
	if !tool.called {
		t.Fatal("classified local read should be allowed by default")
	}
}

func TestRunnerLegacyActiveGatePrecedesApproval(t *testing.T) {
	provider := &sequenceProvider{toolName: "active", toolArgs: `{}`}
	tool := &testTool{name: "active", effects: policy.Effects{policy.EffectNetwork}, active: true}
	registry := NewRegistry()
	registry.Register(tool)
	approvalCalled := false
	runner := &Runner{Provider: provider, Tools: registry, Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
		approvalCalled = true
		return policy.Decision{Allowed: true}, nil
	})}
	if _, err := runner.Run(context.Background(), "system", "goal", models.Scope{ActiveAllowed: false}); err != nil {
		t.Fatal(err)
	}
	if tool.called || approvalCalled {
		t.Fatalf("active gate failed: tool=%v approver=%v", tool.called, approvalCalled)
	}
}

func TestLegacyCommandClassificationIsExec(t *testing.T) {
	tool := &legacyTool{name: "workspace_run_command"}
	effects := ToolEffects(tool, `{"command":"go test ./..."}`)
	if len(effects) != 1 || effects[0] != policy.EffectExec {
		t.Fatalf("effects = %#v", effects)
	}
}

func TestRunnerHandlesNilProviderTurn(t *testing.T) {
	runner := &Runner{
		Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
			return nil, nil
		}),
		LLMRetries: -1,
	}
	if _, err := runner.Run(context.Background(), "system", "goal", models.Scope{}); err == nil || !strings.Contains(err.Error(), "nil turn") {
		t.Fatalf("error = %v, want nil-turn error", err)
	}
}

func TestRunnerRejectsEmptyFinalAnswer(t *testing.T) {
	runner := &Runner{
		Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
			return &llm.Turn{Content: "   "}, nil
		}),
		LLMRetries: -1,
	}
	if _, err := runner.Run(context.Background(), "system", "goal", models.Scope{}); err == nil || !strings.Contains(err.Error(), "empty final") {
		t.Fatalf("error = %v, want empty-final error", err)
	}
}

func TestRunnerCompactsByContextBudget(t *testing.T) {
	runner := &Runner{MaxContextChars: 1200}
	messages := []llm.ChatMessage{
		{Role: "system", Content: "system"},
		{Role: "user", Content: "goal"},
		{Role: "assistant", Content: "thinking"},
		{Role: "tool", Content: strings.Repeat("x", 2000)},
		{Role: "assistant", Content: "recent"},
	}
	compacted, _ := runner.compact(context.Background(), messages)
	if messageChars(compacted) > runner.maxContextChars() {
		t.Fatalf("context remains over budget: %d", messageChars(compacted))
	}
	if !strings.Contains(compacted[0].Content, "system") || !strings.Contains(compacted[1].Content, "goal") {
		t.Fatalf("framing messages were lost: %#v", compacted[:2])
	}
}

func TestCompactMessagesKeepsNewestTurnsAndStructuredHistorySummary(t *testing.T) {
	messages := []llm.ChatMessage{{Role: "system", Content: "system frame"}}
	for i := 0; i < 18; i++ {
		messages = append(messages,
			llm.ChatMessage{Role: "user", Content: fmt.Sprintf("user turn %02d details", i)},
			llm.ChatMessage{Role: "assistant", Content: fmt.Sprintf("assistant turn %02d", i)},
		)
	}
	compacted, changed := CompactMessages(messages, 600, false)
	if !changed {
		t.Fatal("large multi-turn transcript was not compacted")
	}
	if messageChars(compacted) > 600 {
		t.Fatalf("compacted transcript exceeds budget: %d", messageChars(compacted))
	}
	if compacted[0].Role != "system" || compacted[0].Content != "system frame" {
		t.Fatalf("system framing must stay pinned and untouched: %#v", compacted[0])
	}
	if compacted[1].Role != "user" || compacted[1].Content != "user turn 00 details" {
		t.Fatalf("original goal must stay pinned: %#v", compacted[1])
	}
	if !isMemoryMessage(compacted[2]) {
		t.Fatalf("working memory must follow the goal: %#v", compacted[2])
	}
	if !strings.Contains(compacted[len(compacted)-1].Content, "17") {
		t.Fatalf("newest turn was not retained: %#v", compacted)
	}
	messages[0].Content = "mutated after compaction"
	if strings.Contains(compacted[0].Content, "mutated after") {
		t.Fatal("CompactMessages returned an aliased transcript")
	}
}

func TestCompactMessagesPreservesToolCallPairsWithoutOrphans(t *testing.T) {
	messages := []llm.ChatMessage{{Role: "system", Content: "system"}}
	for i := 0; i < 10; i++ {
		messages = append(messages,
			llm.ChatMessage{Role: "user", Content: fmt.Sprintf("request-%d", i)},
			llm.ChatMessage{Role: "assistant", Content: "use tool", ToolCalls: []llm.ToolCall{{ID: fmt.Sprintf("call-%d", i), Name: "read", Arguments: `{"path":"a"}`}}},
			llm.ChatMessage{Role: "tool", ToolCallID: fmt.Sprintf("call-%d", i), Content: strings.Repeat("result", 80)},
		)
	}
	compacted, _ := CompactMessages(messages, 900, true)
	known := map[string]bool{}
	resolved := map[string]bool{}
	for _, message := range compacted {
		if message.Role == "assistant" {
			for _, call := range message.ToolCalls {
				known[call.ID] = true
			}
		}
		if message.Role == "tool" {
			if !known[message.ToolCallID] || resolved[message.ToolCallID] {
				t.Fatalf("orphan/duplicate tool result: %#v", message)
			}
			resolved[message.ToolCallID] = true
		}
	}
	if messageChars(compacted) > 900 {
		t.Fatalf("tool transcript exceeds budget: %d", messageChars(compacted))
	}
}

func TestContextOverflowErrorIsDetected(t *testing.T) {
	for _, text := range []string{"HTTP 400: context_length_exceeded", "prompt is too long", "maximum context window exceeded", "token limit reached"} {
		if !isContextOverflowError(errors.New(text)) {
			t.Fatalf("overflow text %q was not detected", text)
		}
	}
	if isContextOverflowError(errors.New("authentication failed")) {
		t.Fatal("auth error was misclassified as context overflow")
	}
}

func TestRunnerRejectsEmptyToolCallIDAndResolvesTranscript(t *testing.T) {
	provider := &sequenceProvider{toolName: "reader", toolArgs: `{}`}
	tool := &testTool{name: "reader", effects: policy.Effects{policy.EffectRead}}
	reg := NewRegistry()
	reg.Register(tool)
	// Missing provider IDs are rejected before execution. The recovery
	// transcript still needs an unambiguous result ID for the repair request.
	provider = &sequenceProvider{toolName: "reader", toolArgs: `{}`}
	wrapped := llm.ProviderFunc(func(ctx context.Context, messages []llm.ChatMessage, tools []llm.ToolSpec) (*llm.Turn, error) {
		if provider.calls == 0 {
			provider.calls++
			return &llm.Turn{ToolCalls: []llm.ToolCall{{Name: "reader", Arguments: `{}`}}}, nil
		}
		provider.calls++
		for _, message := range messages {
			if message.Role == "tool" && strings.HasPrefix(message.ToolCallID, "xbai-rejected-") && strings.Contains(message.Content, "error:") {
				return &llm.Turn{Content: "done"}, nil
			}
		}
		return &llm.Turn{Content: "done"}, nil
	})
	if _, err := (&Runner{Provider: wrapped, Tools: reg}).Run(context.Background(), "system", "goal", models.Scope{}); err != nil {
		t.Fatal(err)
	}
	if tool.called {
		t.Fatal("tool with empty model call id was executed")
	}
}

func TestRunnerRejectsDuplicateToolCallIDsAndResolvesTranscript(t *testing.T) {
	first := &testTool{name: "first", effects: policy.Effects{policy.EffectRead}}
	second := &testTool{name: "second", effects: policy.Effects{policy.EffectRead}}
	reg := NewRegistry()
	reg.Register(first)
	reg.Register(second)
	calls := 0
	provider := llm.ProviderFunc(func(_ context.Context, messages []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		if calls == 1 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{
				{ID: "duplicate", Name: "first", Arguments: `{}`},
				{ID: "duplicate", Name: "second", Arguments: `{}`},
			}}, nil
		}
		for _, message := range messages {
			if message.Role == "assistant" && len(message.ToolCalls) == 2 {
				if message.ToolCalls[0].ID == message.ToolCalls[1].ID || !strings.HasPrefix(message.ToolCalls[1].ID, "xbai-rejected-") {
					t.Fatalf("rejected tool call IDs cannot match unique error results: %#v", message.ToolCalls)
				}
			}
		}
		return &llm.Turn{Content: "done"}, nil
	})
	if _, err := (&Runner{Provider: provider, Tools: reg, LLMRetries: -1}).Run(context.Background(), "system", "goal", models.Scope{}); err != nil {
		t.Fatal(err)
	}
	if first.called || second.called {
		t.Fatal("a tool in the duplicate-ID batch was executed")
	}
}

type cancelTool struct {
	name   string
	cancel context.CancelFunc
	called bool
}

func (t *cancelTool) Spec() llm.ToolSpec { return llm.ToolSpec{Name: t.name} }
func (t *cancelTool) Active() bool       { return false }
func (t *cancelTool) Effects() policy.Effects {
	return policy.Effects{policy.EffectRead}
}
func (t *cancelTool) Call(context.Context, string, models.Scope) (string, error) {
	t.called = true
	if t.cancel != nil {
		t.cancel()
	}
	return "first result", nil
}

func TestRunnerStopsRemainingToolCallsAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := &cancelTool{name: "first", cancel: cancel}
	second := &testTool{name: "second", effects: policy.Effects{policy.EffectRead}}
	reg := NewRegistry()
	reg.Register(first)
	reg.Register(second)
	calls := 0
	provider := llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		if calls != 1 {
			t.Fatalf("provider called after cancellation: %d", calls)
		}
		return &llm.Turn{ToolCalls: []llm.ToolCall{
			{ID: "first-call", Name: "first", Arguments: `{}`},
			{ID: "second-call", Name: "second", Arguments: `{}`},
		}}, nil
	})
	runner := &Runner{
		Provider: provider,
		Tools:    reg,
		Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
			return policy.Decision{Allowed: true}, nil
		}),
		LLMRetries: -1,
	}
	_, err := runner.Run(ctx, "system", "goal", models.Scope{})
	if err != context.Canceled {
		t.Fatalf("run error = %v, want context canceled", err)
	}
	if !first.called {
		t.Fatal("first tool was not called")
	}
	if second.called {
		t.Fatal("remaining tool call executed after cancellation")
	}
}

func TestRunnerFullCheckpointSurvivesProviderCompaction(t *testing.T) {
	tool := &testTool{name: "reader", effects: policy.Effects{policy.EffectRead}}
	reg := NewRegistry()
	reg.Register(tool)
	var calls int
	var latestWorking, latestFull []llm.ChatMessage
	provider := llm.ProviderFunc(func(_ context.Context, _ []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		if calls <= 28 {
			return &llm.Turn{
				Content: fmt.Sprintf("round %02d", calls),
				ToolCalls: []llm.ToolCall{{
					ID: fmt.Sprintf("call-%02d", calls), Name: "reader", Arguments: `{}`,
				}},
			}, nil
		}
		return &llm.Turn{Content: "final answer"}, nil
	})
	runner := &Runner{
		Provider: provider,
		Tools:    reg,
		Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
			return policy.Decision{Allowed: true}, nil
		}),
		MaxSteps:        32,
		MaxContextChars: 700,
		LLMRetries:      -1,
		Checkpoint:      func(messages []llm.ChatMessage) { latestWorking = messages },
		FullCheckpoint:  func(messages []llm.ChatMessage) { latestFull = messages },
	}
	final, err := runner.Run(context.Background(), "system", "keep the whole history", models.Scope{})
	if err != nil || final != "final answer" {
		t.Fatalf("run final=%q err=%v", final, err)
	}
	if len(latestFull) <= len(latestWorking) {
		t.Fatalf("full checkpoint was compacted in place: full=%d working=%d", len(latestFull), len(latestWorking))
	}
	if !containsMessageText(latestFull, "round 01") || !containsMessageText(latestFull, "final answer") {
		t.Fatalf("full checkpoint lost early or final history: %#v", latestFull)
	}
	if messageChars(latestWorking) > 700 {
		t.Fatalf("provider working checkpoint exceeds budget: %d", messageChars(latestWorking))
	}
}

func containsMessageText(messages []llm.ChatMessage, want string) bool {
	for _, message := range messages {
		if strings.Contains(message.Content, want) {
			return true
		}
	}
	return false
}

func TestRecoverPendingToolCallsAddsSyntheticResults(t *testing.T) {
	messages := []llm.ChatMessage{
		{Role: "system", Content: "system"},
		{Role: "assistant", ToolCalls: []llm.ToolCall{{ID: "pending-1", Name: "read", Arguments: `{}`}, {ID: "done-1", Name: "read", Arguments: `{}`}}},
		{Role: "tool", ToolCallID: "done-1", Content: "ok"},
	}
	got := recoverPendingToolCalls(messages)
	if len(got) != 4 || got[3].ToolCallID != "pending-1" || !strings.Contains(got[3].Content, "interrupted") {
		t.Fatalf("recovered transcript = %#v", got)
	}
}

func TestRunnerRejectsInvalidToolArgumentsBeforeCall(t *testing.T) {
	tool := &testTool{name: "reader", effects: policy.Effects{policy.EffectRead}}
	reg := NewRegistry()
	reg.Register(tool)
	calls := 0
	provider := llm.ProviderFunc(func(_ context.Context, messages []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		if calls == 1 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "bad", Name: "reader", Arguments: "{"}}}, nil
		}
		for _, message := range messages {
			if message.Role == "tool" && strings.Contains(message.Content, "valid JSON") {
				return &llm.Turn{Content: "recovered"}, nil
			}
		}
		return &llm.Turn{Content: "done"}, nil
	})
	if _, err := (&Runner{Provider: provider, Tools: reg, LLMRetries: -1}).Run(context.Background(), "system", "goal", models.Scope{}); err != nil {
		t.Fatal(err)
	}
	if tool.called {
		t.Fatal("tool was called with invalid JSON arguments")
	}
}

func TestUnknownActiveLegacyToolRemainsUnknown(t *testing.T) {
	tool := &legacyTool{name: "unclassified_active", active: true}
	effects := ToolEffects(tool, `{}`)
	if !effects.Contains(policy.EffectUnknown) {
		t.Fatalf("effects = %#v; unknown active tools must stay fail-closed", effects)
	}
}

type legacyTool struct {
	name   string
	active bool
}

func (t *legacyTool) Spec() llm.ToolSpec { return llm.ToolSpec{Name: t.name} }
func (t *legacyTool) Active() bool       { return t.active }
func (t *legacyTool) Call(context.Context, string, models.Scope) (string, error) {
	return "ok", nil
}
