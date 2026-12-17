package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lansu/db"
	"lansu/guard"
	"lansu/intercept"
	"xbai/llm"
	session "xbai/session"
	actool "xbai/tool"
)

type stubProvider struct {
	call func(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error)
}

func (p stubProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, usage, err := p.call(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		if text := msg.Text(); text != "" {
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: text}, nil) {
				return
			}
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: usage}, nil)
	}
}
func (p stubProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	return p.call(ctx, req)
}

func TestClaudeSDKControllerEnforcesShellAndWebFetchBoundary(t *testing.T) {
	base := append(actool.DefaultTools(),
		actool.Define(actool.Definition{Name: "WebFetch", Schema: map[string]any{"type": "object"}}),
		actool.Define(actool.Definition{Name: "shell_exec", Schema: map[string]any{"type": "object"}}),
		actool.Define(actool.Definition{Name: "list_tasks", Schema: map[string]any{"type": "object"}}),
	)
	tools, def := enforceAgentRole("claude_sdk", base, DeferredInfo{
		Deferred:    []string{"Bash", "WebFetch", "list_tasks"},
		GlobalNames: []string{"shell_exec", "list_tasks"},
	})
	seen := map[string]bool{}
	for _, item := range tools {
		seen[item.Spec().Name] = true
	}
	for _, forbidden := range []string{"Bash", "WebFetch", "shell_exec"} {
		if seen[forbidden] {
			t.Fatalf("claude_sdk controller must not receive %s", forbidden)
		}
	}
	if !seen["Read"] || !seen["list_tasks"] {
		t.Fatalf("claude_sdk controller lost expected workspace/control tools: %+v", seen)
	}
	if len(def.Deferred) != 1 || def.Deferred[0] != "list_tasks" {
		t.Fatalf("unexpected deferred tools: %v", def.Deferred)
	}
	if len(def.GlobalNames) != 1 || def.GlobalNames[0] != "list_tasks" {
		t.Fatalf("unexpected global deferred names: %v", def.GlobalNames)
	}
}

func TestWrapupSettlementHonorsExecutionRole(t *testing.T) {
	oldPrompt, oldTurns := WrapupOverride, WrapupMaxTurnsOverride
	t.Cleanup(func() { WrapupOverride, WrapupMaxTurnsOverride = oldPrompt, oldTurns })
	WrapupOverride = func(key string) (string, bool) {
		if key == "pentest" {
			return "custom pentest wrapup", true
		}
		return "", false
	}
	WrapupMaxTurnsOverride = func(key string) (int, bool) {
		if key == "pentest" {
			return 4, true
		}
		return 0, false
	}

	ps := wrapupSettlement("pentest", []string{"Bash"})
	if ps.Prompt != "custom pentest wrapup" || ps.MaxTurns != 4 {
		t.Fatalf("pentest wrapup ignored override: %+v", ps)
	}
	js := wrapupSettlementForTask("js_analyst", []string{"Bash"}, true)
	if strings.Contains(js.Prompt, "report_finding") || strings.Contains(js.Prompt, "insert_assets") {
		t.Fatalf("js_analyst wrapup leaked worker-only tools: %q", js.Prompt)
	}
	if got := js.PromptByReason[session.ReasonTimeout]; !strings.Contains(got, "publish_material_analysis") {
		t.Fatalf("js_analyst timeout wrapup missing analysis instructions: %q", got)
	}
	if got := wrapupSettlement("goals", nil); !strings.Contains(got.Prompt, "set_goals") {
		t.Fatalf("goals wrapup missing set_goals instruction: %q", got.Prompt)
	}
}

func TestChatWrapupSettlementDisablesAutoOrchestrationTools(t *testing.T) {
	st := chatWrapupSettlement("auto")
	if st == nil {
		t.Fatal("expected non-nil auto settlement")
	}
	if st.MaxTurns != 3 {
		t.Fatalf("expected auto settlement MaxTurns=3, got %d", st.MaxTurns)
	}
	if !strings.Contains(st.Prompt, "request_agent_task_review") {
		t.Fatalf("expected auto wrapup prompt to forbid review launches, got %q", st.Prompt)
	}
	disabled := map[string]bool{}
	for _, name := range st.DisabledTools {
		disabled[name] = true
	}
	for _, mustBlock := range []string{
		"start_agent_task",
		"request_agent_task_review",
		"wait_agent_result",
		"wait_agent_updates",
		"get_agent_task",
		"stop_agent_task",
		"delegate_agent",
	} {
		if !disabled[mustBlock] {
			t.Fatalf("expected auto settlement to disable %q, disabled=%v", mustBlock, st.DisabledTools)
		}
	}
	if nonCtrl := chatWrapupSettlement("reporter"); len(nonCtrl.DisabledTools) != 0 {
		t.Fatalf("expected non-controller settlement DisabledTools empty, got %v", nonCtrl.DisabledTools)
	}
}

func TestClaudeRelayRetriesTransientErrors(t *testing.T) {
	var attempts atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		if n == 2 {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "ok", "type": "message", "content": []any{}})
	}))
	defer upstream.Close()

	cfg := ConfigFrom("anthropic", "claude-sonnet-4-6", upstream.URL, "real-key", "")
	cfg.Retry = RetryConfig{ConnectAttempts: 3, ConnectInterval: 5 * time.Millisecond}
	relayURL, token, stop, err := startClaudeRelay(context.Background(), cfg, nil, "sess-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	req, err := http.NewRequest(http.MethodPost, relayURL+"/v1/messages", bytes.NewReader([]byte(`{"model":"ignored","messages":[]}`)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("x-api-key", token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || attempts.Load() != 3 {
		t.Fatalf("status=%d attempts=%d, want 200 after 3 attempts", resp.StatusCode, attempts.Load())
	}

	// ConnectAttempts < 0 disables retries.
	attempts.Store(0)
	cfg.Retry = RetryConfig{ConnectAttempts: -1}
	noRetryURL, noRetryToken, stopNoRetry, err := startClaudeRelay(context.Background(), cfg, nil, "sess-2", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stopNoRetry()
	req2, _ := http.NewRequest(http.MethodPost, noRetryURL+"/v1/messages", bytes.NewReader([]byte(`{"model":"ignored","messages":[]}`)))
	req2.Header.Set("x-api-key", noRetryToken)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadGateway || attempts.Load() != 1 {
		t.Fatalf("no-retry status=%d attempts=%d, want 502 on single attempt", resp2.StatusCode, attempts.Load())
	}
}

func TestDecomposeGoalsHonorsBudgetAndEmitsFailureActivity(t *testing.T) {
	var emitted []db.Activity
	failing := stubProvider{call: func(_ context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		return llm.ChatMessage{}, "", llm.TokenUsage{}, context.DeadlineExceeded
	}}
	out := DecomposeGoalsWithOptions(context.Background(), failing, t.TempDir(), "test goal", "", nil, nil, 99, GoalsOptions{
		NonStreaming: true,
		MaxTurns:     2,
		MaxDuration:  5 * time.Second,
	}, func(a db.Activity) {
		emitted = append(emitted, a)
	})
	if len(out) != 0 {
		t.Fatalf("expected no goals on error, got %+v", out)
	}
	sawErr := false
	for _, a := range emitted {
		if a.IsError && strings.Contains(a.Summary, "目标拆解出错") {
			sawErr = true
		}
	}
	if !sawErr {
		t.Fatalf("expected error activity to be emitted on goal decomposition failure, got %+v", emitted)
	}
}

func TestPlannerClearTaskReleasesTodosAndCompactorState(t *testing.T) {
	comp := NewCompactor(nil, "m")
	comp.lastRun[77] = time.Now()
	p := NewPlanner(nil, "m", t.TempDir(), nil, 200000, 8)
	p.SetCompactor(comp)
	_ = p.todoFor(77)
	p.ClearTask(77)
	p.todoMu.Lock()
	_, todoExists := p.todos[77]
	p.todoMu.Unlock()
	if todoExists {
		t.Fatal("planner todo entry was not cleared")
	}
	comp.mu.Lock()
	_, compExists := comp.lastRun[77]
	comp.mu.Unlock()
	if compExists {
		t.Fatal("compactor lastRun entry was not cleared")
	}
}

func TestChatAgentInjectsConversationTaskContextInDynamicSystem(t *testing.T) {
	oldAugment, oldResolve := ToolAugment, ToolResolve
	ToolAugment, ToolResolve = nil, nil
	t.Cleanup(func() { ToolAugment, ToolResolve = oldAugment, oldResolve })

	var captured llm.CompletionRequest
	prov := stubProvider{call: func(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		captured = req
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("acknowledged")}), "end_turn", llm.TokenUsage{}, nil
	}}
	ca := NewChatAgent(prov, "fixture-model", t.TempDir(), nil, 200000)
	ca.SetNonStreaming(func() bool { return true })
	ctx := WithConversationTaskContext(context.Background(), "authorized scope: local fixture only")
	text, err := ca.Chat(ctx, "auto", "conv-ctx", "hello", 2, 0, false, nil)
	if err != nil || text != "acknowledged" {
		t.Fatalf("text=%q err=%v", text, err)
	}
	if captured.DynamicBoundary <= 0 || captured.DynamicBoundary >= len(captured.System) {
		t.Fatalf("expected dynamic boundary before task context, got boundary=%d len=%d", captured.DynamicBoundary, len(captured.System))
	}
	if !strings.Contains(captured.System[len(captured.System)-1], "authorized scope: local fixture only") {
		t.Fatalf("task context missing from dynamic system segment: %v", captured.System)
	}
	if got := captured.Messages[len(captured.Messages)-1].Text(); got != "hello" {
		t.Fatalf("user message should remain clean, got %q", got)
	}
}

func TestPlannerAndMainAgentGuardHookWiring(t *testing.T) {
	ic := intercept.New(nil)
	g := guard.NewWithInterceptor(ic)
	p := NewPlanner(nil, "m", t.TempDir(), nil, 200000, 8)
	p.SetGuard(g)
	p.SetRunTimeout(2 * time.Minute)
	if p.guard != g || p.runTimeout != 2*time.Minute {
		t.Fatal("planner guard/timeout setters did not store values")
	}
	m := NewMainAgent(nil, "m", t.TempDir(), nil, 200000, 8)
	m.SetGuard(g)
	if m.guard != g {
		t.Fatal("mainagent guard setter did not store value")
	}
}

func TestClaudeRelayAbortsStalledStreamUnderIdleCap(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "event: message_start\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()

	stalls := make(chan error, 1)
	cfg := ConfigFrom("anthropic", "claude-sonnet-4-6", upstream.URL, "real-key", "")
	ctx := llm.WithStreamIdleCap(context.Background(), 100*time.Millisecond)
	relayURL, token, stop, err := startClaudeRelay(ctx, cfg, nil, "sess-stall", func(err error) { stalls <- err })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	req, _ := http.NewRequest(http.MethodPost, relayURL+"/v1/messages", bytes.NewReader([]byte(`{"model":"ignored","messages":[],"stream":true}`)))
	req.Header.Set("x-api-key", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	select {
	case err := <-stalls:
		if !strings.Contains(err.Error(), "llm stream idle timeout") {
			t.Fatalf("stall error = %v, want llm stream idle timeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not abort the stalled stream under the idle cap")
	}
}

func TestClaudeRelayIdleCapResetsOnResponseHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		time.Sleep(150 * time.Millisecond)
		_, _ = io.WriteString(w, "event: message_stop\n\n")
	}))
	defer upstream.Close()

	stalls := make(chan error, 1)
	cfg := ConfigFrom("anthropic", "claude-sonnet-4-6", upstream.URL, "real-key", "")
	ctx := llm.WithStreamIdleCap(context.Background(), 250*time.Millisecond)
	relayURL, token, stop, err := startClaudeRelay(ctx, cfg, nil, "sess-headers", func(err error) { stalls <- err })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	req, _ := http.NewRequest(http.MethodPost, relayURL+"/v1/messages", bytes.NewReader([]byte(`{"model":"ignored","messages":[],"stream":true}`)))
	req.Header.Set("x-api-key", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "message_stop") {
		t.Fatalf("body = %q, want full stream when each wait is under the idle cap", body)
	}
	select {
	case err := <-stalls:
		t.Fatalf("unexpected stall: %v", err)
	default:
	}
}

func TestClaudeRelayHeadersDoNotExtendExplicitFirstByteCap(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer upstream.Close()

	stalls := make(chan error, 1)
	cfg := ConfigFrom("anthropic", "claude-sonnet-4-6", upstream.URL, "real-key", "")
	ctx := llm.WithStreamFirstByteCap(llm.WithStreamIdleCap(context.Background(), time.Second), 350*time.Millisecond)
	relayURL, token, stop, err := startClaudeRelay(ctx, cfg, nil, "sess-first-byte", func(err error) { stalls <- err })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	req, _ := http.NewRequest(http.MethodPost, relayURL+"/v1/messages", bytes.NewReader([]byte(`{"model":"ignored","messages":[],"stream":true}`)))
	req.Header.Set("x-api-key", token)
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	select {
	case err := <-stalls:
		if !strings.Contains(err.Error(), "first-byte timeout") {
			t.Fatalf("stall error = %v, want first-byte timeout", err)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("response headers extended the first-byte deadline: elapsed=%s", elapsed)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not enforce the first-byte cap")
	}
}
