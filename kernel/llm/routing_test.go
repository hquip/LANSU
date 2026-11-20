package llm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
	"xbai/config"
)

func TestFallbackUsesIndependentCredentialsAndRetryAdmission(t *testing.T) {
	var first, second, retries atomic.Int32
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first.Add(1)
		if r.Header.Get("Authorization") != "Bearer primary" {
			t.Error("primary credential changed")
		}
		w.WriteHeader(503)
	}))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		second.Add(1)
		if r.Header.Get("Authorization") != "Bearer fallback" {
			t.Error("parent credential leaked to fallback")
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"model":"backup","choices":[{"message":{"content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`)
	}))
	defer b.Close()
	t.Setenv("XBAI_TEST_FALLBACK", "fallback")
	cfg := config.LLMConfig{Provider: "openai_compatible", Model: "first", BaseURL: a.URL, APIKey: "primary", MaxTokens: 20, ContextWindowTokens: 100, Routing: &config.RoutingConfig{MaxAttempts: 2, BaseDelayMS: 1, Fallbacks: []config.ModelRoute{{Provider: "openai_compatible", Model: "backup", BaseURL: b.URL, APIKeyEnv: "XBAI_TEST_FALLBACK"}}}}
	p, e := NewRoutingProvider(cfg)
	if e != nil {
		t.Fatal(e)
	}
	turn, e := p.Complete(WithRetryAdmission(context.Background(), func() error { retries.Add(1); return nil }), []ChatMessage{{Role: "user", Content: "hi"}}, nil)
	if e != nil || turn.Content != "done" || first.Load() != 1 || second.Load() != 1 || retries.Load() != 1 {
		t.Fatalf("routing turn=%+v err=%v first=%d second=%d retries=%d", turn, e, first.Load(), second.Load(), retries.Load())
	}
	_, e = p.Complete(WithRetryAdmission(context.Background(), func() error { return errors.New("budget fixture exhausted") }), []ChatMessage{{Role: "user", Content: "hi"}}, nil)
	if e == nil || second.Load() != 1 {
		t.Fatal("retry bypassed parent admission")
	}
}

type partialStreamProvider struct{ calls *atomic.Int32 }

func (p partialStreamProvider) Complete(context.Context, []ChatMessage, []ToolSpec) (*Turn, error) {
	p.calls.Add(1)
	return nil, io.ErrUnexpectedEOF
}
func (p partialStreamProvider) CompleteStream(_ context.Context, _ []ChatMessage, _ []ToolSpec, emit func(StreamDelta)) (*Turn, error) {
	p.calls.Add(1)
	emit(StreamDelta{Content: "partial"})
	return nil, io.ErrUnexpectedEOF
}
func TestPartialStreamNeverFailsOver(t *testing.T) {
	var calls atomic.Int32
	p := &RoutingProvider{routes: []routeEntry{{provider: partialStreamProvider{&calls}, cfg: config.LLMConfig{MaxTokens: 10}}}, attempts: 3, delay: time.Millisecond, Cost: &CostLedger{}}
	display := ""
	_, e := p.CompleteStream(context.Background(), nil, nil, func(d StreamDelta) { display += d.Content })
	if !IsFinalModelFailure(e) || calls.Load() != 1 || display != "partial" {
		t.Fatal("partial stream replayed")
	}
}
func TestCostReservationRejectsBeforeCallingProvider(t *testing.T) {
	var calls atomic.Int32
	p := &RoutingProvider{routes: []routeEntry{{provider: ProviderFunc(func(context.Context, []ChatMessage, []ToolSpec) (*Turn, error) {
		calls.Add(1)
		return &Turn{Content: "done", Usage: map[string]any{"prompt_tokens": 10, "completion_tokens": 1}}, nil
	}), cfg: config.LLMConfig{MaxTokens: 100, ContextWindowTokens: 1000}, price: config.Pricing{InputPerMillion: 10, OutputPerMillion: 10}}}, attempts: 1, Cost: &CostLedger{Limit: .001}}
	if _, e := p.Complete(context.Background(), nil, nil); !errors.Is(e, ErrCostLimit) || calls.Load() != 0 {
		t.Fatal("cost cap called provider before rejecting")
	}
	p.Cost.Limit = 1
	ctx := WithCostBudget(context.Background(), .001)
	if _, e := p.Complete(ctx, nil, nil); !errors.Is(e, ErrCostLimit) || calls.Load() != 0 {
		t.Fatal("role bypassed shared cost cap")
	}
}
