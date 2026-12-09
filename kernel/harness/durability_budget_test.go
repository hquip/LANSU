package harness

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"xbai/config"
	"xbai/llm"
	models "xbai/scope"
)

type failingControlStore struct {
	saveErr error
	loadErr error
	steer   []string
	follow  []string
}

func (s *failingControlStore) Load() ([]string, []string, error) {
	if s.loadErr != nil {
		return nil, nil, s.loadErr
	}
	return append([]string(nil), s.steer...), append([]string(nil), s.follow...), nil
}

func (s *failingControlStore) Save(steer, followUp []string) error {
	if s.saveErr != nil {
		return s.saveErr
	}
	s.steer = append([]string(nil), steer...)
	s.follow = append([]string(nil), followUp...)
	return nil
}

func TestControlQueueStoreFailureRollsBackAndClaimAckWorks(t *testing.T) {
	store := &failingControlStore{saveErr: errors.New("disk full")}
	q := NewControlQueue()
	if err := q.WithStore(store); err != nil {
		t.Fatalf("unexpected load err: %v", err)
	}
	// Failed save MUST NOT accept item in memory or claim accepted=1.
	n, err := q.SteerCtx(context.Background(), "pivot now")
	if err == nil || n != 0 {
		t.Fatalf("expected save error and count 0, got n=%d err=%v", n, err)
	}
	if ps, pf := q.Pending(); ps != 0 || pf != 0 {
		t.Fatalf("expected empty queue after failed save, got steer=%d follow=%d", ps, pf)
	}
	snap := q.Snapshot()
	if snap.PersistErrors == 0 || snap.LastPersistErr == "" {
		t.Fatalf("expected persist error telemetry recorded, got %+v", snap)
	}

	// Recover store: FollowUpItemCtx commits ThinkingLevel + stable ID and supports Peek/Ack.
	store.saveErr = nil
	n, err = q.FollowUpItemCtx(context.Background(), ControlItem{
		ID:            "item-1",
		Text:          "check idor",
		ThinkingLevel: "high",
	})
	if err != nil || n != 1 {
		t.Fatalf("FollowUpItemCtx failed: n=%d err=%v", n, err)
	}
	// Reload in a fresh ControlQueue to verify metadata durability across restarts.
	q2 := NewControlQueue()
	if err := q2.WithStore(store); err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	peeked, ok := q2.PeekFollowUp()
	if !ok || peeked.ID != "item-1" || peeked.Text != "check idor" || peeked.ThinkingLevel != "high" {
		t.Fatalf("unexpected restored follow-up item: ok=%v item=%+v", ok, peeked)
	}
	// If Ack save fails, item stays intact instead of being silently dropped.
	store.saveErr = errors.New("tx failed")
	if err := q2.AckFollowUpCtx(context.Background(), "item-1"); err == nil {
		t.Fatalf("expected ack failure")
	}
	if _, ok := q2.PeekFollowUp(); !ok {
		t.Fatalf("expected item preserved after failed ack")
	}
	// Once DB recovers, Ack deletes durably.
	store.saveErr = nil
	if err := q2.AckFollowUpCtx(context.Background(), "item-1"); err != nil {
		t.Fatalf("ack failed: %v", err)
	}
	if _, ok := q2.PeekFollowUp(); ok {
		t.Fatalf("expected empty queue after successful ack")
	}
}

func TestContextBudgetBreakdownFailsDeterministicallyWithoutProviderCall(t *testing.T) {
	var calls atomic.Int32
	prov := llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		calls.Add(1)
		return &llm.Turn{Content: "should never run"}, nil
	})
	runner := &Runner{
		Cfg:                 config.LLMConfig{Model: "tiny-10k", MaxTokens: 4096},
		Provider:            prov,
		ContextWindowTokens: 10000,
		FixedPromptTokens:   7000,
		MaxSteps:            2,
		LLMRetries:          3,
	}
	_, err := runner.Run(context.Background(), "sys", "hello", models.Scope{})
	if err == nil {
		t.Fatalf("expected deterministic budget error")
	}
	if !IsContextBudgetError(err) {
		t.Fatalf("expected IsContextBudgetError=true, got %v", err)
	}
	if !strings.Contains(err.Error(), "window=10000") || !strings.Contains(err.Error(), "output_reserve=4096") || !strings.Contains(err.Error(), "system:7000") {
		t.Fatalf("expected detailed breakdown in error, got %q", err.Error())
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("expected 0 provider calls on preflight budget rejection, got %d", got)
	}
	m := runner.Metrics()
	if m.LastBudget == nil || m.LastBudget.WindowTokens != 10000 || m.LastBudget.SystemTokens != 7000 {
		t.Fatalf("expected LastBudget snapshot populated on RunMetrics, got %+v", m.LastBudget)
	}
}

func TestContextBudgetChecksSwitchedRouteNotDefault(t *testing.T) {
	run := func(defaultWindow, switchedWindow int) (int32, error) {
		var calls atomic.Int32
		prov := llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
			calls.Add(1)
			return &llm.Turn{Content: "done"}, nil
		})
		runner := &Runner{
			Cfg:                 config.LLMConfig{Model: "default-route", MaxTokens: 4096},
			Provider:            prov,
			ContextWindowTokens: defaultWindow,
			FixedPromptTokens:   7000,
			MaxSteps:            2,
			LLMRetries:          -1,
			SelectTurnModel: func(context.Context, TurnModelRequest) TurnModelDecision {
				return TurnModelDecision{
					Model:        "switched-route",
					TargetConfig: &config.LLMConfig{Model: "switched-route", ContextWindowTokens: switchedWindow, MaxTokens: 4096},
				}
			},
		}
		_, err := runner.Run(context.Background(), "sys", "hello", models.Scope{})
		if m := runner.Metrics(); m.LastBudget == nil || m.LastBudget.WindowTokens != switchedWindow || m.LastBudget.Model != "switched-route" {
			t.Fatalf("expected LastBudget of the switched route (window=%d), got %+v", switchedWindow, m.LastBudget)
		}
		return calls.Load(), err
	}
	if calls, err := run(10000, 200000); err != nil || calls != 1 {
		t.Fatalf("switch to a larger window must not be rejected by the default route: calls=%d err=%v", calls, err)
	}
	calls, err := run(200000, 10000)
	if !IsContextBudgetError(err) || calls != 0 {
		t.Fatalf("switch to a smaller window must be rejected before the provider call: calls=%d err=%v", calls, err)
	}
}
