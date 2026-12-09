package llm

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestFauxProviderStreamingDropHangTimeoutAndBudgets(t *testing.T) {
	dropErr := errors.New("simulated stream reset")
	faux := NewFauxProvider(
		FauxStep{
			Model:  "faux-1",
			Deltas: []string{"hello ", "world"},
			Usage:  TokenUsage{Input: 120, Output: 30, CacheRead: 40},
		},
		FauxStep{
			Model:           "faux-1",
			Deltas:          []string{"part1 ", "part2 ", "never"},
			DropAfterDeltas: 2,
			DropErr:         dropErr,
		},
		FauxStep{
			Model:   "faux-1",
			Timeout: true,
		},
		FauxStep{
			Model:      "faux-1",
			DeltaDelay: 5 * time.Millisecond,
			Hang:       true,
		},
	).WithBudgets(RouteBudget{Model: "faux-1", ContextWindowTokens: 128000, MaxTokens: 4096})

	if budgets := faux.RouteBudgets(); len(budgets) != 1 || budgets[0].ContextWindowTokens != 128000 {
		t.Fatalf("unexpected budgets: %+v", budgets)
	}

	// Step 1: normal streamed deltas
	var got strings.Builder
	turn, err := faux.CompleteStream(context.Background(), []ChatMessage{UserText("hi")}, nil, func(d StreamDelta) {
		got.WriteString(d.Content)
	})
	if err != nil {
		t.Fatalf("step 1 err: %v", err)
	}
	if got.String() != "hello world" || turn.Content != "hello world" {
		t.Fatalf("unexpected step 1 output: streamed=%q turn=%q", got.String(), turn.Content)
	}
	if u := NormalizeUsage(turn.Usage); u.Input != 120 || u.Output != 30 || u.CacheRead != 40 {
		t.Fatalf("unexpected usage: %+v", u)
	}

	// Step 2: mid-stream drop after 2 deltas
	got.Reset()
	turn, err = faux.CompleteStream(context.Background(), []ChatMessage{UserText("drop")}, nil, func(d StreamDelta) {
		got.WriteString(d.Content)
	})
	if !errors.Is(err, dropErr) {
		t.Fatalf("expected dropErr, got %v", err)
	}
	if got.String() != "part1 part2 " || turn == nil || !turn.Incomplete {
		t.Fatalf("unexpected partial turn after drop: streamed=%q turn=%+v", got.String(), turn)
	}

	// Step 3: scripted timeout
	if _, err := faux.Complete(context.Background(), []ChatMessage{UserText("timeout")}, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}

	// Step 4: hang until canceled
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	_, err = faux.CompleteStream(ctx, []ChatMessage{UserText("hang")}, nil, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected hang to unblock on cancel/timeout, got %v", err)
	}

	if calls := faux.Calls(); len(calls) != 4 {
		t.Fatalf("expected 4 recorded calls, got %d", len(calls))
	}
	if rem := faux.Remaining(); rem != 0 {
		t.Fatalf("expected 0 remaining steps, got %d", rem)
	}
}

func TestFauxProviderRequestProviderStreamAndToolCalls(t *testing.T) {
	faux := NewFauxProvider(
		FauxStep{
			Model:     "faux-req",
			Thinking:  "check input first",
			Signature: "sig-1",
			Deltas:    []string{"checking..."},
			ToolCalls: []ToolCall{{ID: "tc_1", Name: "echo", Arguments: `{"x":1}`}},
			Usage:     TokenUsage{Input: 50, Output: 20},
		},
		FauxStep{
			Model:           "faux-req",
			Deltas:          []string{"cut"},
			DropAfterDeltas: 1,
		},
	)
	rp := faux.RequestProvider()
	acc := NewAccumulator()
	for ev, err := range rp.Stream(context.Background(), CompletionRequest{
		System:   []string{"sys"},
		Messages: []ChatMessage{UserText("run")},
	}) {
		if err != nil {
			t.Fatalf("unexpected stream err: %v", err)
		}
		acc.Add(ev)
	}
	msg := acc.Message()
	if msg.Content != "checking..." || len(msg.ToolCalls) != 1 || msg.ToolCalls[0].ID != "tc_1" {
		t.Fatalf("unexpected accumulated message: %+v", msg)
	}
	if acc.StopReason != "tool_use" {
		t.Fatalf("expected tool_use stop reason, got %q", acc.StopReason)
	}

	// Step 2: default DropErr -> io.ErrUnexpectedEOF
	var streamErr error
	for _, err := range rp.Stream(context.Background(), CompletionRequest{Messages: []ChatMessage{UserText("cut")}}) {
		if err != nil {
			streamErr = err
		}
	}
	if !errors.Is(streamErr, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF, got %v", streamErr)
	}
}
