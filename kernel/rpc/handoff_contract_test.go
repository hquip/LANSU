package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"iter"
	"sync/atomic"
	"testing"
	"time"

	"xbai/llm"
	"xbai/session"
)

type blockingRPCTestProvider struct {
	calls atomic.Int32
	block chan struct{}
	err   error
}

func (p *blockingRPCTestProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	p.calls.Add(1)
	if p.err != nil {
		return llm.ChatMessage{}, "", llm.TokenUsage{}, p.err
	}
	if p.block != nil {
		select {
		case <-p.block:
		case <-ctx.Done():
			return llm.ChatMessage{}, "", llm.TokenUsage{}, ctx.Err()
		}
	}
	return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{}, nil
}

func (p *blockingRPCTestProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, u, err := p.Complete(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: msg.Text()}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: u}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestRPCImmediateAbortAfterAcceptedCancelsTurn(t *testing.T) {
	prov := &blockingRPCTestProvider{block: make(chan struct{})}
	sess := session.NewSession(session.Options{
		Provider:               prov,
		MaxTurns:               2,
		DisableBackgroundTasks: true,
	})
	defer sess.Close()

	clientR, serverW := io.Pipe()
	serverR, clientW := io.Pipe()
	srv := NewServer(sess, serverR, serverW)

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- srv.Serve(context.Background())
		_ = serverW.Close()
	}()

	frames := make(chan map[string]any, 64)
	go func() {
		sc := bufio.NewScanner(clientR)
		for sc.Scan() {
			var obj map[string]any
			if json.Unmarshal(sc.Bytes(), &obj) == nil {
				frames <- obj
			}
		}
		close(frames)
	}()

	send := func(r Request) {
		raw, _ := json.Marshal(r)
		_, _ = clientW.Write(append(raw, '\n'))
	}

	// Send prompt AND immediately follow with abort in back-to-back JSONL frames.
	send(Request{ID: "p1", Type: "prompt", Message: "long blocking work"})
	send(Request{ID: "a1", Type: "abort", Reason: "immediate_cancel"})

	var sawAbortResp, sawTurnEnd bool
	deadline := time.After(3 * time.Second)
	for !(sawAbortResp && sawTurnEnd) {
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatalf("stream closed prematurely")
			}
			if f["type"] == "response" && f["id"] == "a1" {
				sawAbortResp = true
				data, _ := f["data"].(map[string]any)
				if data["aborted"] != true {
					t.Fatalf("expected immediate abort to report aborted=true, got %+v", f)
				}
			}
			if f["type"] == "event" && f["event"] == "turn_end" {
				sawTurnEnd = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for immediate abort to settle turn (sawAbort=%v sawEnd=%v)", sawAbortResp, sawTurnEnd)
		}
	}

	send(Request{ID: "s1", Type: "shutdown"})
	_ = clientW.Close()
	if err := <-doneCh; err != nil {
		t.Fatalf("Serve: %v", err)
	}
}

func TestRPCFailedTurnDoesNotDrainFollowUpOrPromoteSteer(t *testing.T) {
	prov := &blockingRPCTestProvider{err: errors.New("upstream 500")}
	sess := session.NewSession(session.Options{
		Provider:               prov,
		MaxTurns:               2,
		NonStreaming:           true,
		DisableBackgroundTasks: true,
	})
	defer sess.Close()
	// Pre-enqueue both a steer and a follow_up before the failing prompt.
	sess.Steer("leftover steer should be cleared")
	sess.FollowUp("follow up should NOT run after failure")

	clientR, serverW := io.Pipe()
	serverR, clientW := io.Pipe()
	srv := NewServer(sess, serverR, serverW)

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- srv.Serve(context.Background())
		_ = serverW.Close()
	}()

	frames := make(chan map[string]any, 64)
	go func() {
		sc := bufio.NewScanner(clientR)
		for sc.Scan() {
			var obj map[string]any
			if json.Unmarshal(sc.Bytes(), &obj) == nil {
				frames <- obj
			}
		}
		close(frames)
	}()

	send := func(r Request) {
		raw, _ := json.Marshal(r)
		_, _ = clientW.Write(append(raw, '\n'))
	}
	send(Request{ID: "p1", Type: "prompt", Message: "trigger failure"})

	turnEnds := 0
	deadline := time.After(3 * time.Second)
	for turnEnds < 1 {
		select {
		case f := <-frames:
			if f["type"] == "event" && f["event"] == "turn_end" {
				turnEnds++
			}
		case <-deadline:
			t.Fatalf("timed out waiting for failed turn_end")
		}
	}
	send(Request{ID: "s1", Type: "shutdown"})
	_ = clientW.Close()
	if err := <-doneCh; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if calls := prov.calls.Load(); calls != 1 {
		t.Fatalf("expected exactly 1 model attempt (no steer promotion or follow-up after failure), got %d", calls)
	}
	if ps, pf := sess.Control().Pending(); ps != 0 || pf != 1 {
		t.Fatalf("expected leftover steer cleared (0) and follow-up paused (1), got steer=%d follow=%d", ps, pf)
	}
}

func TestRPCConcurrentFinishAndFollowUpNeverStrands(t *testing.T) {
	const totalPrompts = 10
	prov := &blockingRPCTestProvider{}
	sess := session.NewSession(session.Options{
		Provider:               prov,
		MaxTurns:               2,
		NonStreaming:           true,
		DisableBackgroundTasks: true,
	})
	defer sess.Close()

	clientR, serverW := io.Pipe()
	serverR, clientW := io.Pipe()
	srv := NewServer(sess, serverR, serverW)

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- srv.Serve(context.Background())
		_ = serverW.Close()
	}()

	frames := make(chan map[string]any, 256)
	go func() {
		sc := bufio.NewScanner(clientR)
		for sc.Scan() {
			var obj map[string]any
			if json.Unmarshal(sc.Bytes(), &obj) == nil {
				frames <- obj
			}
		}
		close(frames)
	}()

	send := func(r Request) {
		raw, _ := json.Marshal(r)
		_, _ = clientW.Write(append(raw, '\n'))
	}

	// Send rapid prompts with tiny staggered delays so some land while busy
	// (enqueuing follow_up) and others race directly with turn completion.
	go func() {
		for i := 0; i < totalPrompts; i++ {
			send(Request{
				ID:                "p-" + string(rune('a'+i)),
				Type:              "prompt",
				Message:           "work item",
				StreamingBehavior: "follow_up",
			})
			time.Sleep(2 * time.Millisecond)
		}
	}()

	// Wait until all 10 prompts have been executed (either via Runner's in-session
	// follow_up loop or via RPC runTurn's boundary handoff) and the final turn
	// reaches turn_end with empty queues.
	turnStarts := 0
	turnEnds := 0
	followUps := 0
	deadline := time.After(8 * time.Second)
	for !(turnStarts+followUps >= totalPrompts && turnEnds >= turnStarts && turnEnds > 0) {
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatalf("RPC stream closed early (starts=%d followUps=%d ends=%d calls=%d)", turnStarts, followUps, turnEnds, prov.calls.Load())
			}
			if f["type"] == "event" {
				switch f["event"] {
				case "turn_start":
					turnStarts++
				case "follow_up":
					followUps++
				case "turn_end":
					turnEnds++
				}
			}
		case <-deadline:
			t.Fatalf("timed out: stranded prompts — starts=%d followUps=%d ends=%d calls=%d", turnStarts, followUps, turnEnds, prov.calls.Load())
		}
	}

	send(Request{ID: "s1", Type: "shutdown"})
	_ = clientW.Close()
	if err := <-doneCh; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if calls := prov.calls.Load(); calls != totalPrompts {
		t.Fatalf("expected all %d prompts executed with zero stranded messages, got %d", totalPrompts, calls)
	}
	if ps, pf := sess.Control().Pending(); ps != 0 || pf != 0 {
		t.Fatalf("expected zero remaining queued items, got steer=%d follow=%d", ps, pf)
	}
}
