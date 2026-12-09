package session_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"xbai/llm"
	"xbai/permission"
	session "xbai/session"
	"xbai/transcript"
)

func TestSessionTreeBranchingResumeAndControlQueue(t *testing.T) {
	store := transcript.NewStore(t.TempDir())
	faux := llm.NewFauxProvider(
		llm.FauxStep{Model: "m1", Deltas: []string{"answer-1"}, Usage: llm.TokenUsage{Input: 20, Output: 10}},
		llm.FauxStep{Model: "m1", Deltas: []string{"deadend-2"}, Usage: llm.TokenUsage{Input: 30, Output: 10}},
		llm.FauxStep{Model: "m1", Deltas: []string{"branch2-answer"}, Usage: llm.TokenUsage{Input: 35, Output: 12}},
	)
	opts := session.Options{
		SessionID:              "sess-branch-1",
		Provider:               faux.RequestProvider(),
		Transcript:             store,
		PermissionMode:         permission.ModeTrusted,
		WorkingDir:             t.TempDir(),
		DisableBackgroundTasks: true,
		MaxTurns:               4,
	}
	s := session.NewSession(opts)
	defer s.Close()

	runPrompt := func(sess *session.Session, text string) *session.Terminal {
		t.Helper()
		var term *session.Terminal
		for ev, err := range sess.Prompt(context.Background(), text) {
			if err != nil {
				t.Fatalf("prompt %q err: %v", text, err)
			}
			if ev.Terminal != nil {
				term = ev.Terminal
			}
		}
		if term == nil {
			t.Fatalf("prompt %q produced no terminal event", text)
		}
		return term
	}

	t1 := runPrompt(s, "question-1")
	if t1.Text != "answer-1" || t1.Metrics == nil {
		t.Fatalf("unexpected t1: %+v", t1)
	}
	leafAfterT1 := s.LeafID()
	if leafAfterT1 == "" {
		t.Fatalf("expected non-empty LeafID after turn 1")
	}

	t2 := runPrompt(s, "deadend-q2")
	if t2.Text != "deadend-2" {
		t.Fatalf("unexpected t2: %+v", t2)
	}

	// Switch back to leafAfterT1 with automatic branch summary
	sw, err := s.SwitchBranch(context.Background(), leafAfterT1, session.BranchOptions{
		Summarize: true,
		Label:     "clean-retry",
	})
	if err != nil {
		t.Fatalf("SwitchBranch: %v", err)
	}
	if sw.AbandonedCount != 2 || !strings.Contains(sw.Summary, "deadend-q2") {
		t.Fatalf("unexpected branch switch result: %+v", sw)
	}

	t3 := runPrompt(s, "fresh-q2")
	if t3.Text != "branch2-answer" {
		t.Fatalf("unexpected t3: %+v", t3)
	}
	leafAfterT3 := s.LeafID()

	// Resume into a brand-new Session instance and verify active branch leaf & messages match!
	resumed := session.NewSession(opts)
	defer resumed.Close()
	if err := resumed.Resume("sess-branch-1"); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if resumed.LeafID() != leafAfterT3 {
		t.Fatalf("resumed leaf mismatch: got %q want %q", resumed.LeafID(), leafAfterT3)
	}
	if msgs := resumed.Messages(); len(msgs) != 5 || msgs[4].Content != "branch2-answer" {
		t.Fatalf("resumed messages mismatch: %+v", msgs)
	}
}

func TestSessionAbortWhileHangingAndRejectsSwitchWhileRunning(t *testing.T) {
	started := make(chan struct{})
	faux := llm.NewFauxProvider(llm.FauxStep{
		Model: "m-hang",
		Hang:  true,
	}).OnCall(func(_ llm.FauxCall) {
		close(started)
	})
	s := session.NewSession(session.Options{
		Provider:               faux.RequestProvider(),
		WorkingDir:             t.TempDir(),
		DisableBackgroundTasks: true,
		MaxTurns:               3,
	})
	defer s.Close()

	termCh := make(chan *session.Terminal, 1)
	go func() {
		var term *session.Terminal
		for ev, _ := range s.Prompt(context.Background(), "block forever") {
			if ev.Terminal != nil {
				term = ev.Terminal
			}
		}
		termCh <- term
	}()

	<-started
	if _, err := s.SwitchBranch(context.Background(), "any", session.BranchOptions{}); err == nil {
		t.Fatalf("expected SwitchBranch to fail while turn is running")
	}
	if !s.Abort("rpc_abort") {
		t.Fatalf("expected s.Abort to return true while running")
	}
	select {
	case term := <-termCh:
		if term == nil {
			t.Fatalf("expected terminal event after abort")
		}
		if term.Reason != session.ReasonAbortedStreaming && term.Reason != session.ReasonAbortedTools {
			t.Fatalf("expected aborted terminal reason, got %q (err=%v)", term.Reason, term.Err)
		}
		if !errors.Is(term.Err, context.Canceled) && !strings.Contains(term.Err.Error(), "aborted") {
			t.Fatalf("unexpected abort error: %v", term.Err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("session did not unwind after Abort")
	}
}
