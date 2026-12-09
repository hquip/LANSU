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

func TestLegacyFlatTranscriptFirstRootSummaryReloadAndResume(t *testing.T) {
	tx := transcript.NewConversationStore(t.TempDir())
	sid := "legacy-root-summary"

	// Seed genuine legacy flat transcript records (no EntryID / no ParentEntryID).
	if err := tx.Append(sid, transcript.Record{
		Kind:    "message",
		Message: &llm.ChatMessage{Role: llm.RoleUser, Content: "old prompt"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Append(sid, transcript.Record{
		Kind:    "message",
		Message: &llm.ChatMessage{Role: llm.RoleAssistant, Content: "old reply"},
	}); err != nil {
		t.Fatal(err)
	}

	// Session 1: Resume legacy history, then perform first-ever SwitchBranch("", Summarize: true).
	s1 := session.NewSession(session.Options{
		Provider:               llm.NewFauxProvider().RequestProvider(),
		Transcript:             tx,
		SessionID:              sid,
		DisableBackgroundTasks: true,
	})
	defer s1.Close()
	if err := s1.Resume(sid); err != nil {
		t.Fatalf("s1.Resume: %v", err)
	}
	if len(s1.Messages()) != 2 {
		t.Fatalf("expected 2 legacy messages, got %d", len(s1.Messages()))
	}
	res, err := s1.SwitchBranch(context.Background(), "", session.BranchOptions{
		Summarize: true,
		Label:     "fresh-root",
	})
	if err != nil {
		t.Fatalf("SwitchBranch root-with-summary: %v", err)
	}
	if res.MessageCount != 1 {
		t.Fatalf("expected 1 active summary message, got %+v", res)
	}

	// Session 2: Reload from disk via Resume -> MUST NOT leak "old prompt" -> run new prompt.
	faux := llm.NewFauxProvider(llm.FauxStep{
		Model:  "resume-m",
		Deltas: []string{"new reply"},
	})
	s2 := session.NewSession(session.Options{
		Provider:               faux.RequestProvider(),
		Transcript:             tx,
		SessionID:              sid,
		DisableBackgroundTasks: true,
	})
	defer s2.Close()
	if err := s2.Resume(sid); err != nil {
		t.Fatalf("s2.Resume: %v", err)
	}
	reloaded := s2.Messages()
	if len(reloaded) != 1 || strings.Contains(reloaded[0].Content, "old prompt") && !strings.Contains(reloaded[0].Content, "[branch summary]") {
		t.Fatalf("s2 reloaded leaked old branch: %+v", reloaded)
	}
	if !strings.HasPrefix(reloaded[0].Content, "[branch summary]") {
		t.Fatalf("expected reloaded[0] to be branch summary, got %q", reloaded[0].Content)
	}

	for _, err := range s2.Prompt(context.Background(), "new prompt") {
		if err != nil {
			t.Fatalf("s2.Prompt: %v", err)
		}
	}

	// Session 3: Resume again -> MUST have [summary, new prompt, new reply] only.
	s3 := session.NewSession(session.Options{
		Provider:               llm.NewFauxProvider().RequestProvider(),
		Transcript:             tx,
		SessionID:              sid,
		DisableBackgroundTasks: true,
	})
	defer s3.Close()
	if err := s3.Resume(sid); err != nil {
		t.Fatalf("s3.Resume: %v", err)
	}
	final := s3.Messages()
	if len(final) != 3 || !strings.HasPrefix(final[0].Content, "[branch summary]") || final[1].Content != "new prompt" || final[2].Content != "new reply" {
		t.Fatalf("unexpected final resumed history: %+v", final)
	}
}
