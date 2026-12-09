package session_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"xbai/hook"
	"xbai/llm"
	"xbai/permission"
	session "xbai/session"
	"xbai/tool"
	"xbai/transcript"
)

func TestStaticPrefixPreservedWhenDynamicReminderChangesEveryTurn(t *testing.T) {
	turnNo := 0
	var firstMsgPerTurn []string
	var lastMsgPerTurn []string

	faux := llm.NewFauxProvider(
		llm.FauxStep{
			Handle: func(_ context.Context, call llm.FauxCall) (*llm.FauxStep, error) {
				firstMsgPerTurn = append(firstMsgPerTurn, call.Messages[0].Content)
				lastMsgPerTurn = append(lastMsgPerTurn, call.Messages[len(call.Messages)-1].Content)
				return &llm.FauxStep{Model: "m", Deltas: []string{"reply-1"}}, nil
			},
		},
		llm.FauxStep{
			Handle: func(_ context.Context, call llm.FauxCall) (*llm.FauxStep, error) {
				firstMsgPerTurn = append(firstMsgPerTurn, call.Messages[0].Content)
				lastMsgPerTurn = append(lastMsgPerTurn, call.Messages[len(call.Messages)-1].Content)
				return &llm.FauxStep{Model: "m", Deltas: []string{"reply-2"}}, nil
			},
		},
	)

	s := session.NewSession(session.Options{
		Provider:               faux.RequestProvider(),
		WorkingDir:             t.TempDir(),
		DisableBackgroundTasks: true,
		MaxTurns:               3,
		SystemReminderFunc: func() string {
			turnNo++
			return fmt.Sprintf("live-counter=%d", turnNo)
		},
	})
	defer s.Close()

	for _, prompt := range []string{"first", "second"} {
		for _, err := range s.Prompt(context.Background(), prompt) {
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	if len(firstMsgPerTurn) != 2 {
		t.Fatalf("expected 2 model calls, got %d", len(firstMsgPerTurn))
	}
	if firstMsgPerTurn[0] != firstMsgPerTurn[1] {
		t.Fatalf("Messages[0] changed across turns and broke KV prefix cache!\n[0]=%q\n[1]=%q", firstMsgPerTurn[0], firstMsgPerTurn[1])
	}
	if strings.Contains(firstMsgPerTurn[0], "live-counter") {
		t.Fatalf("dynamic reminder leaked into static Messages[0]: %q", firstMsgPerTurn[0])
	}
	if !strings.Contains(lastMsgPerTurn[0], "live-counter=1") || !strings.Contains(lastMsgPerTurn[1], "live-counter=2") {
		t.Fatalf("expected dynamic reminders appended at tail, got %+v", lastMsgPerTurn)
	}
}

func TestDeadEndGuardAutoRewindsWithSummary(t *testing.T) {
	store := transcript.NewStore(t.TempDir())
	faux := llm.NewFauxProvider(
		llm.FauxStep{Model: "m", Deltas: []string{"found /api/orders endpoint"}},
		llm.FauxStep{Model: "m", Deltas: []string{"403 Forbidden blocked by WAF attempt 1"}},
		llm.FauxStep{Model: "m", Deltas: []string{"403 Forbidden blocked by WAF attempt 2"}},
		llm.FauxStep{Model: "m", Deltas: []string{"fresh angle succeeded"}},
	)
	s := session.NewSession(session.Options{
		SessionID:              "sess-deadend",
		Provider:               faux.RequestProvider(),
		Transcript:             store,
		WorkingDir:             t.TempDir(),
		DisableBackgroundTasks: true,
		MaxTurns:               3,
	})
	defer s.Close()

	guard := session.NewDeadEndGuard(session.DeadEndPolicy{MaxStalledTurns: 2})
	run := func(msg string) string {
		var out string
		for ev, err := range s.Prompt(context.Background(), msg) {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Terminal != nil {
				out = ev.Terminal.Text
			}
		}
		return out
	}

	r1 := run("enumerate endpoints")
	_, rewound, err := guard.ObserveTurn(context.Background(), s, r1, true)
	if err != nil || rewound {
		t.Fatalf("turn 1 should mark good without rewind")
	}
	goodLeaf := s.LeafID()

	r2 := run("try payload 1")
	_, rewound, err = guard.ObserveTurn(context.Background(), s, r2, false)
	if err != nil || rewound {
		t.Fatalf("turn 2 should not rewind yet (1/2)")
	}

	r3 := run("try payload 2")
	sw, rewound, err := guard.ObserveTurn(context.Background(), s, r3, false)
	if err != nil || !rewound || sw == nil {
		t.Fatalf("turn 3 should trigger automatic branch rewind: sw=%+v rewound=%v err=%v", sw, rewound, err)
	}
	if sw.TargetEntryID != goodLeaf || sw.AbandonedCount != 4 || !strings.Contains(sw.Summary, "403 Forbidden") {
		t.Fatalf("unexpected rewind result: %+v", sw)
	}
	if guard.Rewinds() != 1 {
		t.Fatalf("expected 1 rewind recorded, got %d", guard.Rewinds())
	}
}

func TestVerifyFreshEyeAndEvidenceSettleGate(t *testing.T) {
	probe := tool.Define(tool.Definition{
		Name:     "verify_http",
		Schema:   map[string]any{"type": "object"},
		ReadOnly: func(json.RawMessage) bool { return true },
		Execute: func(_ context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			return tool.Text("HTTP/1.1 200 OK\n{\"owner\":\"other_user_42\"}"), nil
		},
	})

	faux := llm.NewFauxProvider(
		llm.FauxStep{Model: "v", ToolCalls: []llm.ToolCall{{ID: "tc_v", Name: "verify_http", Arguments: `{}`}}},
		llm.FauxStep{Model: "v", Deltas: []string{"VERDICT: VERIFIED\nObserved other_user_42 record returned with 200 OK."}},
	)

	verdict, err := session.VerifyFreshEye(context.Background(), session.FreshEyeOptions{
		Provider:       faux.RequestProvider(),
		Tools:          []tool.Tool{probe},
		PermissionMode: permission.ModeTrusted,
		WorkingDir:     t.TempDir(),
	}, session.VerificationClaim{
		Title:             "Order IDOR",
		Target:            "https://app.test/api/orders/42",
		Hypothesis:        "User A can read User B order",
		ReproductionSteps: "GET /api/orders/42 with User A token",
		ExpectedEvidence:  "HTTP 200 containing owner other_user_42",
	})
	if err != nil {
		t.Fatalf("VerifyFreshEye err: %v", err)
	}
	if verdict.Status != session.VerdictVerified || !strings.Contains(verdict.RawText, "other_user_42") {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}

	// EvidenceSettleInterceptor vetoes when required evidence is missing
	reg := hook.NewExtensionRegistry()
	if err := reg.AddInterceptor(session.NewEvidenceSettleInterceptor("idor-gate", func(req hook.SettleRequest) []string {
		if !strings.Contains(req.Final, "fresh_eye=VERIFIED") {
			return []string{"independent fresh-eye verification proof"}
		}
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	h := reg.BuildHooks()
	if dec := h.RunBeforeSettle(context.Background(), hook.SettleRequest{Final: "unverified claim"}); !dec.Continue {
		t.Fatalf("expected settle gate veto")
	}
	if dec := h.RunBeforeSettle(context.Background(), hook.SettleRequest{Final: "confirmed fresh_eye=VERIFIED"}); dec.Continue {
		t.Fatalf("expected settle gate pass")
	}
}
