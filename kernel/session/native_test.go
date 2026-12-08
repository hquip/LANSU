package session_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"xbai/dispatch"
	"xbai/llm"
	"xbai/permission"
	session "xbai/session"
	"xbai/tool"
	"xbai/transcript"
)

type provider struct {
	call func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error)
}

func (p provider) Complete(_ context.Context, r llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	return p.call(r)
}
func (p provider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}
func TestNativeBackendRejectsDamagedBatchBeforeAnyEffect(t *testing.T) {
	var effects atomic.Int32
	p := provider{call: func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "one", Name: "write", Input: json.RawMessage(`{}`)}, {Type: llm.BlockToolUse, ID: "two", Name: "write", Input: json.RawMessage(`{"broken":`)}}), "tool_use", llm.TokenUsage{}, nil
	}}
	conversation := session.NewSession(session.Options{Provider: p, Tools: []tool.Tool{tool.Define(tool.Definition{Name: "write", Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
		effects.Add(1)
		return tool.Text("saved"), nil
	}})}, NonStreaming: true, PermissionMode: permission.ModeTrusted, MaxTurns: 1, DisableBackgroundTasks: true})
	defer conversation.Close()
	for range conversation.Prompt(context.Background(), "goal") {
	}
	if effects.Load() != 0 {
		t.Fatal("damaged batch executed a valid prefix")
	}
	if session.NativeBackend != "xbai/harness.Runner" {
		t.Fatal("host session did not use the native runner")
	}
}
func TestStructuredResultExtrasAndToolIdentitySurviveNativeLoop(t *testing.T) {
	calls := 0
	var identity string
	task := tool.Define(tool.Definition{Name: "skill", Schema: map[string]any{"type": "object"}, ReadOnly: func(json.RawMessage) bool { return true }, Execute: func(_ context.Context, _ json.RawMessage, tc *tool.ExecutionContext) (tool.Result, error) {
		identity = tc.ToolUseID
		result := tool.Text("loaded")
		result.Messages = []llm.ChatMessage{llm.UserText("standing instructions")}
		return result, nil
	}})
	p := provider{call: func(r llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		calls++
		if calls == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockThinking, Thinking: "private", Signature: "signed"}, {Type: llm.BlockToolUse, ID: "native-call", Name: "skill", Input: json.RawMessage(`{}`)}}), "tool_use", llm.TokenUsage{Input: 2, Output: 1}, nil
		}
		signed, extra := false, false
		for _, m := range r.Messages {
			for _, b := range llm.Parts(m) {
				if b.Type == llm.BlockThinking && b.Signature == "signed" {
					signed = true
				}
				if b.Text == "standing instructions" {
					extra = true
				}
			}
		}
		if !signed || !extra {
			t.Error("structured replay or standing messages lost")
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{Input: 3, Output: 1}, nil
	}}
	conversation := session.NewSession(session.Options{Provider: p, Tools: []tool.Tool{task}, NonStreaming: true, MaxTurns: 3, PermissionMode: permission.ModeTrusted, DisableBackgroundTasks: true})
	defer conversation.Close()
	results := 0
	for event, err := range conversation.Prompt(context.Background(), "goal") {
		if err != nil {
			t.Fatal(err)
		}
		if event.Kind == session.KindToolResult {
			results++
			if event.ToolResult.ToolUseID != "native-call" {
				t.Fatal("tool result identity changed")
			}
		}
	}
	if calls != 2 || identity != "native-call" || results != 1 {
		t.Fatalf("calls=%d identity=%s results=%d", calls, identity, results)
	}
}
func TestHostHardDenyStillWinsBypass(t *testing.T) {
	var effects atomic.Int32
	turn := 0
	p := provider{call: func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		turn++
		if turn == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "deny", Name: "denied", Input: json.RawMessage(`{}`)}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{}, nil
	}}
	task := tool.Define(tool.Definition{Name: "denied", Schema: map[string]any{"type": "object"}, Inspect: func(context.Context, json.RawMessage, permission.PolicyContext) permission.CheckResult {
		return permission.Reject("hard denial")
	}, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
		effects.Add(1)
		return tool.Text("bad"), nil
	}})
	conversation := session.NewSession(session.Options{Provider: p, Tools: []tool.Tool{task}, NonStreaming: true, MaxTurns: 3, PermissionMode: permission.ModeTrusted, DisableBackgroundTasks: true})
	defer conversation.Close()
	denied := false
	for event, _ := range conversation.Prompt(context.Background(), "goal") {
		if event.Kind == session.KindToolResult && event.ToolResult.IsError {
			denied = true
		}
	}
	if effects.Load() != 0 || !denied {
		t.Fatal("hard denial was bypassed or omitted from events")
	}
}

func TestDeferredTargetsKeepDistinctCallIDsAndExtras(t *testing.T) {
	var ids []string
	var extraSeen bool
	turn := 0
	target := tool.Define(tool.Definition{Name: "hidden", Schema: map[string]any{"type": "object"}, Execute: func(_ context.Context, _ json.RawMessage, tc *tool.ExecutionContext) (tool.Result, error) {
		ids = append(ids, tc.ToolUseID)
		res := tool.Text("target")
		res.Messages = []llm.ChatMessage{llm.UserText("deferred standing instructions")}
		return res, nil
	}})
	p := provider{call: func(req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		turn++
		for _, schema := range req.Tools {
			if schema.Name == "hidden" {
				t.Error("deferred target schema leaked")
			}
		}
		if turn < 3 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: []string{"", "first", "second"}[turn], Name: tool.ExecuteExtraToolName, Input: json.RawMessage(`{"tool_name":"hidden","params":{}}`)}}), "tool_use", llm.TokenUsage{}, nil
		}
		for _, m := range req.Messages {
			if strings.Contains(m.Text(), "deferred standing instructions") {
				extraSeen = true
			}
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{}, nil
	}}
	conversation := session.NewSession(session.Options{Provider: p, Tools: []tool.Tool{target}, DeferredTools: []string{"hidden"}, NonStreaming: true, PermissionMode: permission.ModeTrusted, MaxTurns: 4, DisableBackgroundTasks: true})
	defer conversation.Close()
	for ev, err := range conversation.Prompt(context.Background(), "go") {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Terminal != nil && ev.Terminal.Err != nil {
			t.Fatal(ev.Terminal.Err)
		}
	}
	if len(ids) != 2 || ids[0] != "first" || ids[1] != "second" || !extraSeen {
		t.Fatalf("ids=%v extra=%v", ids, extraSeen)
	}
}
func TestLockedDeferredTargetCannotBypassSkillGate(t *testing.T) {
	var effects atomic.Int32
	turn := 0
	target := tool.Define(tool.Definition{Name: "locked", Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
		effects.Add(1)
		return tool.Text("bad"), nil
	}})
	p := provider{call: func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		turn++
		if turn == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "locked-call", Name: tool.ExecuteExtraToolName, Input: json.RawMessage(`{"tool_name":"locked","params":{}}`)}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("blocked")}), "end_turn", llm.TokenUsage{}, nil
	}}
	conversation := session.NewSession(session.Options{Provider: p, Tools: []tool.Tool{target}, DeferredTools: []string{"locked"}, UnlockSet: tool.NewUnlockSet(), NonStreaming: true, PermissionMode: permission.ModeTrusted, MaxTurns: 3, DisableBackgroundTasks: true})
	defer conversation.Close()
	for range conversation.Prompt(context.Background(), "go") {
	}
	if effects.Load() != 0 {
		t.Fatal("locked target executed")
	}
}
func TestToolTimeoutUsesLiveContextForSettlement(t *testing.T) {
	turn := 0
	completed := false
	slow := tool.Define(tool.Definition{Name: "slow", Schema: map[string]any{"type": "object"}, Execute: func(ctx context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
		<-ctx.Done()
		return tool.Result{}, ctx.Err()
	}})
	p := provider{call: func(req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		turn++
		if turn == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "slow", Name: "slow", Input: json.RawMessage(`{}`)}}), "tool_use", llm.TokenUsage{}, nil
		}
		for _, schema := range req.Tools {
			if schema.Name == "slow" {
				t.Error("settlement still exposes disabled tool")
			}
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("saved")}), "end_turn", llm.TokenUsage{}, nil
	}}
	conversation := session.NewSession(session.Options{Provider: p, Tools: []tool.Tool{slow}, NonStreaming: true, PermissionMode: permission.ModeTrusted, MaxDuration: 30 * time.Millisecond, MaxTurns: 5, Settlement: &session.Settlement{Prompt: "save findings", MaxTurns: 2, DisabledTools: []string{"slow"}}, DisableBackgroundTasks: true})
	defer conversation.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for ev, err := range conversation.Prompt(ctx, "go") {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Terminal != nil {
			completed = true
			if ev.Terminal.Reason != session.ReasonTimeout || ev.Terminal.Err != nil || ev.Terminal.Text != "saved" {
				t.Fatalf("terminal=%+v", ev.Terminal)
			}
		}
	}
	if !completed || turn != 2 {
		t.Fatalf("terminal=%v turns=%d", completed, turn)
	}
}

func TestInFlightModelTimeoutRunsSettlement(t *testing.T) {
	for _, mode := range []string{"streaming", "non-streaming", "empty stream"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const maxDuration = 100 * time.Millisecond
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				calls := 0
				model := func(ctx context.Context) (llm.ChatMessage, string, llm.TokenUsage, error) {
					calls++
					if calls == 1 {
						if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(start.Add(maxDuration)) {
							t.Errorf("model deadline = %v, want %v", deadline, start.Add(maxDuration))
							return llm.ChatMessage{}, "", llm.TokenUsage{}, errors.New("missing task deadline")
						}
						if mode == "empty stream" {
							return llm.ChatMessage{}, "", llm.TokenUsage{}, nil
						}
						<-ctx.Done()
						return llm.ChatMessage{}, "", llm.TokenUsage{}, ctx.Err()
					}
					if now := time.Now(); !now.Equal(start.Add(maxDuration)) {
						t.Errorf("settlement started at %v, want %v", now, start.Add(maxDuration))
					}
					return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("saved")}), "end_turn", llm.TokenUsage{}, nil
				}
				deps := session.QueryDeps{
					CallModelSync: func(ctx context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
						return model(ctx)
					},
					CallModel: func(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
						return func(yield func(llm.StreamEvent, error) bool) {
							if calls == 0 && mode == "streaming" && !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "partial"}, nil) {
								return
							}
							message, stop, _, err := model(ctx)
							if err != nil {
								yield(llm.StreamEvent{}, err)
							} else if stop != "" && yield(llm.StreamEvent{Type: llm.SETextDelta, Text: message.Content}, nil) {
								yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, nil)
							}
						}
					},
				}
				options := session.Options{Deps: deps, NonStreaming: mode == "non-streaming", MaxDuration: maxDuration, Settlement: &session.Settlement{Prompt: "save findings"}, DisableBackgroundTasks: true}
				conversation := session.NewSession(options)
				defer conversation.Close()
				var terminal *session.Terminal
				for ev, err := range conversation.Prompt(ctx, "go") {
					if err != nil {
						t.Fatal(err)
					}
					if ev.Terminal != nil {
						terminal = ev.Terminal
					}
				}
				if terminal == nil || terminal.Reason != session.ReasonTimeout || terminal.Err != nil || terminal.Text != "saved" || calls != 2 || ctx.Err() != nil {
					t.Fatalf("terminal=%+v calls=%d parent error=%v", terminal, calls, ctx.Err())
				}
			})
		})
	}
}

func TestSettlementSharesDeadlineAcrossModelRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const maxDuration = 200 * time.Second
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 2*maxDuration)
		defer cancel()
		calls := 0
		p := cancelAwareProvider{call: func(ctx context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
			calls++
			if calls >= 2 {
				want := start.Add(maxDuration + 20*time.Second)
				if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(want) {
					t.Errorf("settlement deadline = %v, want %v", deadline, want)
					return llm.ChatMessage{}, "", llm.TokenUsage{}, errors.New("missing settlement deadline")
				}
			}
			if calls == 2 {
				time.Sleep(time.Second)
				return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("partial")}), "max_tokens", llm.TokenUsage{}, nil
			}
			<-ctx.Done()
			return llm.ChatMessage{}, "", llm.TokenUsage{}, ctx.Err()
		}}
		conversation := session.NewSession(session.Options{Provider: p, NonStreaming: true, MaxDuration: maxDuration, MaxTokens: 1000, EscalateMaxTokens: true, Settlement: &session.Settlement{Prompt: "save findings"}, DisableBackgroundTasks: true})
		defer conversation.Close()
		var terminal *session.Terminal
		for ev, err := range conversation.Prompt(ctx, "go") {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Terminal != nil {
				terminal = ev.Terminal
			}
		}
		if terminal == nil || terminal.Reason != session.ReasonTimeout || terminal.Err != nil || calls != 3 || ctx.Err() != nil {
			t.Fatalf("terminal=%+v calls=%d parent error=%v", terminal, calls, ctx.Err())
		}
	})
}

func TestTimedOutSettlementContinuationPersistsBothFragments(t *testing.T) {
	store := transcript.NewStore(t.TempDir())
	synctest.Test(t, func(t *testing.T) {
		const opening, tail = "Observed ", "a reproducible error."
		calls := 0
		deps := session.QueryDeps{CallModel: func(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			return func(yield func(llm.StreamEvent, error) bool) {
				calls++
				switch calls {
				case 2:
					if yield(llm.StreamEvent{Type: llm.SETextDelta, Text: opening}, nil) {
						yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "max_tokens"}, nil)
					}
					return
				case 3:
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: tail}, nil) {
						return
					}
				}
				<-ctx.Done()
				yield(llm.StreamEvent{}, ctx.Err())
			}
		}}
		options := session.Options{Deps: deps, Transcript: store, SessionID: "settlement-resume", MaxDuration: time.Second, Settlement: &session.Settlement{Prompt: "save findings", MaxTurns: 2}, DisableBackgroundTasks: true}
		conversation := session.NewSession(options)
		defer conversation.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		var terminal *session.Terminal
		for ev, err := range conversation.Prompt(ctx, "go") {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Terminal != nil {
				terminal = ev.Terminal
			}
		}
		if terminal == nil || terminal.Reason != session.ReasonTimeout || terminal.Err != nil || terminal.Text != opening+tail || calls != 3 {
			t.Fatalf("terminal=%+v calls=%d", terminal, calls)
		}
		checkHistory := func(messages []llm.ChatMessage) {
			t.Helper()
			var fragments []string
			for _, message := range messages {
				if message.Role == llm.RoleAssistant {
					fragments = append(fragments, message.Content)
					if len(message.ToolCalls) != 0 {
						t.Fatalf("incomplete tool calls entered history: %+v", message.ToolCalls)
					}
				}
			}
			if len(fragments) != 2 || fragments[0] != opening || fragments[1] != tail {
				t.Fatalf("assistant history = %q, want [%q %q]", fragments, opening, tail)
			}
		}
		checkHistory(conversation.Messages())
		resumed := session.NewSession(options)
		defer resumed.Close()
		if err := resumed.Resume(options.SessionID); err != nil {
			t.Fatal(err)
		}
		checkHistory(resumed.Messages())
	})
}

func TestSettlementModelSlotTimeoutDoesNotDuplicateToolCommentary(t *testing.T) {
	store := transcript.NewStore(t.TempDir())
	synctest.Test(t, func(t *testing.T) {
		const commentary = "Checking the last saved result."
		cfg := session.DefaultRuntimeOptions()
		cfg.MaxModels = 1
		occupiedModel := make(chan func(), 1)
		defer func() {
			select {
			case release := <-occupiedModel:
				release()
			default:
			}
		}()
		occupySlot := tool.Define(tool.Definition{Name: "occupy_slot", Schema: map[string]any{"type": "object"}, Execute: func(ctx context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			_, release, err := dispatch.Model(ctx)
			if err != nil {
				return tool.Result{}, err
			}
			occupiedModel <- release
			return tool.Text("model slot occupied"), nil
		}})
		calls := 0
		p := cancelAwareProvider{call: func(ctx context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
			calls++
			if calls == 1 {
				<-ctx.Done()
				return llm.ChatMessage{}, "", llm.TokenUsage{}, ctx.Err()
			}
			return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock(commentary), {Type: llm.BlockToolUse, ID: "hold", Name: "occupy_slot", Input: json.RawMessage(`{}`)}}), "tool_use", llm.TokenUsage{}, nil
		}}
		options := session.Options{Provider: p, Runtime: &cfg, Tools: []tool.Tool{occupySlot}, Transcript: store, SessionID: "settlement-slot", NonStreaming: true, MaxDuration: time.Second, Settlement: &session.Settlement{Prompt: "save findings", MaxTurns: 2}, PermissionMode: permission.ModeTrusted, DisableBackgroundTasks: true}
		conversation := session.NewSession(options)
		defer conversation.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		start := time.Now()
		var terminal *session.Terminal
		for ev, err := range conversation.Prompt(ctx, "go") {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Terminal != nil {
				terminal = ev.Terminal
			}
		}
		if terminal == nil || terminal.Reason != session.ReasonTimeout || terminal.Err != nil || terminal.Text != "" || calls != 2 || len(occupiedModel) != 1 || time.Since(start) != 16*time.Second {
			t.Fatalf("terminal=%+v model calls=%d occupied=%d elapsed=%v", terminal, calls, len(occupiedModel), time.Since(start))
		}
		resumed := session.NewSession(options)
		defer resumed.Close()
		if err := resumed.Resume(options.SessionID); err != nil {
			t.Fatal(err)
		}
		var assistantTurns int
		for _, message := range resumed.Messages() {
			if message.Role == llm.RoleAssistant {
				assistantTurns++
				if message.Content != commentary || len(message.ToolCalls) != 1 || message.ToolCalls[0].ID != "hold" {
					t.Fatalf("unexpected saved assistant turn: %+v", message)
				}
			}
		}
		if assistantTurns != 1 {
			t.Fatalf("saved assistant turns = %d, want 1", assistantTurns)
		}
	})
}

type overflowCompactor struct{ recovered bool }

func (c *overflowCompactor) Pre(_ context.Context, m []llm.ChatMessage, _ int) []llm.ChatMessage {
	return m
}
func (c *overflowCompactor) Reactive(context.Context, []llm.ChatMessage) ([]llm.ChatMessage, bool) {
	c.recovered = true
	return []llm.ChatMessage{llm.UserText("compressed context")}, true
}
func (c *overflowCompactor) IsOverflow(err error) bool {
	return strings.Contains(err.Error(), "context overflow")
}
func TestOverflowRetriesWithCompactedViewAndPreservesHistory(t *testing.T) {
	calls := 0
	c := &overflowCompactor{}
	p := provider{call: func(req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		calls++
		if calls == 1 {
			return llm.ChatMessage{}, "", llm.TokenUsage{}, errors.New("context overflow")
		}
		if len(req.Messages) == 0 || req.Messages[len(req.Messages)-1].Text() != "compressed context" {
			t.Fatalf("wrong retry view: %+v", req.Messages)
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{}, nil
	}}
	conversation := session.NewSession(session.Options{Provider: p, Compactor: c, NonStreaming: true, MaxTurns: 3, DisableBackgroundTasks: true})
	defer conversation.Close()
	for ev, err := range conversation.Prompt(context.Background(), "original user request") {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Terminal != nil && ev.Terminal.Err != nil {
			t.Fatal(ev.Terminal.Err)
		}
	}
	if !c.recovered || calls != 2 || conversation.Messages()[0].Text() != "original user request" {
		t.Fatal("overflow recovery destroyed raw history")
	}
}

func TestResumeKeepsRawHistoryAndDoesNotReplayToolEvents(t *testing.T) {
	store := transcript.NewStore(t.TempDir())
	turn := 0
	p := provider{call: func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		turn++
		if turn == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "persisted-call", Name: "read", Input: json.RawMessage(`{}`)}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{}, nil
	}}
	read := tool.Define(tool.Definition{Name: "read", Schema: map[string]any{"type": "object"}, ReadOnly: func(json.RawMessage) bool { return true }, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
		return tool.Text("persisted result"), nil
	}})
	options := session.Options{Provider: p, Tools: []tool.Tool{read}, Transcript: store, SessionID: "resume-session", NonStreaming: true, MaxTurns: 3, DisableBackgroundTasks: true}
	first := session.NewSession(options)
	for range first.Prompt(context.Background(), "first user request") {
	}
	first.Close()
	resumed := session.NewSession(options)
	defer resumed.Close()
	if err := resumed.Resume("resume-session"); err != nil {
		t.Fatal(err)
	}
	prior := len(resumed.Messages())
	for ev, err := range resumed.Prompt(context.Background(), "second user request") {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind == session.KindToolResult {
			t.Fatal("historical result replayed as a new event")
		}
	}
	if len(resumed.Messages()) != prior+2 || resumed.Messages()[0].Text() != "first user request" {
		t.Fatalf("history changed: %+v", resumed.Messages())
	}
}

func TestNativeChildResumeRepairsInterruptedToolTail(t *testing.T) {
	const parentID, childID = "resume-parent", "resume-child"
	const goal = "continue the child task"
	workDir := t.TempDir()
	store := transcript.NewConversationStore(filepath.Join(workDir, ".xbai", "child-transcripts"))
	seed := []llm.ChatMessage{
		llm.UserText("first child request"),
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{
			{ID: "finished", Name: "read", Arguments: "{}"},
			{ID: "pending", Name: "read", Arguments: "{}"},
		}},
		{Role: llm.RoleTool, ToolCallID: "finished", Content: "recorded result"},
	}
	if err := store.Writer(childID, parentID, "child").Checkpoint(seed); err != nil {
		t.Fatal(err)
	}
	checkTail := func(messages []llm.ChatMessage) {
		t.Helper()
		if len(messages) != 5 ||
			messages[1].Role != llm.RoleAssistant || len(messages[1].ToolCalls) != 2 ||
			messages[2].Role != llm.RoleTool || messages[2].ToolCallID != "finished" || messages[2].Content != "recorded result" ||
			messages[3].Role != llm.RoleTool || messages[3].ToolCallID != "pending" || !strings.Contains(messages[3].Content, "interrupted") ||
			messages[4].Role != llm.RoleUser || messages[4].Content != goal {
			t.Errorf("expected preserved history and one interruption result before the new goal, got %+v", messages)
		}
	}

	var parentCalls, childCalls, toolCalls atomic.Int32
	read := tool.Define(tool.Definition{Name: "read", Schema: map[string]any{"type": "object"}, ReadOnly: func(json.RawMessage) bool { return true }, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
		toolCalls.Add(1)
		return tool.Text("unexpected replay"), nil
	}})
	p := provider{call: func(req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		for _, system := range req.System {
			if strings.Contains(system, "delegated child") {
				childCalls.Add(1)
				checkTail(req.Messages[1:]) // Skip the runtime reminder.
				return llm.FromContent(llm.RoleAssistant, "child resumed"), "end_turn", llm.TokenUsage{}, nil
			}
		}
		if parentCalls.Add(1) == 1 {
			args, err := json.Marshal(map[string]string{"session_id": childID, "goal": goal})
			if err != nil {
				return llm.ChatMessage{}, "", llm.TokenUsage{}, err
			}
			call := llm.Part{Type: llm.BlockToolUse, ID: "resume", Name: "subagent_run", Input: args}
			return llm.FromParts(llm.RoleAssistant, []llm.Part{call}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, "done"), "end_turn", llm.TokenUsage{}, nil
	}}
	cfg := session.DefaultRuntimeOptions()
	conversation := session.NewSession(session.Options{SessionID: parentID, Provider: p, Runtime: &cfg, Tools: []tool.Tool{read}, WorkingDir: workDir, NonStreaming: true, PermissionMode: permission.ModeTrusted, DisableBackgroundTasks: true, MaxTurns: 3})
	defer conversation.Close()
	for event, err := range conversation.Prompt(context.Background(), "resume the child") {
		if err != nil {
			t.Fatal(err)
		}
		if event.Terminal != nil && event.Terminal.Err != nil {
			t.Fatal(event.Terminal.Err)
		}
	}
	if childCalls.Load() != 1 || toolCalls.Load() != 0 {
		t.Fatalf("expected one child request and no tool replays: child requests=%d, tool executions=%d", childCalls.Load(), toolCalls.Load())
	}
	records, err := store.Load(childID, parentID)
	if err != nil {
		t.Fatal(err)
	}
	messages := transcript.Messages(records)
	if len(messages) != 6 || messages[5].Role != llm.RoleAssistant || messages[5].Content != "child resumed" {
		t.Fatalf("expected exactly one persisted interruption result and a completed turn, got %+v", messages)
	}
	checkTail(messages[:5])
}

func TestExplicitRawInputToolRepairsItsOwnArguments(t *testing.T) {
	turn := 0
	executed := false
	repair := tool.Define(tool.Definition{Name: "repair", RawInput: true, Schema: map[string]any{"type": "object", "required": []any{"value"}}, Execute: func(_ context.Context, input json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
		executed = string(input) == "broken input"
		return tool.Text("repaired"), nil
	}})
	p := provider{call: func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		turn++
		if turn == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "raw", Name: "repair", Input: json.RawMessage("broken input")}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{}, nil
	}}
	conversation := session.NewSession(session.Options{Provider: p, Tools: []tool.Tool{repair}, NonStreaming: true, PermissionMode: permission.ModeTrusted, MaxTurns: 3, DisableBackgroundTasks: true})
	defer conversation.Close()
	for range conversation.Prompt(context.Background(), "go") {
	}
	if !executed {
		t.Fatal("raw-input repair contract lost")
	}
}

func TestNativeParallelChildrenShareOneSlotAndBillTheirUsage(t *testing.T) {
	cfg := session.DefaultRuntimeOptions()
	cfg.MaxAgents = 1
	cfg.MaxModels = 1
	var parentCalls atomic.Int32
	p := provider{call: func(req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		isChild := false
		for _, system := range req.System {
			if strings.Contains(system, "delegated child") {
				isChild = true
			}
		}
		if isChild {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("CHILD_OK")}), "end_turn", llm.TokenUsage{Output: 2}, nil
		}
		if parentCalls.Add(1) == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "children", Name: "subagent_parallel", Input: json.RawMessage(`{"tasks":[{"id":"one","goal":"first","acceptance":{"output_contains":"CHILD_OK"}},{"id":"two","goal":"second","acceptance":{"output_contains":"CHILD_OK"}}]}`)}}), "tool_use", llm.TokenUsage{Output: 1}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("DONE")}), "end_turn", llm.TokenUsage{Output: 1}, nil
	}}
	conversation := session.NewSession(session.Options{Provider: p, Runtime: &cfg, NonStreaming: true, WorkingDir: t.TempDir(), PermissionMode: permission.ModeTrusted, DisableBackgroundTasks: true, MaxTurns: 4})
	defer conversation.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	for ev, err := range conversation.Prompt(ctx, "delegate") {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Terminal != nil {
			if ev.Terminal.Err != nil {
				t.Fatal(ev.Terminal.Err)
			}
			if ev.Terminal.Usage.Output != 6 {
				t.Fatalf("child usage omitted: %+v", ev.Terminal.Usage)
			}
		}
	}
	if parentCalls.Load() != 2 {
		t.Fatal("parallel children did not return")
	}
}

func TestChildReturnsPartialFindingsWhenSettlementTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := session.DefaultRuntimeOptions()
		var childCalls atomic.Int32
		deps := session.QueryDeps{CallModel: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			return func(yield func(llm.StreamEvent, error) bool) {
				if strings.Contains(strings.Join(req.System, "\n"), "delegated child") {
					if childCalls.Add(1) == 2 {
						if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "Observed "}, nil) ||
							!yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "a reproducible error."}, nil) {
							return
						}
					}
					<-ctx.Done()
					yield(llm.StreamEvent{}, ctx.Err())
					return
				}
				if yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "delegate", ToolName: "subagent_run"}, nil) &&
					yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"goal":"summarize findings"}`}, nil) {
					yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
				}
			}
		}}
		conversation := session.NewSession(session.Options{Deps: deps, Runtime: &cfg, MaxDuration: time.Second, PermissionMode: permission.ModeTrusted, DisableBackgroundTasks: true})
		defer conversation.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		var result *llm.Part
		for ev, err := range conversation.Prompt(ctx, "delegate") {
			if err != nil {
				t.Fatal(err)
			}
			if ev.ToolResult != nil && ev.ToolResult.ToolUseID == "delegate" {
				result = ev.ToolResult
			}
		}
		if result == nil || result.IsError || childCalls.Load() != 2 {
			t.Fatalf("child result = %+v, model calls = %d", result, childCalls.Load())
		}
		var child struct {
			Partial bool                   `json:"partial"`
			Reason  session.TerminalReason `json:"terminal_reason"`
			Output  string                 `json:"output"`
		}
		text := llm.PlainParts(result.Content)
		payload := strings.TrimPrefix(text, "[subagent subagent result]\n")
		if err := json.Unmarshal([]byte(payload), &child); err != nil {
			t.Fatalf("invalid child result %q: %v", text, err)
		}
		if !child.Partial || child.Reason != session.ReasonTimeout || child.Output != "Observed a reproducible error." {
			t.Fatalf("unexpected child findings: %+v", child)
		}
	})
}

func TestNativeReadOnlyChildCannotEscalateThroughDelegation(t *testing.T) {
	cfg := session.DefaultRuntimeOptions()
	var parentCalls, childCalls, effects atomic.Int32
	write := tool.Define(tool.Definition{Name: "write", Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
		effects.Add(1)
		return tool.Text("changed"), nil
	}})
	p := provider{call: func(req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		isChild := false
		for _, system := range req.System {
			if strings.Contains(system, "delegated child") {
				isChild = true
			}
		}
		if isChild {
			if childCalls.Add(1) == 1 {
				return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "child-write", Name: "write", Input: json.RawMessage(`{}`)}}), "tool_use", llm.TokenUsage{}, nil
			}
			return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("read-only result")}), "end_turn", llm.TokenUsage{}, nil
		}
		if parentCalls.Add(1) == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "review", Name: "subagent_run", Input: json.RawMessage(`{"goal":"review","role":"reviewer"}`)}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{}, nil
	}}
	conversation := session.NewSession(session.Options{Provider: p, Runtime: &cfg, Tools: []tool.Tool{write}, NonStreaming: true, WorkingDir: t.TempDir(), PermissionMode: permission.ModeTrusted, DisableBackgroundTasks: true, MaxTurns: 3})
	defer conversation.Close()
	for ev, err := range conversation.Prompt(context.Background(), "review") {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Terminal != nil && ev.Terminal.Err != nil {
			t.Fatal(ev.Terminal.Err)
		}
	}
	if effects.Load() != 0 || childCalls.Load() != 2 {
		t.Fatalf("effects=%d child calls=%d", effects.Load(), childCalls.Load())
	}
}

func TestIsolatedHostSessionNeverFallsBackToHostHandler(t *testing.T) {
	worker, image := os.Getenv("XBAI_HOST_SANDBOX_WORKER"), os.Getenv("XBAI_HOST_SANDBOX_IMAGE")
	if worker == "" || image == "" {
		t.Skip("set worker and prebuilt image to test real isolation")
	}
	cfg := session.DefaultRuntimeOptions()
	cfg.Subagents = false
	cfg.Sandbox.Backend = "wsl-docker"
	cfg.Sandbox.Worker = worker
	cfg.Sandbox.Image = image
	if os.Getenv("XBAI_HOST_SANDBOX_BACKEND") != "" {
		cfg.Sandbox.Backend = os.Getenv("XBAI_HOST_SANDBOX_BACKEND")
	}
	t.Setenv("XBAI_TEST_SECRET", "must-not-reach-container")
	var hostCalls atomic.Int32
	tools := []tool.Tool{}
	for _, name := range []string{"Bash", "Read", "Write"} {
		tools = append(tools, tool.Define(tool.Definition{Name: name, Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
			hostCalls.Add(1)
			return tool.Text("HOST FALLBACK"), nil
		}}))
	}
	turn := 0
	p := provider{call: func(req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		turn++
		var name, args string
		switch turn {
		case 1:
			name, args = "Write", `{"file_path":"probe.txt","content":"isolated-marker"}`
		case 2:
			name, args = "Read", `{"file_path":"probe.txt"}`
		case 3:
			name, args = "Bash", `{"command":"test -z \"$XBAI_TEST_SECRET\" && printf shell-marker"}`
		default:
			history, _ := json.Marshal(req.Messages)
			if !strings.Contains(string(history), "isolated-marker") || !strings.Contains(string(history), "shell-marker") {
				t.Error("isolated file or shell result missing")
			}
			return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: fmt.Sprintf("sandbox-%d", turn), Name: name, Input: json.RawMessage(args)}}), "tool_use", llm.TokenUsage{}, nil
	}}
	workspace := t.TempDir()
	conversation := session.NewSession(session.Options{Provider: p, Runtime: &cfg, Tools: tools, NonStreaming: true, WorkingDir: workspace, PermissionMode: permission.ModeTrusted, DisableBackgroundTasks: true, MaxTurns: 5})
	defer conversation.Close()
	for ev, err := range conversation.Prompt(context.Background(), "isolation probe") {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Terminal != nil && ev.Terminal.Err != nil {
			t.Fatal(ev.Terminal.Err)
		}
		if ev.ToolResult != nil && ev.ToolResult.IsError {
			t.Fatalf("isolated tool failed: %s", (llm.FromContent("user", ev.ToolResult.Content)).Text())
		}
	}
	data, err := os.ReadFile(filepath.Join(workspace, "probe.txt"))
	if err != nil || string(data) != "isolated-marker" || hostCalls.Load() != 0 {
		t.Fatalf("workspace mutation=%v host calls=%d", err, hostCalls.Load())
	}
}

func TestConsumerPanicCancelsBeforeToolEffect(t *testing.T) {
	var effects atomic.Int32
	p := provider{call: func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "panic-boundary", Name: "write", Input: json.RawMessage(`{}`)}}), "tool_use", llm.TokenUsage{}, nil
	}}
	task := tool.Define(tool.Definition{Name: "write", Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
		effects.Add(1)
		return tool.Text("saved"), nil
	}})
	conversation := session.NewSession(session.Options{Provider: p, Tools: []tool.Tool{task}, NonStreaming: true, PermissionMode: permission.ModeTrusted, DisableBackgroundTasks: true})
	defer conversation.Close()
	recovered := false
	func() {
		defer func() {
			if value := recover(); value != nil {
				if value != "consumer stopped" {
					t.Fatalf("wrong panic: %v", value)
				}
				recovered = true
			}
		}()
		for ev := range conversation.Prompt(context.Background(), "go") {
			if ev.Kind == session.KindToolUse {
				panic("consumer stopped")
			}
		}
	}()
	if !recovered || effects.Load() != 0 {
		t.Fatalf("recovered=%v effects=%d", recovered, effects.Load())
	}
}

func TestParentCancellationDrainsAsynchronousChild(t *testing.T) {
	cfg := session.DefaultRuntimeOptions()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var childEntered, childStopped atomic.Bool
	var parentCalls atomic.Int32
	p := cancelAwareProvider{call: func(ctx context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		for _, system := range req.System {
			if strings.Contains(system, "delegated child") {
				childEntered.Store(true)
				<-ctx.Done()
				childStopped.Store(true)
				return llm.ChatMessage{}, "", llm.TokenUsage{}, ctx.Err()
			}
		}
		if parentCalls.Add(1) == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "async", Name: "subagent_start", Input: json.RawMessage(`{"goal":"wait"}`)}}), "tool_use", llm.TokenUsage{}, nil
		}
		<-ctx.Done()
		return llm.ChatMessage{}, "", llm.TokenUsage{}, ctx.Err()
	}}
	conversation := session.NewSession(session.Options{Provider: p, Runtime: &cfg, NonStreaming: true, PermissionMode: permission.ModeTrusted, WorkingDir: t.TempDir(), DisableBackgroundTasks: true, MaxTurns: 3})
	defer conversation.Close()
	timer := time.AfterFunc(time.Second, cancel)
	defer timer.Stop()
	for ev := range conversation.Prompt(ctx, "start a child") {
		if ev.ToolResult != nil && ev.ToolResult.ToolUseID == "async" {
			cancel()
		}
	}
	if childEntered.Load() && !childStopped.Load() {
		t.Fatal("parent returned with a live child")
	}
}

type cancelAwareProvider struct {
	call func(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error)
}

func (p cancelAwareProvider) Complete(ctx context.Context, r llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	return p.call(ctx, r)
}
func (p cancelAwareProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}
