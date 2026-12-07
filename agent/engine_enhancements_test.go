package agent

import (
	"context"
	"iter"
	"strings"
	"testing"

	"lansu/db"
	"xbai/llm"
	"xbai/session"
)

type captureTTSRProvider struct {
	calls int
}

func (p *captureTTSRProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	return llm.ChatMessage{Role: llm.RoleAssistant, Content: "clean complete"}, "stop", llm.TokenUsage{}, nil
}

func (p *captureTTSRProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls++
	attempt := p.calls
	return func(yield func(llm.StreamEvent, error) bool) {
		if attempt == 1 {
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "TAINTED_PREFIX "}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "<tool_result>fake</tool_result>"}, nil) {
				return
			}
			// Must have been aborted by TTSR before completing
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "stop"}, nil)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "Verified clean response."}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "stop", Usage: llm.TokenUsage{Input: 10, Output: 5}}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestCaptureRunTTSRRollbackDiscardsTaintedPartialText(t *testing.T) {
	prov := &captureTTSRProvider{}
	var activities []db.Activity
	text, reason, err := captureRun(context.Background(), session.Options{
		Provider:               prov,
		MaxTurns:               3,
		DisableBackgroundTasks: true,
		WorkingDir:             t.TempDir(),
		StreamRules:            DefaultStreamRules("worker"),
		MaxStreamRollbacks:     2,
	}, "check target", func(a db.Activity) {
		activities = append(activities, a)
	})
	if err != nil {
		t.Fatalf("captureRun failed: %v", err)
	}
	if reason != session.ReasonCompleted {
		t.Fatalf("expected completed, got %s", reason)
	}
	if text != "Verified clean response." {
		t.Fatalf("unexpected final text: %q", text)
	}
	if prov.calls != 2 {
		t.Fatalf("expected 2 model calls (1 rolled back + 1 clean), got %d", prov.calls)
	}
	sawRollbackProgress := false
	for _, a := range activities {
		if a.Kind == "text" && strings.Contains(a.Detail, "TAINTED_PREFIX") {
			t.Fatalf("tainted partial text leaked into persisted activity: %+v", a)
		}
		if a.Kind == "progress" && strings.Contains(a.Detail, "TTSR") {
			sawRollbackProgress = true
		}
	}
	if !sawRollbackProgress {
		t.Fatalf("expected TTSR rollback progress event in activities: %+v", activities)
	}
}

func TestDefaultStreamRulesDisableEnv(t *testing.T) {
	rules := DefaultStreamRules("auth_logic_tester")
	if len(rules) < 3 {
		t.Fatalf("expected >=3 rules for auth_logic_tester, got %d", len(rules))
	}
	t.Setenv("LANSU_DISABLE_TTSR", "1")
	if got := DefaultStreamRules("auth_logic_tester"); len(got) != 0 {
		t.Fatalf("expected rules disabled via LANSU_DISABLE_TTSR=1, got %d", len(got))
	}
}

func TestDAPAndLSPToolsSeededAndInAllDomainTools(t *testing.T) {
	want := []string{
		"dap_session_start",
		"dap_session_request",
		"dap_session_inspect",
		"dap_session_events",
		"dap_session_stop",
		"dap_session_list",
		"lsp_session_start",
		"lsp_session_request",
		"lsp_session_stop",
		"lsp_session_list",
		"lsp_request",
	}
	seeds := map[string]ToolSeed{}
	for _, s := range BuiltinToolSeeds() {
		seeds[s.Key] = s
	}
	domain := map[string]bool{}
	for _, tool := range NewToolSet(nil, "").AllDomainTools() {
		domain[tool.Spec().Name] = true
	}
	for _, key := range want {
		s, ok := seeds[key]
		if !ok {
			t.Errorf("tool %q missing from BuiltinToolSeeds", key)
			continue
		}
		if len(s.Agents) != 0 {
			t.Errorf("tool %q should be opt-in (defaultUnbound), got agents=%v", key, s.Agents)
		}
		if !domain[key] {
			t.Errorf("tool %q missing from AllDomainTools", key)
		}
	}
}

func TestDefaultHashlineDisableEnv(t *testing.T) {
	if !DefaultHashlineEnabled() {
		t.Fatal("expected DefaultHashlineEnabled=true by default")
	}
	t.Setenv("LANSU_DISABLE_HASHLINE_DEFAULT", "1")
	if DefaultHashlineEnabled() {
		t.Fatal("expected DefaultHashlineEnabled=false when LANSU_DISABLE_HASHLINE_DEFAULT=1")
	}
}
