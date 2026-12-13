package session

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"xbai/harness"
	"xbai/llm"
	"xbai/permission"
	"xbai/tool"
)

func TestVerifyFreshEyeNestedInsideToolDoesNotDeadlock(t *testing.T) {
	innerTool := tool.Define(tool.Definition{
		Name:        "read_probe",
		Description: "Read probe",
		Schema:      map[string]any{"type": "object"},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Execute: func(_ context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			return tool.Text("proof: HTTP/1.1 200 OK"), nil
		},
	})
	var innerTurns atomic.Int32
	innerProv := spinSessionProvider{fn: func(_ context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		if innerTurns.Add(1) == 1 {
			return llm.ChatMessage{
				Role: llm.RoleAssistant,
				ToolCalls: []llm.ToolCall{{
					ID:        "inner-call-1",
					Name:      "read_probe",
					Arguments: `{}`,
				}},
			}, "tool_use", llm.TokenUsage{Input: 10, Output: 5}, nil
		}
		return llm.ChatMessage{Role: llm.RoleAssistant, Content: "VERDICT: VERIFIED\nEvidence: HTTP/1.1 200 OK"}, "end_turn", llm.TokenUsage{Input: 10, Output: 5}, nil
	}}

	// Simulate being called from inside a parent harness runner that already holds
	// its own *executionState gate lock — DetachedExecutionContext MUST isolate the child.
	var gotStatus VerificationStatus
	parentTool := tool.Define(tool.Definition{
		Name:        "outer_wrapper",
		Description: "Calls VerifyFreshEye while parent holds gate lock",
		Schema:      map[string]any{"type": "object"},
		Execute: func(ctx context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			v, err := VerifyFreshEye(ctx, FreshEyeOptions{
				Provider:       innerProv,
				Tools:          []tool.Tool{innerTool},
				PermissionMode: permission.ModeTrusted,
				WorkingDir:     t.TempDir(),
				MaxTurns:       3,
				MaxDuration:    5 * time.Second,
				NonStreaming:   true,
			}, VerificationClaim{
				Title:             "IDOR check",
				Hypothesis:        "Unauthorized read",
				ReproductionSteps: "Call read_probe",
			})
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			gotStatus = v.Status
			return tool.Text(string(v.Status)), nil
		},
	})

	var outerTurns atomic.Int32
	outerProv := spinSessionProvider{fn: func(_ context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		if outerTurns.Add(1) == 1 {
			return llm.ChatMessage{
				Role: llm.RoleAssistant,
				ToolCalls: []llm.ToolCall{{
					ID:        "outer-call-1",
					Name:      "outer_wrapper",
					Arguments: `{}`,
				}},
			}, "tool_use", llm.TokenUsage{Input: 10, Output: 5}, nil
		}
		return llm.ChatMessage{Role: llm.RoleAssistant, Content: "done"}, "end_turn", llm.TokenUsage{Input: 10, Output: 5}, nil
	}}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s := NewSession(Options{
		Provider:               outerProv,
		Tools:                  []tool.Tool{parentTool},
		PermissionMode:         permission.ModeTrusted,
		WorkingDir:             t.TempDir(),
		MaxTurns:               3,
		NonStreaming:           true,
		DisableBackgroundTasks: true,
	})
	defer s.Close()

	for _, err := range s.Prompt(ctx, "verify") {
		if err != nil {
			t.Fatalf("outer prompt failed (possible deadlock): %v", err)
		}
	}
	if gotStatus != VerdictVerified {
		t.Fatalf("expected VERIFIED from nested fresh-eye verifier, got %q (innerTurns=%d)", gotStatus, innerTurns.Load())
	}
	if innerTurns.Load() < 2 {
		t.Fatalf("expected inner tool execution + verdict turn, got innerTurns=%d", innerTurns.Load())
	}
}

func TestVerifyFreshEyeDowngradesZeroToolVerifiedToInconclusive(t *testing.T) {
	zeroToolProv := spinSessionProvider{fn: func(_ context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		return llm.ChatMessage{Role: llm.RoleAssistant, Content: "VERDICT: VERIFIED\nLooks plausible"}, "end_turn", llm.TokenUsage{Input: 10, Output: 5}, nil
	}}
	v, err := VerifyFreshEye(harness.DetachedExecutionContext(context.Background()), FreshEyeOptions{
		Provider:       zeroToolProv,
		PermissionMode: permission.ModeTrusted,
		WorkingDir:     t.TempDir(),
		MaxTurns:       2,
		MaxDuration:    5 * time.Second,
		NonStreaming:   true,
	}, VerificationClaim{
		Title:             "No-tool claim",
		Hypothesis:        "Speculative",
		ReproductionSteps: "None",
	})
	if err != nil {
		t.Fatalf("VerifyFreshEye: %v", err)
	}
	if v.Status != VerdictInconclusive {
		t.Fatalf("expected INCONCLUSIVE when 0 tools executed, got %q", v.Status)
	}
}
