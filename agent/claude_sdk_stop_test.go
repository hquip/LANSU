package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
	"xbai/llm"
	"xbai/session"
)

type sdkCompletionGate struct{ calls atomic.Int32 }

func (*sdkCompletionGate) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (*sdkCompletionGate) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (h *sdkCompletionGate) Stop(context.Context, []llm.ChatMessage) (bool, []string, string) {
	if h.calls.Add(1) == 1 {
		return false, []string{"CHILD_RESULT_REQUIRED: collect and verify the child result before finalizing"}, ""
	}
	return false, nil, ""
}

func TestClaudeSDKStopGateKeepsCoordinatorRunningUntilResultsCollected(t *testing.T) {
	root := sdkTestRuntime(t)
	oldAugment, oldResolve := ToolAugment, ToolResolve
	ToolAugment, ToolResolve = nil, nil
	t.Cleanup(func() { ToolAugment, ToolResolve = oldAugment, oldResolve })
	gate := &sdkCompletionGate{}
	var modelCalls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Stream bool `json:"stream"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		text := "premature"
		if modelCalls.Add(1) > 1 {
			text = "verified final answer"
		}
		sdkFixtureReply(w, body.Stream, "", nil, text)
	}))
	defer up.Close()
	cfg := ConfigFrom("anthropic", "claude-sonnet-4-6", up.URL, "fixture-key", "")
	c := NewChatAgent(nil, cfg.Model, root, nil, 200000)
	c.SetClaudeSDK(cfg, nil, func(string) (string, error) { return "claude_sdk", nil })
	c.SetConversationHooks(func(context.Context, string, session.HookRunner) session.HookRunner { return gate })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	text, err := c.Chat(ctx, "coordinator_fixture", "stop-gate", "collect child results before answering", 5, 0, false, nil)
	if err != nil || text != "verified final answer" || modelCalls.Load() != 2 || gate.calls.Load() != 2 {
		t.Fatalf("text=%q model=%d stop=%d err=%v", text, modelCalls.Load(), gate.calls.Load(), err)
	}
}
