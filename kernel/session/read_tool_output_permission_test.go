package session_test

import (
	"context"
	"fmt"
	"iter"
	"regexp"
	"strings"
	"testing"

	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
	"xbai/session"
	"xbai/tool"
)

type bigOutputTool struct {
	body string
}

func (bigOutputTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "big_dump", Description: "returns >30KB output"}
}
func (bigOutputTool) Active() bool                     { return false }
func (bigOutputTool) EffectsFor(string) permission.Effects { return permission.Effects{permission.EffectRead} }
func (b bigOutputTool) Call(context.Context, string, scope.Scope) (string, error) {
	return b.body, nil
}

type readOutputScriptedProvider struct {
	step     int
	sawTail  bool
	sawError string
}

func (p *readOutputScriptedProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	p.step++
	switch p.step {
	case 1:
		return llm.ChatMessage{
			Role:      "assistant",
			ToolCalls: []llm.ToolCall{{ID: "c1", Name: "big_dump", Arguments: `{}`}},
		}, "tool_use", llm.TokenUsage{}, nil
	case 2:
		var outID string
		re := regexp.MustCompile(`\[xbai-output id=([0-9a-f]{32}) bytes=(\d+)\]`)
		for _, m := range req.Messages {
			if m.Role == "tool" {
				if match := re.FindStringSubmatch(m.Content); len(match) == 3 {
					outID = match[1]
				}
			}
		}
		if outID == "" {
			return llm.ChatMessage{Role: "assistant", Content: "missing spill id"}, "end_turn", llm.TokenUsage{}, nil
		}
		return llm.ChatMessage{
			Role:      "assistant",
			ToolCalls: []llm.ToolCall{{ID: "c2", Name: "read_tool_output", Arguments: fmt.Sprintf(`{"id":%q,"offset":39900,"limit":200}`, outID)}},
		}, "tool_use", llm.TokenUsage{}, nil
	default:
		for _, m := range req.Messages {
			if m.Role == "tool" && m.ToolCallID == "c2" {
				if strings.Contains(m.Content, "TAIL_MARKER_999") {
					p.sawTail = true
				} else {
					p.sawError = m.Content
				}
			}
		}
		return llm.ChatMessage{Role: "assistant", Content: "done"}, "end_turn", llm.TokenUsage{}, nil
	}
}

func (p *readOutputScriptedProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestSessionPermitsReadToolOutputWhenToolOutputDirConfigured(t *testing.T) {
	body := strings.Repeat("A", 39950) + "TAIL_MARKER_999"
	prov := &readOutputScriptedProvider{}
	s := session.NewSession(session.Options{
		Provider:               prov,
		Tools:                  []tool.Tool{bigOutputTool{body: body}},
		ToolOutputDir:          t.TempDir(),
		PermissionMode:         permission.ModeTrusted,
		DisableBackgroundTasks: true,
		NonStreaming:           true,
		MaxTurns:               5,
	})
	defer s.Close()

	for ev, err := range s.Prompt(context.Background(), "dump and read tail") {
		if err != nil {
			t.Fatalf("session.Prompt error: %v", err)
		}
		if ev.Terminal != nil && ev.Terminal.Err != nil {
			t.Fatalf("session terminal error: %v", ev.Terminal.Err)
		}
	}
	if !prov.sawTail {
		t.Fatalf("read_tool_output did not return spilled tail; got tool result: %q", prov.sawError)
	}
}
