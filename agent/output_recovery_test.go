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

type emptyLengthProvider struct{ calls int }

func (p *emptyLengthProvider) Complete(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	p.calls++
	if p.calls == 1 {
		return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockThinking, Thinking: "working"}}), "max_tokens", llm.TokenUsage{Output: 8}, nil
	}
	return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("final answer")}), "end_turn", llm.TokenUsage{Output: 3}, nil
}
func (p *emptyLengthProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestCaptureRunPersistsOutputRecoveryAndFinalAnswer(t *testing.T) {
	provider := &emptyLengthProvider{}
	var records []db.Activity
	text, reason, err := captureRun(context.Background(), session.Options{Provider: provider, NonStreaming: true, MaxTurns: 4, DisableBackgroundTasks: true}, "finish", func(record db.Activity) {
		records = append(records, record)
	})
	if err != nil || text != "final answer" || reason != session.ReasonCompleted {
		t.Fatalf("text=%q reason=%s err=%v", text, reason, err)
	}
	progress, results := 0, 0
	for _, record := range records {
		if record.Kind == "progress" && strings.Contains(record.Summary, "续接") {
			progress++
		}
		if record.Kind == "result" {
			results++
			if record.IsError || record.Detail != "final answer" {
				t.Errorf("unexpected intermediate failure: %+v", record)
			}
		}
	}
	if progress != 1 || results != 1 || provider.calls != 2 {
		t.Fatalf("progress=%d results=%d calls=%d", progress, results, provider.calls)
	}
}
