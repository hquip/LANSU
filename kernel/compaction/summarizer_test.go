package compaction

import (
	"context"
	"errors"
	"strings"
	"testing"

	"xbai/llm"
)

type emptyReplyProvider struct{}

func (emptyReplyProvider) Complete(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
	return &llm.Turn{Content: "   ", Model: "stub"}, nil
}

// capturingProvider records the request it receives and answers with reply.
type capturingProvider struct {
	reply    string
	requests [][]llm.ChatMessage
}

func (p *capturingProvider) Complete(_ context.Context, messages []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
	p.requests = append(p.requests, cloneChatMessages(messages))
	return &llm.Turn{Content: p.reply, Model: "stub"}, nil
}

func TestNewLLMSummarizerNilProvider(t *testing.T) {
	fn := NewLLMSummarizer(nil)
	out, err := fn(context.Background(), "", []llm.ChatMessage{{Role: "user", Content: "hi"}})
	if err != nil || out != "" {
		t.Fatalf("nil provider: out=%q err=%v", out, err)
	}
}

func TestNewLLMSummarizerEmptyMessages(t *testing.T) {
	fn := NewLLMSummarizer(&capturingProvider{reply: "unused"})
	out, err := fn(context.Background(), "previous memory", nil)
	if err != nil || out != "" {
		t.Fatalf("empty messages: out=%q err=%v", out, err)
	}
}

func TestNewLLMSummarizerMergesPreviousMemory(t *testing.T) {
	provider := &capturingProvider{reply: "Goal & constraints\n- ship it\nDone\n- did X"}
	fn := NewLLMSummarizer(provider)
	out, err := fn(context.Background(), "- OLD FACT: config lives in cfg.yaml", []llm.ChatMessage{
		{Role: "user", Content: "please ship it"},
		{Role: "assistant", ToolCalls: []llm.ToolCall{{Name: "bash", Arguments: `{"cmd":"go build"}`}}},
		{Role: "tool", ToolCallID: "c1", Content: "ok"},
		{Role: "user", Content: stateReminderMarker + "\nsynthetic reminder must not be summarized"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ship it") || strings.Contains(out, "[x-bai") {
		t.Fatalf("summary = %q", out)
	}
	if len(provider.requests) != 1 || len(provider.requests[0]) != 2 {
		t.Fatalf("unexpected request shape: %#v", provider.requests)
	}
	prompt := provider.requests[0][1].Content
	for _, want := range []string{"PREVIOUS MEMORY:\n- OLD FACT: config lives in cfg.yaml", "user: please ship it", "assistant->tool bash", "tool: ok"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("summarizer input lacks %q:\n%s", want, prompt)
		}
	}
	if strings.Contains(prompt, "synthetic reminder") {
		t.Fatalf("state reminders must not leak into the memory input:\n%s", prompt)
	}
	if !strings.Contains(provider.requests[0][0].Content, "UPDATED MEMORY") {
		t.Fatalf("system prompt does not ask for an updated memory: %q", provider.requests[0][0].Content)
	}
}

func TestNewLLMSummarizerEmptyReply(t *testing.T) {
	fn := NewLLMSummarizer(emptyReplyProvider{})
	out, err := fn(context.Background(), "", []llm.ChatMessage{{Role: "user", Content: "hi"}})
	if err != nil || out != "" {
		t.Fatalf("empty reply must yield empty summary: out=%q err=%v", out, err)
	}
}

func TestNewLLMSummarizerRejectsIncompleteMemory(t *testing.T) {
	fn := NewLLMSummarizer(llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		return &llm.Turn{Content: "partial memory", FinishReason: "length"}, nil
	}))
	out, err := fn(context.Background(), "preserved memory", []llm.ChatMessage{{Role: "user", Content: "goal"}})
	if out != "" || !errors.Is(err, ErrIncompleteModelOutput) {
		t.Fatalf("truncated summary was accepted: out=%q err=%v", out, err)
	}
}

func TestRenderSummarizerInputKeepsNewestLinesWhenOversized(t *testing.T) {
	var dropped []llm.ChatMessage
	for i := 0; i < 60; i++ {
		dropped = append(dropped, llm.ChatMessage{Role: "tool", ToolCallID: "c", Content: strings.Repeat("x", 1000) + " line-" + string(rune('A'+i%26)) + "-" + strings.Repeat("y", 10)})
	}
	dropped = append(dropped, llm.ChatMessage{Role: "assistant", Content: "NEWEST DECISION"})
	prompt := renderSummarizerInput("", dropped)
	if len(prompt) > summarizerInputChars+2000 {
		t.Fatalf("input not bounded: %d", len(prompt))
	}
	if !strings.Contains(prompt, "NEWEST DECISION") || !strings.Contains(prompt, "earlier lines omitted") {
		t.Fatalf("oversized history must keep the newest lines and say what was omitted:\n%s", prompt[len(prompt)-400:])
	}
}
