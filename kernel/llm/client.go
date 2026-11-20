package llm

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"xbai/config"
)

// Message is retained for callers that only need a text completion.
type Message = ChatMessage

type ChatResponse struct {
	ID      string `json:"id,omitempty"`
	Model   string `json:"model,omitempty"`
	Choices []struct {
		Index        int     `json:"index"`
		Message      Message `json:"message"`
		FinishReason string  `json:"finish_reason,omitempty"`
	} `json:"choices,omitempty"`
	Usage map[string]any `json:"usage,omitempty"`
}

// Chat performs a text-only turn through the configured compatible provider.
func Chat(ctx context.Context, cfg config.LLMConfig, messages []Message) (string, *ChatResponse, error) {
	if len(messages) == 0 {
		return "", nil, errors.New("messages empty")
	}
	wireMessages := make([]ChatMessage, 0, len(messages))
	for _, message := range messages {
		wireMessages = append(wireMessages, ChatMessage{Role: message.Role, Content: message.Content})
	}
	turn, err := NewProvider(cfg).Complete(ctx, wireMessages, nil)
	if err != nil {
		return "", nil, err
	}
	resp := &ChatResponse{Model: turn.Model, Usage: turn.Usage}
	if turn.Incomplete {
		return "", resp, fmt.Errorf("llm response incomplete: %s", firstNonEmptyString(turn.IncompleteReason, turn.FinishReason, "unknown reason"))
	}
	if strings.TrimSpace(turn.Content) == "" {
		return "", resp, errors.New("llm response text empty")
	}
	return turn.Content, resp, nil
}

// ChatWithTools preserves the previous package API while routing through the
// provider abstraction. New callers can inject Provider directly into Runner.
func ChatWithTools(ctx context.Context, cfg config.LLMConfig, messages []ChatMessage, tools []ToolSpec) (*Turn, error) {
	return NewProvider(cfg).Complete(ctx, messages, tools)
}

// postLLM is retained for integrations that used the old low-level helper.
func postLLM(ctx context.Context, cfg config.LLMConfig, endpoint string, payload map[string]any) ([]byte, error) {
	provider, ok := NewProvider(cfg).(*OpenAICompatibleProvider)
	if !ok {
		return nil, errors.New("postLLM is only available for OpenAI-compatible providers")
	}
	return provider.post(ctx, endpoint, payload)
}
