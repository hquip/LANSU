package compaction

import (
	"context"
	"xbai/llm"
)

type Config struct {
	ContextWindow    int
	MaxOutputTokens  int
	KeepRecent       int
	EnableLLMSummary bool
}
type Controller struct {
	Config    Config
	Summarize Summarizer
}

func New(config Config, summarize Summarizer) *Controller {
	return &Controller{Config: config, Summarize: summarize}
}
func (c *Controller) Pre(ctx context.Context, messages []llm.ChatMessage, _ int) []llm.ChatMessage {
	limit := c.Config.ContextWindow * 3
	if limit <= 0 {
		limit = 600000
	}
	result, _ := CompactMessagesWithSummarizer(ctx, messages, limit, false, c.Summarize)
	return result
}
func (c *Controller) Reactive(ctx context.Context, messages []llm.ChatMessage) ([]llm.ChatMessage, bool) {
	limit := c.Config.ContextWindow * 3 / 2
	if limit <= 0 {
		limit = 300000
	}
	return CompactMessagesWithSummarizer(ctx, messages, limit, true, c.Summarize)
}
func (c *Controller) IsOverflow(err error) bool { return IsContextOverflowError(err) }

func EstimateTokens(messages []llm.ChatMessage) int {
	bytes := 0
	for _, m := range messages {
		bytes += len(m.Content) + 24
		for _, call := range m.ToolCalls {
			bytes += len(call.Name) + len(call.Arguments) + 16
		}
		if m.Protocol != nil {
			for _, part := range m.Protocol.Items {
				bytes += len(part)
			}
		}
	}
	return (bytes + 2) / 3
}
