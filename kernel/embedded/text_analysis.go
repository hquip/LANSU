package embedded

import (
	"context"
	"xbai/llm"
)

// AnalyzeTextOptions is an isolated, single request document-analysis route.
// It never reads agent configuration, credentials, environment or a workspace.
type AnalyzeTextOptions struct {
	Provider, WireAPI, Model, BaseURL, APIKey string
	Template, Text                            string
	MaxTokens, TimeoutSeconds                 int
}

var ErrDocumentOutputTruncated = llm.ErrDocumentOutputTruncated

func AnalyzeText(ctx context.Context, opts AnalyzeTextOptions) (string, error) {
	return llm.AnalyzeDocumentText(ctx, llm.DocumentTextOptions{
		Provider: opts.Provider, WireAPI: opts.WireAPI, Model: opts.Model, BaseURL: opts.BaseURL, APIKey: opts.APIKey,
		Template: opts.Template, Text: opts.Text, MaxTokens: opts.MaxTokens, TimeoutSeconds: opts.TimeoutSeconds,
	})
}
