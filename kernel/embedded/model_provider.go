package embedded

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"xbai/config"
	"xbai/llm"
)

// These aliases expose the existing bounded model transport to trusted hosts;
// they do not install any tools, agent loop, configuration or environment access.
type ModelProvider = llm.Provider
type StreamingModelProvider = llm.StreamingProvider
type ModelConfig = config.LLMConfig
type ModelMessage = llm.ChatMessage
type ModelToolSpec = llm.ToolSpec
type ModelTurn = llm.Turn
type ModelDelta = llm.StreamDelta
type ModelHTTPFailure = llm.HTTPFailure

func ObserveModelResponse(ctx context.Context, notify func()) context.Context {
	return llm.WithResponseObservation(ctx, notify)
}
func ModelFailureAllowsFailover(err error) bool  { return llm.FailoverableFailure(err) }
func IsEmptyModelResponseFailure(err error) bool { return errors.Is(err, llm.ErrEmptyModelResponse) }
func FinalModelFailure(err error) error          { return llm.FinalModelFailure(err) }

// ModelProviderIdentity hashes routing plus credential identity for host-local
// circuit state. It never exposes a credential or its unsalted text.
func ModelProviderIdentity(provider ModelProvider) string {
	var cfg ModelConfig
	switch p := provider.(type) {
	case *llm.OpenAICompatibleProvider:
		cfg = p.Config
	case *llm.AnthropicProvider:
		cfg = p.Config
	case *llm.GeminiProvider:
		cfg = p.Config
	default:
		return "host-primary"
	}
	digest := sha256.Sum256([]byte(cfg.Provider + "\x00" + cfg.WireAPI + "\x00" + cfg.BaseURL + "\x00" + cfg.Model + "\x00" + cfg.APIKey + "\x00" + cfg.AuthToken))
	return hex.EncodeToString(digest[:])
}

// NewModelProvider refuses redirects so an explicitly configured route cannot
// forward credentials or frozen context to an unconfigured endpoint.
func NewModelProvider(cfg ModelConfig) ModelProvider {
	provider := llm.NewProvider(cfg)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	switch p := provider.(type) {
	case *llm.OpenAICompatibleProvider:
		p.Client = client
	case *llm.AnthropicProvider:
		p.Client = client
	case *llm.GeminiProvider:
		p.Client = client
	}
	return provider
}
