package cliapp

import (
	"os"
	"strings"

	"xbai/config"
	"xbai/llm"
)

func providerFor(cfg config.LLMConfig) llm.Provider {
	return llm.NewProvider(cfg)
}

func modelReferenceSelectsProvider(raw, parsedProvider, previousProvider string) bool {
	raw = strings.TrimSpace(raw)
	separator := strings.IndexByte(raw, '/')
	if separator <= 0 {
		return false
	}
	candidate := strings.TrimSpace(raw[:separator])
	_, known := config.LookupProvider(candidate)
	return known && parsedProvider != config.CanonicalProvider(previousProvider)
}

func resetProviderDefaults(cfg *config.LLMConfig, previousProvider, nextProvider string, explicitBase, explicitWire bool) {
	if cfg == nil || strings.EqualFold(config.CanonicalProvider(previousProvider), config.CanonicalProvider(nextProvider)) {
		return
	}
	if !explicitBase {
		previousDefault := config.ProviderDefaultBaseURL(previousProvider)
		if strings.TrimSpace(cfg.BaseURL) == "" || strings.TrimSpace(cfg.BaseURL) == previousDefault || strings.TrimSpace(cfg.BaseURL) == "https://api.openai.com/v1" {
			cfg.BaseURL = ""
		}
	}
	if !explicitWire {
		previousDefault := config.ProviderDefaultWireAPI(previousProvider)
		if strings.TrimSpace(cfg.WireAPI) == "" || strings.EqualFold(strings.TrimSpace(cfg.WireAPI), previousDefault) || strings.EqualFold(strings.TrimSpace(cfg.WireAPI), "chat_completions") {
			cfg.WireAPI = ""
		}
	}
}

// applyProviderSpecificAPIKeys runs after CLI provider overrides have been
// applied. config.Load can only select provider-specific environment keys using
// the provider known while loading config files; a --provider/--review-provider
// flag may change that provider afterwards. Explicit key flags always win.
func applyProviderSpecificAPIKeys(cfg *config.Config, f *flags) {
	if cfg == nil || f == nil {
		return
	}
	modelProviderOverride := false
	if strings.TrimSpace(f.model) != "" {
		provider, _ := config.ParseModelReference(f.model, cfg.LLM.Provider)
		modelProviderOverride = modelReferenceSelectsProvider(f.model, provider, "")
	}
	if (strings.TrimSpace(f.provider) != "" || modelProviderOverride) && strings.TrimSpace(f.apiKey) == "" {
		if key, ok := providerAPIKeyFromEnv(cfg.LLM.Provider); ok {
			cfg.LLM.APIKey = key
		}
		if token, ok := providerAuthTokenFromEnv(cfg.LLM.Provider); ok {
			cfg.LLM.AuthToken = token
		}
	}
	// An empty review provider means "inherit the primary provider". When the
	// primary provider was changed by a flag, discard any key selected during
	// the earlier config-loading phase and follow that final provider instead.
	if strings.TrimSpace(f.provider) != "" && strings.TrimSpace(f.reviewProvider) == "" && strings.TrimSpace(cfg.Review.Provider) == "" && strings.TrimSpace(f.reviewAPIKey) == "" {
		cfg.Review.APIKey = cfg.LLM.APIKey
	}
	reviewModelProviderOverride := false
	if strings.TrimSpace(f.reviewModel) != "" {
		provider, _ := config.ParseModelReference(f.reviewModel, cfg.Review.Provider)
		reviewModelProviderOverride = modelReferenceSelectsProvider(f.reviewModel, provider, "")
	}
	if (strings.TrimSpace(f.reviewProvider) != "" || reviewModelProviderOverride) && strings.TrimSpace(f.reviewAPIKey) == "" {
		if key, ok := providerAPIKeyFromEnv(cfg.Review.Provider); ok {
			cfg.Review.APIKey = key
		}
		if token, ok := providerAuthTokenFromEnv(cfg.Review.Provider); ok {
			cfg.Review.AuthToken = token
		}
	}
}

func providerAuthTokenFromEnv(provider string) (string, bool) {
	names := append([]string{"AGENT_LLM_AUTH_TOKEN"}, config.ProviderAuthTokenEnv(provider)...)
	for _, name := range names {
		if value, ok := os.LookupEnv(name); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value), true
		}
	}
	return "", false
}

func providerAPIKeyFromEnv(provider string) (string, bool) {
	names := append([]string{"AGENT_LLM_API_KEY", "AGENT_API_KEY"}, config.ProviderAPIKeyEnv(provider)...)
	for _, name := range names {
		if value, ok := os.LookupEnv(name); ok {
			if value = strings.TrimSpace(value); value != "" {
				return value, true
			}
		}
	}
	return "", false
}

func effectiveBaseURL(cfg config.LLMConfig) string {
	if strings.TrimSpace(cfg.BaseURL) != "" {
		return strings.TrimSpace(cfg.BaseURL)
	}
	if base := config.ProviderDefaultBaseURL(cfg.Provider); base != "" {
		return base
	}
	return "https://api.openai.com/v1"
}
