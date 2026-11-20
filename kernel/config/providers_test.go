package config

import (
	"strings"
	"testing"
)

func TestPiProviderCatalogMatchesFortyBuiltIns(t *testing.T) {
	definitions := ProviderDefinitions()
	if len(definitions) != PiProviderCount()+1 {
		t.Fatalf("catalog has %d entries, want %d including x-bai Ollama", len(definitions), PiProviderCount()+1)
	}
	seen := map[string]bool{}
	for _, definition := range definitions {
		if definition.ID == "" || definition.Name == "" || seen[definition.ID] {
			t.Fatalf("invalid or duplicate provider definition: %#v", definition)
		}
		seen[definition.ID] = true
		definition.APIKeyEnv = append(definition.APIKeyEnv, "mutated")
	}
	if _, ok := LookupProvider("ollama"); !ok {
		t.Fatal("x-bai Ollama adapter missing")
	}
	for _, id := range []string{"openai", "anthropic", "google", "deepseek", "groq", "openrouter", "mistral", "zai", "minimax-cn", "xiaomi-token-plan-sgp"} {
		if _, ok := LookupProvider(id); !ok {
			t.Fatalf("Pi provider %q missing", id)
		}
	}
	if len(LookupProviderMust("deepseek").APIKeyEnv) == 0 {
		t.Fatal("provider API key metadata unexpectedly empty")
	}
}

func TestProviderAliasesDefaultsAndModelReferences(t *testing.T) {
	for alias, want := range map[string]string{"claude": "anthropic", "gemini": "google", "azure": "azure-openai-responses", "gpt": "openai", "local": "ollama", "glm": "zai"} {
		if got := CanonicalProvider(alias); got != want {
			t.Fatalf("alias %q -> %q, want %q", alias, got, want)
		}
	}
	provider, model := ParseModelReference("openrouter/anthropic/claude-3.7", "openai")
	if provider != "openrouter" || model != "anthropic/claude-3.7" {
		t.Fatalf("model reference parsed as %q/%q", provider, model)
	}
	provider, model = ParseModelReference("gemini-2.5-pro", "google")
	if provider != "google" || model != "gemini-2.5-pro" {
		t.Fatalf("bare model reference parsed as %q/%q", provider, model)
	}
	cfg := LLMConfig{Provider: "deepseek", Model: "deepseek-chat"}
	ApplyProviderDefaults(&cfg)
	if cfg.BaseURL != "https://api.deepseek.com/v1" || cfg.WireAPI != "chat_completions" {
		t.Fatalf("provider defaults not applied: %#v", cfg)
	}
	if cfg.Provider != "deepseek" {
		t.Fatalf("provider was not canonicalized: %q", cfg.Provider)
	}
}

func TestProviderAPIKeyResolutionUsesDocumentedEnvironmentNames(t *testing.T) {
	env := map[string]string{"OPENAI_API_KEY": "wrong", "DEEPSEEK_API_KEY": "deep-key"}
	value, source, ok := ResolveProviderAPIKey("deepseek", func(name string) (string, bool) { value, exists := env[name]; return value, exists })
	if !ok || value != "deep-key" || source != "DEEPSEEK_API_KEY" {
		t.Fatalf("unexpected key resolution: %q/%q/%v", value, source, ok)
	}
	if strings.Contains(strings.Join(ProviderAPIKeyEnv("deepseek"), ","), "wrong") {
		t.Fatal("provider key metadata leaked a value")
	}
}

func LookupProviderMust(id string) ProviderDefinition {
	definition, ok := LookupProvider(id)
	if !ok {
		panic("missing provider " + id)
	}
	return definition
}
