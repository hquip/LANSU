package config

import "testing"

func TestAvailableProvidersFiltersPlaceholdersAndUnauthenticatedEntries(t *testing.T) {
	env := map[string]string{
		"ANTHROPIC_API_KEY": "sk-ant-test",
		"DEEPSEEK_API_KEY":  "sk-ds-test",
		// Even with AWS / Radius env vars set, unimplemented placeholder transports stay non-runnable
		"AWS_BEARER_TOKEN_BEDROCK": "tok",
		"RADIUS_API_KEY":           "rad",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	avail := AvailableProviders(lookup, false)
	seen := map[string]bool{}
	for _, p := range avail {
		seen[p.ID] = true
	}
	if !seen["anthropic"] || !seen["deepseek"] {
		t.Fatalf("expected anthropic and deepseek runnable, got %+v", seen)
	}
	if seen["openai"] {
		t.Fatalf("openai without OPENAI_API_KEY must not be listed as available")
	}
	if seen["amazon-bedrock"] || seen["google-vertex"] || seen["openai-codex"] || seen["radius"] {
		t.Fatalf("placeholder providers must never be listed as runnable: %+v", seen)
	}
	if seen["ollama"] {
		t.Fatalf("ollama should be excluded when includeLocal=false")
	}

	withLocal := AvailableProviders(lookup, true)
	foundOllama := false
	for _, p := range withLocal {
		if p.ID == "ollama" {
			foundOllama = true
		}
	}
	if !foundOllama {
		t.Fatalf("expected ollama included when includeLocal=true")
	}
}
