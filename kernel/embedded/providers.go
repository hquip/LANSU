package embedded

import (
	"encoding/json"

	"xbai/config"
)

// ProviderInfo is the non-secret model provider catalog used by desktop UIs.
// It is sourced from the same catalog as the x-bai CLI, so the UI cannot drift
// from the provider names and wire formats accepted by the engine.
type ProviderInfo struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	DefaultBaseURL string   `json:"defaultBaseUrl,omitempty"`
	DefaultWireAPI string   `json:"defaultWireApi"`
	APIKeyEnv      []string `json:"apiKeyEnv,omitempty"`
	AuthMode       string   `json:"authMode"`
	Support        string   `json:"support"`
	Notes          string   `json:"notes,omitempty"`
}

// Providers returns a defensive JSON-safe copy of x-bai's provider catalog.
func Providers() []ProviderInfo {
	defs := config.ProviderDefinitions()
	out := make([]ProviderInfo, 0, len(defs))
	for _, d := range defs {
		out = append(out, ProviderInfo{
			ID: d.ID, Name: d.Name, DefaultBaseURL: d.DefaultBaseURL,
			DefaultWireAPI: d.DefaultWireAPI, APIKeyEnv: append([]string(nil), d.APIKeyEnv...),
			AuthMode: d.AuthMode, Support: string(d.Support), Notes: d.Notes,
		})
	}
	return out
}

func ProvidersJSON() (string, error) {
	b, err := json.Marshal(Providers())
	return string(b), err
}
