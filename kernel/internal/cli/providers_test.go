package cliapp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"xbai/config"
)

func TestProvidersCommandExposesPiCatalogWithoutSecrets(t *testing.T) {
	var out, errOut bytes.Buffer
	cmd := NewCommand(nil, &out, &errOut)
	cmd.SetArgs([]string{"--json", "providers"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("providers: %v; stderr=%q", err, errOut.String())
	}
	var payload struct {
		PiBuiltinCount int                         `json:"pi_builtin_count"`
		Count          int                         `json:"count"`
		Providers      []config.ProviderDefinition `json:"providers"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("decode providers: %v\n%s", err, out.String())
	}
	if payload.PiBuiltinCount != 40 || payload.Count != 41 || len(payload.Providers) != 41 {
		t.Fatalf("unexpected provider counts: %#v", payload)
	}
	for _, provider := range payload.Providers {
		for _, envName := range provider.APIKeyEnv {
			if envName == "secret" || envName == "" {
				t.Fatalf("provider catalog exposed invalid credential metadata: %#v", provider)
			}
		}
	}
}

func TestLoadStateResolvesProviderModelReferenceAndEnvironmentKey(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/provider-fixture\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("DEEPSEEK_API_KEY", "deep-secret")
	app := &App{In: bytes.NewReader(nil), Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}
	flags := &flags{cwd: root, model: "deepseek/deepseek-chat"}
	state, err := app.loadState(flags, false)
	if err != nil {
		t.Fatal(err)
	}
	if state.cfg.LLM.Provider != "deepseek" || state.cfg.LLM.Model != "deepseek-chat" || state.cfg.LLM.BaseURL != "https://api.deepseek.com/v1" || state.cfg.LLM.APIKey != "deep-secret" {
		t.Fatalf("provider/model reference was not resolved: %#v", state.cfg.LLM)
	}
}
