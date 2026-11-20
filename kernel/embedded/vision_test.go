package embedded

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVisionInheritedRouteCannotTransferStoredCredential(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	for _, entry := range os.Environ() {
		name := strings.SplitN(entry, "=", 2)[0]
		if strings.HasPrefix(name, "AGENT_") || strings.HasSuffix(name, "API_KEY") || strings.HasSuffix(name, "AUTH_TOKEN") {
			t.Setenv(name, "")
		}
	}
	workspace := t.TempDir()
	path := filepath.Join(workspace, "cfg.yaml")
	if err := os.WriteFile(path, []byte("llm:\n  enabled: true\n  provider: anthropic\n  wire_api: anthropic_messages\n  model: fixture\n  base_url: https://original.fixture.test/v1\n  api_key: fixture-private-credential\nruntime:\n  approval: readonly\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, opts := range []VisionOptions{
		{Config: path, Workspace: workspace, BaseURL: "https://other.fixture.test/v1"},
		{Config: path, Workspace: workspace, Provider: "openai"},
	} {
		_, err := AnalyzeImages(context.Background(), opts)
		if err == nil || !strings.Contains(err.Error(), "路由") || strings.Contains(err.Error(), "fixture-private-credential") {
			t.Fatalf("credential transfer not rejected safely: %v", err)
		}
	}
}
