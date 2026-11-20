package embedded

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRequiredResumeKeepsNewSessionsAndRechecksArchiveAtExecution(t *testing.T) {
	workspace := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, env := range os.Environ() {
		key := strings.SplitN(env, "=", 2)[0]
		if strings.HasPrefix(key, "AGENT_") || strings.HasSuffix(key, "API_KEY") || strings.HasSuffix(key, "AUTH_TOKEN") {
			t.Setenv(key, "")
		}
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"first history"},"finish_reason":"stop"}]}`)
	}))
	defer srv.Close()
	configPath := filepath.Join(workspace, "config.yaml")
	config := fmt.Sprintf("llm:\n  enabled: true\n  provider: openai\n  wire_api: chat_completions\n  model: fixture\n  base_url: %s\n  api_key: fixture-key\n  stream: false\nruntime:\n  approval: readonly\n  tool_profile: review\n  self_review: false\n", srv.URL)
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	p := Params{Task: "first", Workspace: workspace, Config: configPath, Session: "fixed-new-session", Approval: "readonly", Profile: "review", NoSkills: true, NoSubagents: true, DisableConfiguredMCP: true}
	var output, diagnostics bytes.Buffer
	if err := Run(context.Background(), p, &output, &diagnostics); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("ordinary explicit new session failed: calls=%d", calls.Load())
	}
	p.RequireResume = true
	if err := ValidateResume(p); err != nil {
		t.Fatal(err)
	}
	// Replace the archive after CLI restoration preflight but before Engine.Run.
	// This guards the actual read path, not just the host's existence check.
	sessionPath := filepath.Join(workspace, ".agent", "data", "sessions", p.Session+".json")
	p.ModelProviderWrap = func(provider ModelProvider) ModelProvider {
		if err := os.Rename(sessionPath, sessionPath+".fixture-backup"); err != nil {
			t.Fatal(err)
		}
		return provider
	}
	p.Task = "continue"
	err := Run(context.Background(), p, &output, &diagnostics)
	if err == nil || !strings.Contains(err.Error(), "load resumed session") || calls.Load() != 1 {
		t.Fatalf("late archive loss allowed fresh model request: err=%v calls=%d", err, calls.Load())
	}
}
