package cliapp

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequestTimeoutOverridePreservesEngineDefaultAndEnvironment(t *testing.T) {
	home, workspace := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, entry := range os.Environ() {
		key := strings.SplitN(entry, "=", 2)[0]
		if strings.HasPrefix(key, "AGENT_") {
			t.Setenv(key, "")
		}
	}
	path := filepath.Join(workspace, "timeout.yaml")
	if err := os.WriteFile(path, []byte("llm:\n  timeout_seconds: 7\nruntime:\n  self_review: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := &App{In: bytes.NewReader(nil), Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}
	read := func(override, want int) {
		t.Helper()
		st, err := app.loadState(&flags{cwd: workspace, config: path, requestTimeoutSeconds: override}, false)
		if err != nil {
			t.Fatal(err)
		}
		if st.cfg.LLM.TimeoutSeconds != want {
			t.Fatalf("override=%d request timeout=%d, want %d", override, st.cfg.LLM.TimeoutSeconds, want)
		}
	}
	read(0, 7)
	t.Setenv("AGENT_LLM_TIMEOUT_SECONDS", "9")
	read(0, 9)
	read(2, 2)
	if _, err := app.loadState(&flags{cwd: workspace, config: path, requestTimeoutSeconds: -1}, false); err == nil || !strings.Contains(err.Error(), "request-timeout-seconds") {
		t.Fatalf("negative request timeout accepted: %v", err)
	}
}
