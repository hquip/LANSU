package session_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"xbai/llm"
	"xbai/permission"
	session "xbai/session"
	"xbai/tool"
)

// Opt-in only. Credentials are read in-process and never logged or persisted.
func TestLiveConfiguredClaudeToolRoundTrip(t *testing.T) {
	path := os.Getenv("XBAI_CLAUDE_CONFIG")
	if path == "" {
		t.Skip("set XBAI_CLAUDE_CONFIG to opt into a small live request")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read configured Claude settings")
	}
	var settings struct {
		Env   map[string]string `json:"env"`
		Model string            `json:"model"`
	}
	if json.Unmarshal(raw, &settings) != nil {
		t.Fatal("invalid Claude settings")
	}
	model := strings.Split(settings.Model, "[")[0]
	aliases := map[string]string{"opus": "ANTHROPIC_DEFAULT_OPUS_MODEL", "sonnet": "ANTHROPIC_DEFAULT_SONNET_MODEL", "haiku": "ANTHROPIC_DEFAULT_HAIKU_MODEL", "fable": "ANTHROPIC_DEFAULT_FABLE_MODEL"}
	if key := aliases[model]; key != "" && settings.Env[key] != "" {
		model = settings.Env[key]
	}
	if model == "" {
		model = settings.Env["ANTHROPIC_DEFAULT_SONNET_MODEL"]
	}
	if model == "" || settings.Env["ANTHROPIC_BASE_URL"] == "" {
		t.Fatal("missing configured endpoint or model")
	}
	for _, stream := range []bool{false, true} {
		t.Run(map[bool]string{false: "nonstream", true: "stream"}[stream], func(t *testing.T) {
			provider, err := llm.NewService(llm.ServiceConfig{Format: llm.FormatAnthropic, BaseURL: strings.TrimRight(strings.TrimSuffix(settings.Env["ANTHROPIC_BASE_URL"], "/v1/messages"), "/"), APIKey: settings.Env["ANTHROPIC_API_KEY"], AuthToken: settings.Env["ANTHROPIC_AUTH_TOKEN"], Model: model, MaxRetries: -1, HTTPClient: &http.Client{Timeout: 50 * time.Second}})
			if err != nil {
				t.Fatal("cannot initialize configured provider")
			}
			var executed atomic.Int32
			add := tool.Define(tool.Definition{Name: "local_add", Description: "Add two integers locally.", Schema: map[string]any{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "integer"}, "b": map[string]any{"type": "integer"}}, "required": []any{"a", "b"}}, ReadOnly: func(json.RawMessage) bool { return true }, Execute: func(_ context.Context, input json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
				var args struct{ A, B int }
				if json.Unmarshal(input, &args) != nil || args.A != 1 || args.B != 1 {
					return tool.Errorf("expected 1 and 1"), nil
				}
				executed.Add(1)
				return tool.Text("2"), nil
			}})
			conversation := session.NewSession(session.Options{Provider: provider, Tools: []tool.Tool{add}, NonStreaming: !stream, PermissionMode: permission.ModeTrusted, MaxTokens: 128, MaxTurns: 4, DisableBackgroundTasks: true, WorkingDir: t.TempDir()})
			defer conversation.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
			defer cancel()
			completed := false
			for ev, err := range conversation.Prompt(ctx, "Call local_add with a=1 and b=1 exactly once. After receiving its result, reply only OK.") {
				if err != nil {
					t.Fatalf("configured service failed (%T); response text withheld", err)
				}
				if ev.Terminal != nil {
					if ev.Terminal.Err != nil {
						message := ev.Terminal.Err.Error()
						status := regexp.MustCompile(`(?:status|HTTP)\s+([0-9]{3})`).FindStringSubmatch(message)
						code := "unknown"
						if len(status) > 1 {
							code = status[1]
						}
						category := "service"
						for _, term := range []string{"certificate", "timeout", "connection", "model", "max_tokens", "thinking"} {
							if strings.Contains(strings.ToLower(message), term) {
								category = term
								break
							}
						}
						t.Fatalf("configured service failed: status=%s category=%s (%T); response text withheld", code, category, ev.Terminal.Err)
					}
					completed = strings.Contains(ev.Terminal.Text, "OK")
				}
			}
			if !completed || executed.Load() != 1 {
				t.Fatalf("incomplete tool round-trip: completed=%v calls=%d", completed, executed.Load())
			}
		})
	}
}
