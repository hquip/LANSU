package llm

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
	"xbai/config"
)

func TestLiveAnthropicSettingsProtocol(t *testing.T) {
	path := os.Getenv("XBAI_LIVE_CLAUDE_SETTINGS")
	if path == "" {
		t.Skip("set XBAI_LIVE_CLAUDE_SETTINGS to explicitly enable a live, potentially billed request")
	}
	cfg, e := config.LoadClaudeSettings(path)
	if e != nil {
		t.Fatal(e)
	}
	liveProtocolCheck(t, cfg)
}
func TestLiveGeminiProtocol(t *testing.T) {
	path := os.Getenv("XBAI_LIVE_GEMINI_CONFIG")
	if path == "" {
		t.Skip("set XBAI_LIVE_GEMINI_CONFIG to explicitly enable a live, potentially billed request")
	}
	cfg, e := config.Load(config.Options{ConfigPath: path})
	if e != nil {
		t.Fatal(e)
	}
	if config.CanonicalProvider(cfg.LLM.Provider) != "google" {
		t.Fatal("live Gemini config must select provider google")
	}
	liveProtocolCheck(t, cfg.LLM)
}
func liveProtocolCheck(t *testing.T, cfg config.LLMConfig) {
	t.Helper()
	cfg.MaxTokens = 128
	cfg.TimeoutSeconds = 20
	cfg.NoTransportRetry = true
	cfg.Routing = nil
	cfg.Stream = false
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	turn, e := NewProvider(cfg).Complete(ctx, []ChatMessage{{Role: "user", Content: "Reply with OK only. Do not call tools."}}, nil)
	if e != nil {
		t.Fatalf("configured model protocol request failed (%T)", e)
	}
	if turn == nil || strings.TrimSpace(turn.Content) == "" || ValidateTurn(turn) != nil {
		t.Fatal("live response was empty or incomplete")
	}
	t.Logf("configured_model=%s reported_model=%s protocol=%s", cfg.Model, turn.Model, cfg.WireAPI)
}
