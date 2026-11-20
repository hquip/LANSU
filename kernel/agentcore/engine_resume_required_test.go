package agentcore

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xbai/config"
	"xbai/llm"
)

func TestEngineResumeRejectsMissingDamagedOrMismatchedArchiveBeforeProvider(t *testing.T) {
	for _, archive := range []string{"missing", "damaged", "mismatched", "no-directory", "invalid-id"} {
		t.Run(archive, func(t *testing.T) {
			dir := t.TempDir()
			id := "required-session"
			switch archive {
			case "damaged":
				if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte(`{"id":`), 0600); err != nil {
					t.Fatal(err)
				}
			case "mismatched":
				if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte(`{"id":"another-session","goal":"other history"}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "no-directory":
				dir = ""
			case "invalid-id":
				id = "../outside"
			}
			calls := 0
			provider := llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
				calls++
				return &llm.Turn{Content: "should not happen"}, nil
			})
			result := Engine{}.Run(context.Background(), Request{LLM: config.LLMConfig{Enabled: true, Model: "fixture"}, Provider: provider, SystemPrompt: "fixture system", Goal: "continue", SessionID: id, ResumeSessionID: id, SessionDir: dir})
			if result.Err == nil || calls != 0 || result.Final != "" {
				t.Fatalf("resume fell back to fresh: err=%v requests=%d final=%q", result.Err, calls, result.Final)
			}
			if archive == "mismatched" && !strings.Contains(result.Err.Error(), "does not match") {
				t.Fatal(result.Err)
			}
		})
	}
}
