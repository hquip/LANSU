package harness

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"xbai/llm"
	"xbai/scope"
)

func TestNativeRangeContextChangesOnlyProviderView(t *testing.T) {
	seed := []llm.ChatMessage{{Role: "system", Content: "system"}, {Role: "user", Content: "original goal"}}
	for i := 0; i < 18; i++ {
		seed = append(seed, llm.ChatMessage{Role: "assistant", Content: strings.Repeat(string(rune('A'+i))+" ORIGINAL_CONTEXT ", 160)})
	}
	var full []llm.ChatMessage
	turn := 0
	r := &Runner{ContextBackend: "adaptive", ContextRoot: t.TempDir(), SessionID: "adaptive-fixture", SeedMessages: seed, MaxContextChars: 120000, FullCheckpoint: func(m []llm.ChatMessage) { full = m }}
	r.Provider = llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		turn++
		if turn == 1 {
			var refs []string
			pattern := regexp.MustCompile(`(?m)^(m[0-9]+) assistant`)
			for _, message := range m {
				if strings.Contains(message.Content, "Private context index") {
					for _, hit := range pattern.FindAllStringSubmatch(message.Content, -1) {
						refs = append(refs, hit[1])
					}
				}
			}
			if len(refs) < 4 {
				t.Fatal("noa refs not presented")
			}
			args, _ := json.Marshal(map[string]any{"ranges": []any{map[string]any{"start": refs[0], "end": refs[3], "summary": strings.Repeat("KEPT_SUMMARY contains verified context and paths. ", 4)}}})
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "compress", Name: "compress_context", Arguments: string(args)}}}, nil
		}
		all := ""
		for _, message := range m {
			all += message.Content
		}
		if !strings.Contains(all, "KEPT_SUMMARY") || strings.Contains(all, seed[2].Content) {
			t.Error("provider received raw compressed range")
		}
		return &llm.Turn{Content: "done"}, nil
	})
	if _, err := r.Run(context.Background(), "system", "continue", scope.Scope{}); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, message := range full {
		if message.Content == seed[2].Content {
			found = true
		}
	}
	if !found || r.Metrics().Compactions != 1 {
		t.Fatal("durable history lost or compression counter missing")
	}
}
