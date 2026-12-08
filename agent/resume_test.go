package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xbai/llm"
	"xbai/transcript"
)

func TestChatResumeFailsClosed(t *testing.T) {
	oldAugment, oldResolve := ToolAugment, ToolResolve
	ToolAugment, ToolResolve = nil, nil
	t.Cleanup(func() { ToolAugment, ToolResolve = oldAugment, oldResolve })

	const id = "conv-resume"
	const valid = "{\"session_id\":\"conv-resume\",\"kind\":\"usage\"}\n"
	for _, tc := range []struct {
		name, segment, data, diagnostic string
		dir, torn                       bool
	}{
		{name: "committed corruption", segment: "session-conv-resume.part-000001.jsonl", data: valid + "{bad-private-record}\n" + valid, diagnostic: "line 2: corrupt committed transcript record"},
		{name: "torn tail", segment: "session-conv-resume.jsonl", data: valid + "{incomplete", diagnostic: "line 2: transcript has an uncommitted final line", torn: true},
		{name: "storage error", segment: "session-conv-resume.jsonl", dir: true, diagnostic: "line unavailable: invalid transcript file"},
		{name: "missing transcript"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			store := transcript.NewConversationStore(dir)
			path := filepath.Join(dir, tc.segment)
			if tc.dir {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			} else if tc.segment != "" {
				if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			chat := NewChatAgent(stubProvider{call: func(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
				calls++
				return llm.ChatMessage{Role: llm.RoleAssistant, Content: "ok"}, "end_turn", llm.TokenUsage{}, nil
			}}, "fixture-model", t.TempDir(), store, 200000)
			chat.SetNonStreaming(func() bool { return true })
			reply, err := chat.Chat(context.Background(), "auto", id, "hello", 2, 0, false, nil)
			if tc.diagnostic == "" {
				if err != nil || calls != 1 || reply != "ok" {
					t.Fatalf("fresh run: reply=%q calls=%d err=%v", reply, calls, err)
				}
				return
			}
			if err == nil || calls != 0 || errors.Is(err, transcript.ErrTornTail) != tc.torn {
				t.Fatalf("calls=%d, err=%v", calls, err)
			}
			for _, part := range []string{id, tc.segment, tc.diagnostic, "storage repair", "storage archive"} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q missing %q", err, part)
				}
			}
			if strings.Contains(err.Error(), "bad-private-record") {
				t.Fatalf("error exposes transcript contents: %v", err)
			}
			if tc.dir {
				if info, statErr := os.Stat(path); statErr != nil || !info.IsDir() {
					t.Fatalf("storage changed: %v", statErr)
				}
			} else if contents, readErr := os.ReadFile(path); readErr != nil || string(contents) != tc.data {
				t.Fatalf("transcript changed: %v", readErr)
			}
			if tc.segment != filepath.Base(store.MainPath(id)) {
				if _, statErr := os.Stat(store.MainPath(id)); !os.IsNotExist(statErr) {
					t.Fatalf("unexpected active segment: %v", statErr)
				}
			}
		})
	}
}
