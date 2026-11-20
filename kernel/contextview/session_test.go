package contextview

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"xbai/llm"
	"xbai/scope"
)

func history() []llm.ChatMessage {
	out := []llm.ChatMessage{{Role: "system", Content: "policy"}}
	for i := 0; i < 20; i++ {
		out = append(out, llm.UserText(fmt.Sprintf("question %d", i)), llm.ChatMessage{Role: "assistant", Content: fmt.Sprintf("evidence %d", i)})
	}
	return out
}
func TestNativeRangeCompressionIsLosslessAndPersistent(t *testing.T) {
	root := t.TempDir()
	s, err := New(root, "session")
	if err != nil {
		t.Fatal(err)
	}
	messages := history()
	if _, err = s.View(messages, 100000); err != nil {
		t.Fatal(err)
	}
	reply, err := (&Tool{Session: s, Kind: "compress_context"}).Call(context.Background(), `{"ranges":[{"start":"m00004","end":"m00007","summary":"verified evidence"}]}`, scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var result struct{ Archived []rangeBlock }
	json.Unmarshal([]byte(reply), &result)
	if len(result.Archived) != 1 {
		t.Fatal(reply)
	}
	loaded, err := New(root, "session")
	if err != nil {
		t.Fatal(err)
	}
	view, err := loaded.View(messages, 100000)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(view)
	if !strings.Contains(string(body), "verified evidence") {
		t.Fatal("summary not restored")
	}
	raw, err := (&Tool{Session: loaded, Kind: "read_context_archive"}).Call(context.Background(), `{"id":"`+result.Archived[0].ID+`"}`, scope.Scope{})
	if err != nil || !strings.Contains(raw, "question 1") {
		t.Fatalf("original not readable: %v", err)
	}
	if messages[1].Content != "question 0" {
		t.Fatal("full history was mutated")
	}
}
func TestProtectedAndPartialExchangesRejectWithoutStateMutation(t *testing.T) {
	s, _ := New(t.TempDir(), "session")
	messages := history()
	messages[3] = llm.ChatMessage{Role: "assistant", ToolCalls: []llm.ToolCall{{ID: "call", Name: "read", Arguments: "{}"}}}
	messages[4] = llm.ChatMessage{Role: "tool", ToolCallID: "call", Content: "evidence"}
	s.View(messages, 100000)
	tool := &Tool{Session: s, Kind: "compress_context"}
	for _, args := range []string{`{"ranges":[{"start":"m00001","end":"m00002","summary":"policy"}]}`, `{"ranges":[{"start":"m00004","end":"m00004","summary":"partial"}]}`} {
		if _, err := tool.Call(context.Background(), args, scope.Scope{}); err == nil {
			t.Fatal("invalid range accepted")
		}
	}
	if len(s.state.Blocks) != 0 {
		t.Fatal("rejected request changed state")
	}
}

func TestLegacyArchivesRemainReadOnlyAcrossSessionNameAlias(t *testing.T) {
	root := filepath.Join(t.TempDir(), "chat-conv-1")
	os.MkdirAll(filepath.Join(root, "tier1"), 0700)
	old := []byte(`{"version":1,"sessionId":"chat-conv-1","blocks":[{"blockId":"b1","archiveRel":"tier1/b1.md"}]}`)
	os.WriteFile(filepath.Join(root, "state.json"), old, 0600)
	os.WriteFile(filepath.Join(root, "tier1/b1.md"), []byte("original legacy evidence"), 0600)
	s, err := New(root, "conv-1")
	if err != nil {
		t.Fatal(err)
	}
	text, err := (&Tool{Session: s, Kind: "read_context_archive"}).Call(context.Background(), `{"id":"b1"}`, scope.Scope{})
	if err != nil || !strings.Contains(text, "original legacy evidence") {
		t.Fatalf("%s %v", text, err)
	}
	after, _ := os.ReadFile(filepath.Join(root, "state.json"))
	if string(after) != string(old) {
		t.Fatal("legacy state overwritten")
	}
}
