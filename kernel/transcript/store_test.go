package transcript

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"xbai/llm"
)

func TestAppendAuditRecordsRedactsAndRejectsCrossParent(t *testing.T) {
	s := NewStore(t.TempDir())
	w := s.Writer("child.1", "parent", "fixture")
	if err := w.Append("start", "password=hunter222"); err != nil {
		t.Fatal(err)
	}
	if err := w.Checkpoint([]llm.ChatMessage{{Role: "user", Content: "Authorization: Bearer secret-token"}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Model(ModelTrace{Model: "fixture", Messages: []llm.ChatMessage{{Role: "user", Content: "password=hunter222"}}}, llm.TokenUsage{Total: 4}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(s.Root, "session-child.1.jsonl"))
	if err != nil || strings.Contains(string(b), "hunter222") || strings.Contains(string(b), "secret-token") {
		t.Fatalf("audit secret persisted: %v", err)
	}
	if _, err := s.Load("child.1", "wrong"); err == nil {
		t.Fatal("parent boundary bypass")
	}
	if err := s.Append("../escape", Record{}); err == nil {
		t.Fatal("path traversal accepted")
	}
	out, err := s.Load("child.1", "parent")
	if err != nil || len(Messages(out)) != 1 {
		t.Fatalf("audit replay %d %v", len(out), err)
	}
}
