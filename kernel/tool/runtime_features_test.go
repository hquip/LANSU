package tool

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"xbai/scope"
)

func TestPrivateOutputSpillReadIsolationAndIdempotence(t *testing.T) {
	s := NewOutputStore(filepath.Join(t.TempDir(), "outputs"))
	raw := strings.Repeat("diagnostic line\n", 500) + "password=hunter222"
	preview, err := s.Capture(raw, 600)
	if err != nil {
		t.Fatal(err)
	}
	id := regexp.MustCompile(`id=([a-f0-9]{32})`).FindStringSubmatch(preview)
	if len(id) != 2 {
		t.Fatal(preview)
	}
	again, err := s.Capture(preview, 600)
	if err != nil || again != preview {
		t.Fatal("capture was not idempotent", err)
	}
	files, _ := os.ReadDir(s.Root)
	if len(files) != 1 {
		t.Fatal("output saved repeatedly")
	}
	b, err := os.ReadFile(filepath.Join(s.Root, id[1]+".txt"))
	if err != nil || strings.Contains(string(b), "hunter222") {
		t.Fatalf("secret persisted: %v", err)
	}
	if page, err := s.Read(id[1], 50, 200); err != nil || !strings.Contains(page, "next_offset=250") {
		t.Fatalf("bad paging: %q %v", page, err)
	}
	if _, err := s.Read("../../secret", 0, 100); err == nil {
		t.Fatal("accepted path traversal")
	}
	other := NewOutputStore(t.TempDir())
	if _, err := other.Read(id[1], 0, 100); err == nil {
		t.Fatal("read another session's output")
	}
}

func TestStructuredQuestionsValidateBeforePresentationAndHonorCancellation(t *testing.T) {
	calls := 0
	tool := &AskUserTool{Ask: func(context.Context, Question) (Answer, error) { calls++; return Answer{Selected: []string{"B"}}, nil }}
	bad := `{"questions":[{"question":"valid"},{"question":""}]}`
	if _, err := tool.Call(context.Background(), bad, scope.Scope{}); err == nil || calls != 0 {
		t.Fatal("partly presented invalid question batch")
	}
	good := `{"questions":[{"question":"Choose","options":[{"label":"A"},{"label":"B"}]}]}`
	out, err := tool.Call(context.Background(), good, scope.Scope{})
	if err != nil || !strings.Contains(out, `"B"`) || calls != 1 {
		t.Fatalf("answer %q err %v calls %d", out, err, calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := tool.Call(ctx, good, scope.Scope{}); err == nil || calls != 1 {
		t.Fatal("question ignored cancellation")
	}
}
