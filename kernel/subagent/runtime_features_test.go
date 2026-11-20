package subagent

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"xbai/config"
	"xbai/harness"
	"xbai/llm"
	"xbai/transcript"
)

func TestCoordinatorSharesBudgetPersistsChildrenAndResumesOnlySameParent(t *testing.T) {
	root := t.TempDir()
	store := transcript.NewStore(filepath.Join(root, "transcripts"))
	var calls atomic.Int32
	var resumed atomic.Bool
	provider := llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		calls.Add(1)
		if len(m) > 2 {
			resumed.Store(true)
		}
		return &llm.Turn{Content: "child complete", Usage: map[string]any{"prompt_tokens": 5, "completion_tokens": 2}}, nil
	})
	spawner := &InProcessSpawner{Provider: provider, Cfg: config.LLMConfig{Model: "fixture"}, Store: store, ParentSessionID: "parent", MaxSteps: 2, OutputRoot: filepath.Join(root, "outputs")}
	budget := &harness.Budget{MaxCalls: 2}
	ctx := harness.WithSession(harness.WithBudget(context.Background(), budget), "parent", "")
	c := &Coordinator{Spawn: spawner.Spawn, MaxParallel: 2}
	results := c.Run(ctx, []SubagentRequest{{Name: "a", Goal: "a"}, {Name: "b", Goal: "b"}, {Name: "c", Goal: "c"}})
	success := 0
	id := ""
	for _, result := range results {
		if result.Error == "" {
			success++
			match := regexp.MustCompile(`child_session:([a-f0-9]{32})`).FindStringSubmatch(result.Output)
			if len(match) == 2 {
				id = match[1]
			}
		}
	}
	if success != 2 || calls.Load() != 2 || budget.Snapshot().Calls != 2 {
		t.Fatalf("shared admission failed: successes=%d calls=%d usage=%+v", success, calls.Load(), budget.Snapshot())
	}
	if id == "" {
		t.Fatal("child ID missing")
	}
	records, err := store.Load(id, "parent")
	if err != nil || len(transcript.Messages(records)) < 3 {
		t.Fatalf("child transcript incomplete: %v", err)
	}
	if _, err := store.Load(id, "another-parent"); err == nil {
		t.Fatal("cross-parent access accepted")
	}
	resumeCtx := harness.WithSession(context.Background(), "parent", "")
	out, err := spawner.Spawn(resumeCtx, SubagentRequest{SessionID: id, Goal: "continue"})
	if err != nil || !resumed.Load() || !strings.Contains(out, id) {
		t.Fatalf("resume %q %v", out, err)
	}
}
