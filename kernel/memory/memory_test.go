package memory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	policy "xbai/permission"
	models "xbai/scope"
)

func TestCategoryNormalization(t *testing.T) {
	t.Parallel()
	if got := NormalizeCategory("security"); got != "security" {
		t.Fatalf("builtin category changed: %q", got)
	}
	if got := NormalizeCategory("../Secrets 2026"); got != "secrets-2026" {
		t.Fatalf("unsafe category not cleaned: %q", got)
	}
	if got := NormalizeCategory("中文"); got != "misc" {
		t.Fatalf("empty sanitized category should use misc: %q", got)
	}
}

func TestAppendQueryProjectIsolation(t *testing.T) {
	t.Parallel()
	store := New(t.TempDir())
	if err := store.Append(Entry{Project: "repo-a", Category: "code", Title: "A", Content: "only A", Tags: []string{"go"}, Trust: 0.9}); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(Entry{Project: "repo-b", Category: "code", Title: "B", Content: "only B", Trust: 0.9}); err != nil {
		t.Fatal(err)
	}
	rows := store.Query(QueryOptions{Project: "repo-a", StrictProject: true, Limit: 10})
	if len(rows) != 1 || rows[0].Content != "only A" {
		t.Fatalf("project isolation failed: %#v", rows)
	}
	if got := store.Count("repo-b"); got != 1 {
		t.Fatalf("unexpected project B count: %d", got)
	}
	entries, err := filepath.Glob(filepath.Join(store.Dir, "projects", "*", "*.jsonl"))
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected separate project files: %v %#v", err, entries)
	}
}

func TestFeedbackAndGovern(t *testing.T) {
	t.Parallel()
	store := New(t.TempDir())
	if err := store.Append(Entry{ID: "keep", Project: "p", Category: "debug", Title: "same", Content: "lesson", Trust: 0.8}); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(Entry{ID: "low", Project: "p", Category: "debug", Title: "low", Content: "bad", Trust: 0.01}); err != nil {
		t.Fatal(err)
	}
	stats, err := store.FeedbackWithOptions(FeedbackOptions{IDs: []string{"keep"}, Project: "p", Outcome: "success"})
	if err != nil || stats.Updated != 1 {
		t.Fatalf("feedback failed: %#v %v", stats, err)
	}
	rows := store.Query(QueryOptions{Project: "p", StrictProject: true, Limit: 10})
	if len(rows) != 2 || rows[0].Success != 1 {
		t.Fatalf("feedback not persisted: %#v", rows)
	}
	gov, err := store.GovernWithOptions(GovernanceOptions{Project: "p", MinTrust: 0.1, MaxPerCategory: 10})
	if err != nil || gov.Removed != 1 {
		t.Fatalf("govern failed: %#v %v", gov, err)
	}
	if len(store.Query(QueryOptions{Project: "p", StrictProject: true, Limit: 10})) != 1 {
		t.Fatal("low-trust memory was not removed")
	}
}

func TestMemoryToolsAndBoundProject(t *testing.T) {
	t.Parallel()
	store := New(t.TempDir())
	tools := Tools(store, "repo")
	if len(tools) != 2 {
		t.Fatalf("expected two memory tools, got %d", len(tools))
	}
	if effects, ok := tools[0].(interface{ Effects() policy.Effects }); !ok || !effects.Effects().Contains(policy.EffectRead) {
		t.Fatal("query_memory must declare read effect")
	}
	if effects, ok := tools[1].(interface{ Effects() policy.Effects }); !ok || !effects.Effects().Contains(policy.EffectWrite) {
		t.Fatal("save_memory must declare write effect")
	}
	saved, err := tools[1].Call(context.Background(), `{"title":"build","content":"run tests first","category":"code"}`, models.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var savedObj map[string]any
	if err := json.Unmarshal([]byte(saved), &savedObj); err != nil || savedObj["project"] != "repo" {
		t.Fatalf("bad save response: %v %s", err, saved)
	}
	queried, err := tools[0].Call(context.Background(), `{"keyword":"tests"}`, models.Scope{})
	if err != nil || !strings.Contains(queried, "run tests first") {
		t.Fatalf("query failed: %v %s", err, queried)
	}
	if _, err := tools[1].Call(context.Background(), `{"project":"other","content":"no"}`, models.Scope{}); err == nil || !strings.Contains(err.Error(), "cross-project") {
		t.Fatalf("cross-project save was not denied: %v", err)
	}
}

func TestMemoryDisabledIsNoop(t *testing.T) {
	t.Parallel()
	store := New("")
	if err := store.Append(Entry{Content: "ignored"}); err != nil {
		t.Fatal(err)
	}
	if rows := store.Query(QueryOptions{}); len(rows) != 0 {
		t.Fatalf("disabled store returned rows: %#v", rows)
	}
}

func TestAppendUniqueDeduplicatesEquivalentLessons(t *testing.T) {
	t.Parallel()
	store := New(t.TempDir())
	entry := Entry{Project: "repo", Category: "code", Title: "lint", Content: "run lint before finish", Trust: 0.6}
	added, err := store.AppendUnique(entry)
	if err != nil || !added {
		t.Fatalf("first append added=%v err=%v", added, err)
	}
	added, err = store.AppendUnique(entry)
	if err != nil || added {
		t.Fatalf("duplicate append added=%v err=%v", added, err)
	}
	if got := store.Count("repo"); got != 1 {
		t.Fatalf("count=%d, want 1", got)
	}
}

func TestStoredJSONLIsValid(t *testing.T) {
	t.Parallel()
	store := New(t.TempDir())
	if err := store.Append(Entry{Project: "p", Category: "custom category", Content: "x"}); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(store.Dir, "projects", "*", "*.jsonl"))
	if len(files) != 1 {
		t.Fatalf("unexpected storage files: %#v", files)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var row Entry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(b))), &row); err != nil {
		t.Fatal(err)
	}
	if row.Category != "custom-category" {
		t.Fatalf("category not normalized in storage: %q", row.Category)
	}
}
