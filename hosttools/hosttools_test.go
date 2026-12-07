package hosttools

import (
	"context"
	"testing"
)

func TestCatalogAndInspect(t *testing.T) {
	if len(Catalog) == 0 {
		t.Fatal("Catalog should not be empty")
	}
	seen := map[string]bool{}
	for _, item := range Catalog {
		if item.ID == "" || item.Binary == "" {
			t.Fatalf("invalid catalog entry: %+v", item)
		}
		if seen[item.ID] {
			t.Fatalf("duplicate catalog id: %s", item.ID)
		}
		seen[item.ID] = true
		if _, ok := Lookup(item.ID); !ok {
			t.Fatalf("Lookup(%q) failed", item.ID)
		}
	}
	statuses := Inspect(context.Background())
	if len(statuses) != len(Catalog) {
		t.Fatalf("Inspect len=%d want %d", len(statuses), len(Catalog))
	}
}

func TestRunnerRejectsUnknownTool(t *testing.T) {
	r := NewRunner()
	if _, err := r.Start(context.Background(), []string{"nonexistent-tool-xyz"}, ""); err == nil {
		t.Fatal("expected error for unknown or unsupported tool")
	}
}
