package agent

import (
	"context"
	"lansu/db"
	"os"
	"testing"
)

func TestResearchPendingNodesStayHotOutsideRecentWindows(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	database, err := db.Open(os.Getenv("LANSU_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	exp, err := database.CreateExploration("pending compaction fixture", "preserve known questions")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Exec("DELETE FROM explorations WHERE id=$1", exp)
	store := database.Exploration(exp)
	id, err := store.AddNode("intent", map[string]any{"summary": "unfinished consumer question"}, 5, "running", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	run, err := store.BeginInvestigation(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveInvestigation(ctx, id, run.RunID, db.InvestigationProgress{Status: "partial"}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetNodeState(id, "exhausted"); err != nil {
		t.Fatal(err)
	}
	fact, err := store.AddNode("fact", map[string]any{"summary": "owned input evidence"}, 0, "confirmed", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(fact, db.RelDerivedFrom, id); err != nil {
		t.Fatal(err)
	}
	graph, _, err := loadColdGraph(store)
	if err != nil {
		t.Fatal(err)
	}
	hot := graph.hotSet()
	if !hot[id] || !hot[fact] || graph.structuralCold(hot)[id] {
		t.Fatal("unfinished chain or supporting fact became cold")
	}
}
