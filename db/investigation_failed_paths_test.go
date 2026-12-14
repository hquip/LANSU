package db

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestFailedPathsForAssetsSiblingIntentsOnly(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("failed-paths", "同资产交接")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	otherExp, err := d.CreateExploration("failed-paths-other", "其他探索")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, otherExp)

	asset, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("fp-%d.example.test", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, asset)
	unrelated, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("fp-u-%d.example.test", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, unrelated)

	addWithFP := func(es *ExplorationStore, anchor int64, paths ...string) (int64, error) {
		id, err := es.AddIntent(map[string]any{"summary": "x"}, 5, []int64{anchor}, "planner")
		if err != nil {
			return 0, err
		}
		raw, _ := json.Marshal(IntentInvestigation{Progress: &InvestigationProgress{Status: "in_progress", FailedPaths: paths}})
		_, err = d.Exec(`UPDATE exploration_nodes SET payload=jsonb_set(payload,'{investigation}',$2::jsonb,true) WHERE id=$1`, id, string(raw))
		return id, err
	}
	es := d.Exploration(expID)
	self, err := addWithFP(es, asset, "self-path")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := addWithFP(es, asset, "[Bash] 8443 refused", "dup"); err != nil {
		t.Fatal(err)
	}
	if _, err := addWithFP(es, asset, "dup", "[HTTPProbe] /admin 403"); err != nil {
		t.Fatal(err)
	}
	if _, err := addWithFP(es, unrelated, "unrelated-asset"); err != nil {
		t.Fatal(err)
	}
	if _, err := addWithFP(d.Exploration(otherExp), asset, "other-exploration"); err != nil {
		t.Fatal(err)
	}

	got, err := es.FailedPathsForAssets([]int64{asset}, self, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"self-path", "unrelated-asset", "other-exploration"} {
		if slices.Contains(got, bad) {
			t.Fatalf("leaked %q outside sibling scope: %v", bad, got)
		}
	}
	for _, want := range []string{"[Bash] 8443 refused", "dup", "[HTTPProbe] /admin 403"} {
		if !slices.Contains(got, want) {
			t.Fatalf("missing %q: %v", want, got)
		}
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 deduped paths, got %v", got)
	}
	if capped, _ := es.FailedPathsForAssets([]int64{asset}, self, 1); len(capped) != 1 {
		t.Fatalf("max not honored: %v", capped)
	}
	if none, _ := es.FailedPathsForAssets(nil, self, 5); len(none) != 0 {
		t.Fatalf("no assets should yield nothing: %v", none)
	}
}
