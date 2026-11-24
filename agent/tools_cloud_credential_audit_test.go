package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"lansu/db"
	actool "xbai/tool"
)

const fixtureCredential = "AWS_ACCESS_KEY_ID=AKIA0000000000000001\nAWS_SECRET_ACCESS_KEY=000000000000000000000000000000000000ABCD"

func TestCloudCredentialAuditWithoutExploration(t *testing.T) {
	ts := NewToolSet(nil, "")
	for _, tool := range ts.AllDomainTools() {
		if tool.Spec().Name == "analyze_cloud_credentials" {
			raw, _ := json.Marshal(map[string]any{"text": fixtureCredential})
			res, err := actool.CallResult(t.Context(), tool, raw, nil)
			if err != nil || res.IsError || !strings.Contains(res.Flatten(), "****ABCD") ||
				strings.Contains(res.Flatten(), "fact_id") || strings.Contains(res.Flatten(), "AKIA0000000000000001") {
				t.Fatalf("chat analysis lost redacted result: %v", err)
			}
			for _, seed := range BuiltinToolSeeds() {
				if seed.Key == tool.Spec().Name && slices.Equal(seed.Agents, []string{"auth_logic_tester"}) {
					return
				}
			}
			t.Fatal("missing specialist default")
		}
	}
	t.Fatal("analyzer missing from chat domain")
}

func TestCloudCredentialPathConfinement(t *testing.T) {
	root := t.TempDir()
	task := filepath.Join(root, "tasks", "42")
	run, uploads := filepath.Join(task, "i7"), filepath.Join(task, "uploads")
	for _, p := range []string{run, uploads} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{filepath.Join(uploads, "fixture"), filepath.Join(root, "outside")} {
		if err := os.WriteFile(p, []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := actool.WithExecutionContext(WithRunInfo(t.Context(), RunInfo{TaskID: 42, IntentID: 7}), &actool.ExecutionContext{WorkingDir: run})
	ts := NewToolSet(nil, "")
	if b, src, err := ts.readCloudCredentialFile(ctx, "uploads/fixture"); err != nil || src != "task_upload" || string(b) != "synthetic" {
		t.Fatalf("unable to read same-task upload: %v", err)
	}
	rejected := []string{"../uploads/fixture", filepath.Join(root, "outside"), ".", "uploads/..\\fixture"}
	if os.Symlink(filepath.Join(root, "outside"), filepath.Join(run, "escape")) == nil {
		rejected = append(rejected, "escape")
	}
	for _, p := range rejected {
		if _, _, err := ts.readCloudCredentialFile(ctx, p); err == nil {
			t.Fatalf("accepted unexpected path %q", p)
		}
	}
}

func TestCloudCredentialAuditWriteback(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("Cloud credential audit", "Synthetic evidence", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	oldEnabled, oldRecord := LootEnabled, LootRecord
	t.Cleanup(func() { LootEnabled, LootRecord = oldEnabled, oldRecord })
	LootEnabled = func() bool { return true }
	LootRecord = func(ctx context.Context, taskID, nodeID int64, role string, in db.LootInput) (int64, error) {
		item, err := d.RecordLoot(ctx, taskID, nodeID, role, in)
		if err != nil {
			return 0, err
		}
		return item.ID, nil
	}
	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "auth_logic_tester")
	ts.SetTaskID(task.ID)
	for i, confirmed := range []bool{false, true} {
		raw, _ := json.Marshal(map[string]any{"text": fixtureCredential, "exposure_confirmed": confirmed})
		res, err := actool.CallResult(t.Context(), ts.analyzeCloudCredentials(), raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("tool error: %v %s", err, res.Flatten())
		}
		var report cloudCredentialReport
		if err := json.Unmarshal([]byte(res.Flatten()), &report); err != nil || report.FactID <= 0 || confirmed != report.Finding {
			t.Fatalf("unexpected report state: %v", err)
		}
		f, err := store.GetNode(report.FactID)
		if err != nil || f == nil || !strings.Contains(string(f.Payload), "****ABCD") || strings.Contains(string(f.Payload), "AKIA0000000000000001") {
			t.Fatalf("observation is absent or not redacted: %v", err)
		}
		findings, err := store.ListByKind(db.KindFinding, 10)
		if err != nil || len(findings) != i {
			t.Fatalf("unexpected findings: %d, %v", len(findings), err)
		}
		loot, err := d.ListLoot(t.Context(), db.LootFilter{TaskID: task.ID})
		if err != nil || loot.Total != i*2 {
			t.Fatalf("unexpected redacted loot count: %v", err)
		}
		for _, item := range loot.Items {
			if item.Status != "exhausted" || !strings.HasPrefix(item.Secret["token"], "****") {
				t.Fatal("loot not redacted or eligible for reuse")
			}
		}
	}
}
