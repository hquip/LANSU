package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	nativeTool "xbai/tool"

	"lansu/db"
)

// TestRecordFactLootAutoPersists verifies that a reusable secret attached to
// record_fact via the structured `loot` array lands in the asset-gated
// task_loot store (defaulting asset_ids to the fact's asset_ids) so concurrent
// workers in the same task can reuse it, with the label desensitized.
func TestRecordFactLootAutoPersists(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("record_fact loot integration", "local fixtures", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "qa")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	node, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "fixture"}, 5, nil, "qa")
	if err != nil {
		t.Fatal(err)
	}
	ts.SetOwnerNode(node)

	oldIE, oldIR := IntelligenceEnabled, IntelligenceRecord
	oldLE, oldLR := LootEnabled, LootRecord
	defer func() {
		IntelligenceEnabled, IntelligenceRecord = oldIE, oldIR
		LootEnabled, LootRecord = oldLE, oldLR
	}()
	IntelligenceEnabled = func() bool { return true }
	IntelligenceRecord = func(ctx context.Context, tid, nid int64, w string, in db.IntelligenceInput) (int64, error) {
		item, err := d.RecordIntelligence(ctx, tid, nid, w, in)
		if err != nil {
			return 0, err
		}
		return item.ID, nil
	}
	LootEnabled = func() bool { return true }
	LootRecord = func(ctx context.Context, tid, nid int64, w string, in db.LootInput) (int64, error) {
		item, err := d.RecordLoot(ctx, tid, nid, w, in)
		if err != nil {
			return 0, err
		}
		return item.ID, nil
	}

	defer d.Exec(`DELETE FROM assets WHERE domain='fact-loot.example' OR root_domain='fact-loot.example'`)
	ins := callInsertAssets(t, ts, map[string]any{"assets": []any{map[string]any{
		"type": "service",
		"url":  "https://fact-loot.example",
	}}})
	if errs, ok := ins["errors"].([]any); ok && len(errs) > 0 {
		t.Fatalf("unexpected insert errors: %v", ins)
	}
	assetID := int64(0)
	if results, ok := ins["results"].([]any); ok {
		for _, r := range results {
			if m, ok := r.(map[string]any); ok {
				if f, ok := m["id"].(float64); ok {
					assetID = int64(f)
				}
			}
		}
	}
	if assetID == 0 {
		t.Fatalf("service asset not created: %+v", ins)
	}

	// record_fact carrying a session-token loot item; asset_ids omitted on the
	// loot item so it must default to the fact's asset_ids. The label embeds the
	// cookie value and must be desensitized.
	raw, _ := json.Marshal(map[string]any{
		"summary":   "登录后拿到会话态",
		"detail":    "curl 登录响应",
		"evidence":  "set-cookie",
		"intent_id": node,
		"asset_ids": []int64{assetID},
		"loot": []any{map[string]any{
			"loot_type":  "session_token",
			"label":      "SESSION=abc123def",
			"secret":     map[string]any{"cookie": "SESSION=abc123def; Path=/; HttpOnly"},
			"evidence":   "curl -i 登录响应 set-cookie",
			"confidence": "observed",
		}},
	})
	res, err := nativeTool.CallResult(context.Background(), ts.recordFact(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("record_fact failed: err=%v result=%s", err, res.Flatten())
	}

	loot, err := d.ListLoot(context.Background(), db.LootFilter{TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if loot.Total != 1 || loot.Counts["session_token"] != 1 {
		t.Fatalf("loot total=%d counts=%+v, want 1 session_token", loot.Total, loot.Counts)
	}
	item := loot.Items[0]
	if len(item.AssetIDs) != 1 || item.AssetIDs[0] != assetID {
		t.Fatalf("loot asset_ids=%v, want [%d] defaulted from the fact", item.AssetIDs, assetID)
	}
	if item.Secret["cookie"] != "SESSION=abc123def; Path=/; HttpOnly" {
		t.Fatalf("loot secret not preserved: %v", item.Secret)
	}
	if strings.Contains(item.Label, "abc123def") {
		t.Fatalf("label leaks cookie value: %q", item.Label)
	}
}

// TestRecordFactLootSchemaGatedOnEnabled verifies the record_fact schema exposes
// a structured `loot` array only when loot recording is enabled.
func TestRecordFactLootSchemaGatedOnEnabled(t *testing.T) {
	oldLE, oldIE := LootEnabled, IntelligenceEnabled
	oldResolve, oldAugment := ToolResolve, ToolAugment
	defer func() {
		LootEnabled, IntelligenceEnabled, ToolResolve, ToolAugment = oldLE, oldIE, oldResolve, oldAugment
	}()
	ToolResolve, ToolAugment = nil, nil

	hasLootProp := func() bool {
		ts := NewToolSet(nil, "qa")
		ts.SetTaskID(1)
		ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 1, IntentID: 1})
		tools, _, cleanup := AugmentTools(ctx, "worker", ts.WorkerTools())
		cleanup()
		for _, tool := range tools {
			if tool.Spec().Name == "record_fact" {
				raw, _ := json.Marshal(tool.Spec().Parameters)
				var schema map[string]any
				_ = json.Unmarshal(raw, &schema)
				props, _ := schema["properties"].(map[string]any)
				_, ok := props["loot"]
				return ok
			}
		}
		t.Fatal("record_fact tool missing")
		return false
	}

	LootEnabled, IntelligenceEnabled = func() bool { return false }, func() bool { return false }
	if hasLootProp() {
		t.Fatal("loot property exposed while disabled")
	}
	LootEnabled, IntelligenceEnabled = func() bool { return true }, func() bool { return true }
	if !hasLootProp() {
		t.Fatal("loot property missing while enabled")
	}
}
